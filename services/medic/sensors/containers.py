"""Compose container state, read through medic-dockerproxy.

One `containers` reading per container whose `com.docker.compose.service` label
is in the closed service list, plus one `version` reading (the shared image
tag, no labels, `target.service` backend) for the upgrade watch. List rows
have no Health, so each id is inspected. A proxy failure is an error: three
failed cycles go blind. A stopped container is a result, not an error.

`oom_killed` is Docker's `State.OOMKilled`. It is true from an out-of-memory kill
until the container starts again, so a reading sees it only while the container
is stopped or waiting out its restart delay.

The counter epoch is the container id (its first 12 characters, Docker's short
id). `RestartCount` belongs to one container: a recreate (`docker compose up`
after a change) starts a new id at 0, so the engine adds the new count, and an
in-place restart keeps the id, so the engine adds only the step. Keying it by
`StartedAt` instead would change it at every restart and add the whole count.
`started_at` stays a value: the upgrade watch reads its change as a restart.

The proxy JSON is never logged or stored: only the typed fields below.
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from services.medic.contracts.fingerprint_ref import SERVICES
from services.medic.sensors.base import ReadError, Reading, SensorContext, Value

# Docker's container status set. Anything else is `unknown` (outcome stays ok).
_STATES = frozenset(
    {"created", "restarting", "running", "removing", "paused", "exited", "dead"}
)
_HEALTH = frozenset({"none", "starting", "healthy", "unhealthy"})
_SERVICE_LABEL = "com.docker.compose.service"
# Same charset the proxy allows on `{id}` (policy.ID_RE). Not imported: Medic
# shares no code with the proxy.
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
# `server.refuse` writes this and nothing else. The code is a short token;
# the rest of the body is dropped.
_PROXY_MESSAGE = "medic-dockerproxy: "
_CODE = re.compile(r"[a-z_]{1,64}")
# The proxy caps a projected reply at 8 MiB. Past that it isn't a reply we can use.
_BODY_CAP = 8 << 20
_ERROR_CAP = 1024
# Not a real tag, so a mixed set differs from the last uniform one (upgrade watch).
_DIVERGED = "diverged"
_DIVERGED_ALT = "diverged.2"


def _cause(exc: BaseException, kind: type[BaseException]) -> bool:
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, kind):
            return True
        seen = seen.__cause__ or seen.__context__
    return False


class _TooLarge(Exception):
    pass


async def _read_capped(response: httpx.Response, cap: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_bytes():
        size += len(chunk)
        if size > cap:
            raise _TooLarge
        chunks.append(chunk)
    return b"".join(chunks)


def _proxy_code(raw: bytes) -> str | None:
    try:
        body = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    message = body.get("message")
    if not isinstance(message, str) or not message.startswith(_PROXY_MESSAGE):
        return None
    code = message[len(_PROXY_MESSAGE) :]
    return code if _CODE.fullmatch(code) else None


def _timestamp(raw: object) -> str | None:
    """Docker's RFC3339 start time, trimmed to the observation timestamp pattern."""
    if not isinstance(raw, str) or not (match := _TS.fullmatch(raw.strip())):
        return None
    frac = ""
    if match.group(2):
        digits = match.group(2)[1:7].rstrip("0")
        if digits:
            frac = "." + digits
    text = f"{match.group(1)}{frac}{match.group(3)}"
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    parsed = parsed.astimezone(UTC)
    out = parsed.strftime("%Y-%m-%dT%H:%M:%S")
    if parsed.microsecond:
        out += "." + f"{parsed.microsecond:06d}".rstrip("0")
    return out + "Z"


def _tag(image: object) -> str | None:
    """The tag of `Config.Image`, not the registry path and not a digest."""
    if not isinstance(image, str) or not image:
        return None
    last = image.split("@", 1)[0].rsplit("/", 1)[-1]
    tag = last.split(":", 1)[1] if ":" in last else "latest"
    return tag or None


def _enum(value: object, known: frozenset[str]) -> str:
    if isinstance(value, str) and value.lower() in known:
        return value.lower()
    return "unknown"


def _instance(names: object, inspect_name: object = None) -> str | None:
    if isinstance(inspect_name, str) and inspect_name.strip("/"):
        return inspect_name.lstrip("/")
    if isinstance(names, list):
        for name in names:
            if isinstance(name, str) and name.strip("/"):
                return name.lstrip("/")
    return None


def _service_of(row: dict[str, Any]) -> str | None:
    labels = row.get("Labels")
    if not isinstance(labels, dict):
        return None
    service = labels.get(_SERVICE_LABEL)
    if isinstance(service, str) and service in SERVICES:
        return service
    return None


@dataclass
class Containers:
    host: str
    port: int
    id: str = "docker.containers"
    service: str = "backend"
    interval_s: int = 30  # C7 §3
    timeout_s: float = 10.0
    covers: tuple[str, ...] = ("containers", "version")
    uses_vigil_api: bool = False
    transport: httpx.AsyncBaseTransport | None = field(default=None, repr=False)
    state_path: Path | None = field(default=None, repr=False)
    # Last tag every closed-list container shared. A mixed set must not repeat it.
    _uniform: str | None = field(default=None, repr=False)
    # Container id -> (last restart_count, reset generation) so a RestartCount reset
    # on the same container id starts a new counter epoch, persisted across restarts.
    _restart_epochs: dict[str, tuple[int, int]] = field(
        default_factory=dict, repr=False
    )
    _epochs_dirty: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        if self.state_path is None:
            return
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        for cid, entry in raw.items():
            if (
                isinstance(cid, str)
                and isinstance(entry, list)
                and len(entry) == 2
                and type(entry[0]) is int
                and type(entry[1]) is int
                and entry[0] >= 0
                and entry[1] >= 0
            ):
                self._restart_epochs[cid] = (entry[0], entry[1])

    def _save_epochs(self) -> None:
        if self.state_path is None:
            self._epochs_dirty = False
            return
        payload = json.dumps(
            {cid: [cnt, gen] for cid, (cnt, gen) in self._restart_epochs.items()},
            sort_keys=True,
        )
        tmp = self.state_path.with_suffix(".tmp")
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(payload, encoding="utf-8")
            os.replace(tmp, self.state_path)
            self._epochs_dirty = False
        except OSError:
            self._epochs_dirty = True

    async def collect(self, ctx: SensorContext) -> Sequence[Reading]:
        limit = httpx.Timeout(self.timeout_s * 0.8)
        async with httpx.AsyncClient(
            transport=self.transport,
            timeout=limit,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            listed, error = await self._get(
                client, "/containers/json", params={"all": "true"}
            )
            if error is not None:
                return self._down(error)
            if not isinstance(listed, list):
                return self._down(ReadError("parse"))
            rows = [row for row in listed if isinstance(row, dict) and _service_of(row)]
            rows.sort(key=lambda row: _instance(row.get("Names")) or "")
            readings: list[Reading] = []
            tags: list[str | None] = []
            failed = False
            for row in rows:
                reading, tag, inspect_failed = await self._container(client, row)
                readings.append(reading)
                tags.append(tag)
                failed = failed or inspect_failed
            seen_ids = {cid for row in rows if isinstance((cid := row.get("Id")), str)}
            for stale in [cid for cid in self._restart_epochs if cid not in seen_ids]:
                del self._restart_epochs[stale]
                self._epochs_dirty = True
            if self._epochs_dirty:
                self._save_epochs()
            # A partial inspect must not publish a tag from the containers that
            # answered: that would look like a version change.
            if rows and not failed:
                readings.append(self._version(tags))
            return readings

    def _down(self, error: ReadError) -> list[Reading]:
        """List failed: only errors, so the cycle counts as failed."""
        return [Reading(signal, "backend", error=error) for signal in self.covers]

    async def _container(
        self, client: httpx.AsyncClient, row: dict[str, Any]
    ) -> tuple[Reading, str | None, bool]:
        service = _service_of(row) or "backend"
        instance = _instance(row.get("Names"))
        cid = row.get("Id")
        if not isinstance(cid, str) or not _ID.fullmatch(cid):
            return (
                Reading(
                    "containers", service, error=ReadError("parse"), instance=instance
                ),
                None,
                True,
            )
        body, error = await self._get(client, f"/containers/{cid}/json")
        if error is not None:
            return (
                Reading("containers", service, error=error, instance=instance),
                None,
                True,
            )
        if not isinstance(body, dict):
            return (
                Reading(
                    "containers", service, error=ReadError("parse"), instance=instance
                ),
                None,
                True,
            )
        instance = _instance(row.get("Names"), body.get("Name")) or instance
        reading = self._reading(service, instance, cid, body, row)
        return reading, _image_tag(body), False

    def _reading(
        self,
        service: str,
        instance: str | None,
        cid: str,
        body: dict[str, Any],
        row: dict[str, Any],
    ) -> Reading:
        labels = {"service": service}
        state = body.get("State") if isinstance(body.get("State"), dict) else {}
        status = state.get("Status")
        if not isinstance(status, str):
            status = row.get("State")
        health_block = state.get("Health")
        if health_block is None:
            health: str | None = None
        elif isinstance(health_block, dict):
            health = _enum(health_block.get("Status"), _HEALTH)
        else:
            health = "unknown"
        restarts = body.get("RestartCount")
        count = restarts if type(restarts) is int and restarts >= 0 else None
        oom = state.get("OOMKilled")
        oom_killed = oom if isinstance(oom, bool) else None
        started = _timestamp(state.get("StartedAt"))
        return Reading(
            "containers",
            service,
            values=[
                Value.enum("state", _enum(status, _STATES), labels),
                Value.enum("health", health, labels),
                Value.counter("restart_count", count, labels),
                Value.flag("oom_killed", oom_killed, labels),
                Value.timestamp("started_at", started, labels),
            ],
            instance=instance,
            epoch=self._epoch(cid, count),
        )

    def _epoch(self, cid: str, count: int | None) -> str:
        prev = self._restart_epochs.get(cid)
        if count is None:
            gen = prev[1] if prev is not None else 0
        elif prev is None:
            gen = 0
            self._restart_epochs[cid] = (count, gen)
            self._epochs_dirty = True
        elif count < prev[0]:
            gen = prev[1] + 1
            self._restart_epochs[cid] = (count, gen)
            self._epochs_dirty = True
        else:
            gen = prev[1]
            if count != prev[0]:
                self._restart_epochs[cid] = (count, gen)
                self._epochs_dirty = True
        if self._epochs_dirty:
            self._save_epochs()
        return f"container:{cid[:12]}" if gen == 0 else f"container:{cid[:12]}:{gen}"

    def _version(self, tags: list[str | None]) -> Reading:
        return Reading(
            "version",
            "backend",
            values=[Value.enum("version", self._version_value(tags))],
        )

    def _version_value(self, tags: list[str | None]) -> str:
        tag = tags[0] if tags else None
        if tag is not None and all(item == tag for item in tags):
            self._uniform = tag
            return tag
        if self._uniform != _DIVERGED:
            return _DIVERGED
        return _DIVERGED_ALT

    async def _get(
        self,
        client: httpx.AsyncClient,
        path: str,
        *,
        params: dict[str, str] | None = None,
    ) -> tuple[Any, ReadError | None]:
        url = f"http://{self.host}:{self.port}{path}"
        try:
            async with client.stream("GET", url, params=params) as response:
                return await _decode(response)
        except httpx.ConnectTimeout:
            return None, ReadError("timeout", detail="connect timed out")
        except (httpx.ReadTimeout, httpx.WriteTimeout, httpx.PoolTimeout):
            return None, ReadError("timeout", detail="timed out")
        except httpx.ConnectError as exc:
            if _cause(exc, ConnectionRefusedError):
                return None, ReadError("refused")
            if _cause(exc, socket.gaierror):
                return None, ReadError("dns")
            if _cause(exc, ssl.SSLError):
                return None, ReadError("tls")
            return None, ReadError("other", detail=type(exc).__name__)
        except httpx.HTTPError as exc:
            # Type only: the message can quote a response body.
            return None, ReadError("other", detail=type(exc).__name__)


async def _decode(response: httpx.Response) -> tuple[Any, ReadError | None]:
    status = response.status_code
    try:
        raw = await _read_capped(response, _BODY_CAP if status == 200 else _ERROR_CAP)
    except _TooLarge:
        if status == 200:
            return None, ReadError("too_large")
        return None, ReadError("http_status", http_status=status)
    if status != 200:
        return None, ReadError(
            "http_status", http_status=status, detail=_proxy_code(raw)
        )
    try:
        return json.loads(raw), None
    except ValueError:
        return None, ReadError("parse")


def _image_tag(body: dict[str, Any]) -> str | None:
    config = body.get("Config")
    if not isinstance(config, dict):
        return None
    return _tag(config.get("Image"))


def docker_containers(
    host: str = "medic-dockerproxy",
    port: int = 8472,
    state_path: Path | None = None,
) -> Containers:
    return Containers(host, port, state_path=state_path)
