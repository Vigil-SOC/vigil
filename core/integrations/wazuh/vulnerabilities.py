"""Wazuh 4.8+'s vulnerability state, read off the indexer (#5915).

One plain function, ``read``, for the KEV refresh: the rows for the copy's CVE
IDs, or why the source is not checked. Never the manager API for
vulnerabilities; the manager is asked only its version. Paged with composite
aggregations, so past 10,000 documents. A refusal past the budget, a timeout
or a broken cursor is not checked and returns no rows. No host name, CVE ID
or credential goes into a reason or a log.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass
from typing import Iterator, Optional

import httpx

from core.integrations._base.config import missing, resolve
from core.integrations._base.proxy import integration_proxy
from core.integrations._base.tls import tls_verify
from core.integrations.wazuh.client import WazuhError, WazuhService
from core.integrations.wazuh.descriptor import WAZUH, WAZUH_INDEXER, WAZUH_REQUIRED

INDEX = "wazuh-states-vulnerabilities-*"
DETECTED = "detected"
UNDER_EVALUATION = "under evaluation in Wazuh"
# Per pass, retry waits included.
BUDGET_S = 600.0
PAGE = 1000
_CALL_S = 60.0

NO_INDEXER = (
    "no Wazuh indexer credential; set the indexer URL, user and password on "
    "the Wazuh integration"
)
CANT_READ = "the Wazuh indexer user can't read the vulnerability index"
_VERSION = re.compile(r"v?(\d+)\.(\d+)")


@dataclass
class Rows:
    """A complete read: (host, device id, CVE ID, vendor state), the hosts covered,
    and how many registered agents the read didn't cover (None: not counted)."""

    rows: list[tuple[str, Optional[str], str, str]]
    covered: set[str]
    uncovered: Optional[int] = None


@dataclass
class NotRead:
    reason: str


class _Stop(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def fold(name: str) -> tuple[str, str]:
    """The host key: lower-cased, plus the first label of a dotted name (not an IP)."""
    host = name.strip().lower()
    labels = host.split(".")
    short = host if all(p.isdigit() for p in labels) else labels[0]
    return host, short


def _config() -> dict:
    return resolve(WAZUH)


def _verify(config: dict):
    return tls_verify(
        True if config.get("verify_ssl") is None else config["verify_ssl"],
        config.get("ca_cert_path"),
    )


def manager_version(config: dict) -> str:
    """The manager's stated version; raises WazuhError when it can't be read."""

    async def ask() -> str:
        service = WazuhService(
            api_url=config["api_url"],
            username=config["username"],
            password=config["password"],
            verify_ssl=(
                True if config.get("verify_ssl") is None else config["verify_ssl"]
            ),
            ca_cert_path=config.get("ca_cert_path"),
            timeout=_CALL_S,
        )
        try:
            return await service.api_version()
        finally:
            await service.close()

    return asyncio.run(ask())


def uncovered(config: dict, covered: set[str]) -> Optional[int]:
    """Registered agents whose name the read didn't cover: a count, never names.

    None when the manager can't list them; the read itself still stands."""

    async def ask() -> list[dict]:
        service = WazuhService(
            api_url=config["api_url"],
            username=config["username"],
            password=config["password"],
            verify_ssl=(
                True if config.get("verify_ssl") is None else config["verify_ssl"]
            ),
            ca_cert_path=config.get("ca_cert_path"),
            timeout=_CALL_S,
        )
        try:
            agents, total = await service.list_agents(select="name")
        finally:
            await service.close()
        if len(agents) < total:
            raise WazuhError("Wazuh agent list was cut short")
        return agents

    try:
        agents = asyncio.run(ask())
        names = {fold(str(a["name"]))[0] for a in agents if a.get("name")}
    except Exception:  # noqa: BLE001 - not counted; the read itself still stands
        return None
    return len(names - covered)


def unread_version(version: str) -> Optional[str]:
    """Why this version isn't read, or None for 4.8 and every later 4.x."""
    found = _VERSION.search(version or "")
    if found and int(found.group(1)) == 4 and int(found.group(2)) >= 8:
        return None
    return f"Wazuh {version.lstrip('v') or 'of an unknown version'} isn't read"


def indexer_client(config: dict, timeout: float = _CALL_S) -> httpx.Client:
    return httpx.Client(
        base_url=str(config["indexer_url"]).rstrip("/"),
        auth=(config["indexer_username"], config["indexer_password"]),
        verify=_verify(config),
        proxy=integration_proxy(WAZUH.id),
        timeout=timeout,
        follow_redirects=False,
    )


def _post(client: httpx.Client, body: dict, deadline: float) -> dict:
    """One search, waiting out a stated Retry-After while the budget allows."""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise _Stop("the read ran past its 10-minute budget")
        try:
            res = client.post(
                f"/{INDEX}/_search",
                json=body,
                timeout=min(_CALL_S, left),
            )
        except httpx.TimeoutException:
            raise _Stop("the Wazuh indexer didn't answer in time") from None
        except httpx.HTTPError as exc:
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise _Stop(
                    "the Wazuh indexer's certificate isn't trusted; set the CA "
                    "certificate path"
                ) from None
            raise _Stop(
                f"the Wazuh indexer could not be reached ({type(exc).__name__})"
            ) from None
        if res.status_code in (429, 503):
            wait = _retry_after(res)
            if wait is None or time.monotonic() + wait >= deadline:
                raise _Stop("rate limited by Wazuh")
            time.sleep(wait)
            continue
        if res.status_code == 401:
            raise _Stop("the Wazuh indexer refused the user or password (HTTP 401)")
        if res.status_code == 403:
            raise _Stop(CANT_READ)
        if res.status_code != 200:
            raise _Stop(f"the Wazuh indexer answered HTTP {res.status_code}")
        try:
            return res.json()
        except ValueError:
            raise _Stop("the Wazuh indexer's answer wasn't JSON") from None


def _retry_after(res: httpx.Response) -> Optional[float]:
    raw = res.headers.get("Retry-After") or res.headers.get("X-RateLimit-RetryAfter")
    try:
        return max(float(raw), 0.0) if raw is not None else None
    except ValueError:
        return None


def _buckets(
    client: httpx.Client, query: dict, sources: list, deadline: float
) -> Iterator[dict]:
    """Every composite bucket, page by page. A repeated or missing cursor stops the read."""
    after = None
    while True:
        composite: dict = {"size": PAGE, "sources": sources}
        if after is not None:
            composite["after"] = after
        body = {
            "size": 0,
            "track_total_hits": False,
            "query": query,
            "aggs": {"page": {"composite": composite}},
        }
        found = _post(client, body, deadline)
        if found.get("timed_out") or (found.get("_shards") or {}).get("failed"):
            raise _Stop(
                "read stopped partway: the indexer answered for only some shards"
            )
        page = (found.get("aggregations") or {}).get("page")
        if not isinstance(page, dict) or not isinstance(page.get("buckets"), list):
            raise _Stop("read stopped partway: the indexer's cursor broke")
        yield from page["buckets"]
        nxt = page.get("after_key")
        if len(page["buckets"]) < PAGE or nxt is None:
            return
        if nxt == after:
            raise _Stop("read stopped partway: the indexer's cursor broke")
        after = nxt


def read(cves: list[str]) -> Rows | NotRead:
    """Wazuh's rows for ``cves``: detected, and under evaluation labelled as such."""
    config = _config()
    if missing(config, *WAZUH_REQUIRED):
        return NotRead("Wazuh's manager credential isn't saved")
    if missing(config, *WAZUH_INDEXER):
        return NotRead(NO_INDEXER)
    try:
        version = manager_version(config)
    except (WazuhError, OSError):
        return NotRead("Wazuh's manager could not be read for its version")
    unread = unread_version(version)
    if unread:
        return NotRead(unread)
    deadline = time.monotonic() + BUDGET_S
    covered: set[str] = set()
    rows: set[tuple[str, Optional[str], str, str]] = set()
    try:
        with indexer_client(config) as client:
            # Every host Wazuh holds vulnerability state for, carrying an entry or not.
            for bucket in _buckets(
                client,
                {"match_all": {}},
                [{"host": {"terms": {"field": "agent.name"}}}],
                deadline,
            ):
                covered.add(fold(str(bucket["key"]["host"]))[0])
            if cves:
                for bucket in _buckets(
                    client,
                    {"bool": {"filter": [{"terms": {"vulnerability.id": cves}}]}},
                    [
                        {"host": {"terms": {"field": "agent.name"}}},
                        {
                            "device": {
                                "terms": {"field": "agent.id", "missing_bucket": True}
                            }
                        },
                        {"cve": {"terms": {"field": "vulnerability.id"}}},
                        {
                            "evaluating": {
                                "terms": {
                                    "field": "vulnerability.under_evaluation",
                                    "missing_bucket": True,
                                }
                            }
                        },
                    ],
                    deadline,
                ):
                    key = bucket["key"]
                    host = fold(str(key["host"]))[0]
                    covered.add(host)
                    state = (
                        UNDER_EVALUATION
                        if key.get("evaluating") in (True, "true")
                        else DETECTED
                    )
                    rows.add((host, key.get("device"), str(key["cve"]).upper(), state))
    except _Stop as stop:
        return NotRead(stop.reason)
    except OSError as exc:  # tls_verify: an unusable CA path, which it names
        return NotRead(str(exc))
    return Rows(
        sorted(rows, key=lambda r: (r[0], r[2], r[3], r[1] or "")),
        covered,
        uncovered(config, covered),
    )


def probe(config: dict, timeout: float = 5.0) -> str:
    """The credential check's optional line: never a failure, "not checked" when it can't read."""
    if missing(config, *WAZUH_INDEXER):
        return f"vulnerability index not checked: {NO_INDEXER}"
    try:
        with indexer_client(config, timeout=timeout) as client:
            _post(
                client,
                {"size": 0, "track_total_hits": False},
                time.monotonic() + timeout,
            )
    except _Stop as stop:
        return f"vulnerability index not checked: {stop.reason}"
    except OSError as exc:
        return f"vulnerability index not checked: {exc}"
    return "read the Wazuh indexer's vulnerability index"
