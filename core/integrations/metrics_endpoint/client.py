"""Read one metrics endpoint: Prometheus text exposition, the listed names only (#5653).

The text is remote: label values are cut to 128 characters, at most 200 series
are kept, and the body is refused past 1 MB. Sample timestamps are ignored. A
token goes only over https, and redirects are never followed.
"""

from __future__ import annotations

import asyncio
import math
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

import httpx

from core.federation.error_kind import kind_of
from core.integrations._base.descriptor import parse_collection_ids
from core.integrations.metrics_endpoint.descriptor import (
    DEFAULT_INTERVAL,
    MIN_INTERVAL,
)

MAX_NAMES = 50
MAX_SERIES = 200
MAX_BYTES = 1024 * 1024
MAX_LABEL = 128
TIMEOUT = 10.0
_NAME = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]*")


class MetricsReadError(Exception):
    """A read that failed; ``error_kind`` is what ``kind_of`` reports."""

    def __init__(self, message: str, kind: str = "unknown") -> None:
        super().__init__(message)
        self.error_kind = kind


def metric_names(raw: Any) -> Tuple[str, ...]:
    """The saved comma-separated names, blanks and repeats dropped, in order."""
    return tuple(dict.fromkeys(parse_collection_ids(raw)))


def interval_of(config: Mapping[str, Any]) -> int:
    value = config.get("interval_seconds")
    try:
        value = int(value) if value not in (None, "") else DEFAULT_INTERVAL
    except (TypeError, ValueError):
        value = DEFAULT_INTERVAL
    return max(MIN_INTERVAL, value)


def check_url(url: Any) -> str:
    """The URL, stripped, if it is safe to read; raises ``MetricsReadError``.

    A private or loopback address is allowed (an enclave's exporters are on
    one); the cloud metadata address is not.
    """
    from core.platform.url_safety import UrlSafetyError, validate_provider_url

    url = str(url or "").strip()
    if not url:
        raise MetricsReadError("no URL is saved", "config")
    try:
        validate_provider_url(url, allow_loopback=True)
    except UrlSafetyError as exc:
        raise MetricsReadError(f"the URL is refused: {exc}", "config") from exc
    return url


def save_refusal(
    config: Mapping[str, Any], *, stored_token: bool, url_changed: bool
) -> Optional[str]:
    """Why these settings cannot be saved, or None. ``stored_token``: one is
    already saved (a blank token field keeps it)."""
    names = metric_names(config.get("metric_names"))
    if not names:
        return "name at least one metric to keep"
    if len(names) > MAX_NAMES:
        return f"name at most {MAX_NAMES} metrics ({len(names)} given)"
    bad = [n for n in names if not _NAME.fullmatch(n)]
    if bad:
        return f"{bad[0][:64]!r} is not a metric name"
    raw = config.get("interval_seconds")
    if raw not in (None, ""):
        try:
            if int(raw) < MIN_INTERVAL:
                return f"the interval must be at least {MIN_INTERVAL} seconds"
        except (TypeError, ValueError):
            return "the interval must be a whole number of seconds"
    url = str(config.get("url") or "").strip()
    if url_changed:
        try:
            check_url(url)
        except MetricsReadError as exc:
            return str(exc)
    if urlsplit(url).scheme != "https":
        if config.get("token"):
            return "a token is only sent over https: use an https URL, or leave the token empty"
        if stored_token:
            return (
                "a token is saved and is only sent over https: use an https URL, "
                "or remove this instance and add it again without a token"
            )
    return None


def _value(v: float) -> Any:
    # jsonb holds no NaN or infinity: those keep their exposition spelling.
    if math.isnan(v):
        return "NaN"
    if math.isinf(v):
        return "+Inf" if v > 0 else "-Inf"
    return v


def parse(text: str, names: Tuple[str, ...]) -> List[Dict[str, Any]]:
    """The samples whose name is listed, at most ``MAX_SERIES``, timestamps dropped."""
    from prometheus_client.parser import text_string_to_metric_families

    wanted = set(names)
    out: List[Dict[str, Any]] = []
    try:
        for family in text_string_to_metric_families(text):
            for s in family.samples:
                if s.name not in wanted:
                    continue
                if len(out) >= MAX_SERIES:
                    return out
                labels = {
                    k[:MAX_LABEL]: str(v)[:MAX_LABEL]
                    for k, v in sorted(s.labels.items())
                }
                out.append({"name": s.name, "labels": labels, "value": _value(s.value)})
    except ValueError as exc:
        raise MetricsReadError(
            "the endpoint did not answer in Prometheus text format", "upstream"
        ) from exc
    return out


async def _fetch(url: str, token: Optional[str]) -> bytes:
    headers = {"Accept": "text/plain;version=0.0.4"}
    if token and urlsplit(url).scheme == "https":
        headers["Authorization"] = f"Bearer {token}"
    # No proxy from the environment: the address checked is the one read.
    async with httpx.AsyncClient(
        timeout=TIMEOUT, follow_redirects=False, trust_env=False
    ) as client:
        async with client.stream("GET", url, headers=headers) as resp:
            if resp.is_redirect:
                raise MetricsReadError(
                    f"the endpoint answered {resp.status_code} with a redirect, "
                    "which is not followed: save the final URL",
                    "config",
                )
            if resp.status_code >= 400:
                kind = kind_of(None, resp.status_code)
                raise MetricsReadError(
                    f"the endpoint answered HTTP {resp.status_code}",
                    kind if kind != "unknown" else "config",
                )
            declared = resp.headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > MAX_BYTES:
                raise MetricsReadError(_too_big(), "upstream")
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise MetricsReadError(_too_big(), "upstream")
            return bytes(body)


def _too_big() -> str:
    return f"the response is over {MAX_BYTES // (1024 * 1024)} MB and was refused"


async def read(config: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The listed samples at the saved URL; raises ``MetricsReadError``."""
    url = check_url(config.get("url"))
    names = metric_names(config.get("metric_names"))[:MAX_NAMES]
    if not names:
        raise MetricsReadError("no metric names are saved", "config")
    try:
        body = await asyncio.wait_for(_fetch(url, config.get("token")), TIMEOUT)
    except MetricsReadError:
        raise
    except asyncio.TimeoutError as exc:
        raise MetricsReadError(
            f"the endpoint did not answer within {TIMEOUT:.0f} s", "network"
        ) from exc
    except httpx.HTTPError as exc:
        raise MetricsReadError(
            f"the endpoint could not be reached ({type(exc).__name__})",
            kind_of(exc),
        ) from exc
    text = body.decode("utf-8", errors="replace")
    return await asyncio.to_thread(parse, text, names)
