"""One read of a Prometheus text endpoint, and the checks on the settings it reads.

Shared by the collector (``services/api/metrics_facts.py``) and Test. Nothing the
endpoint says is put in an error: its text is its own, so a failure names a class.
"""

from __future__ import annotations

import asyncio
import math
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

import httpx
from prometheus_client.parser import text_string_to_metric_families

from core.integrations._base.descriptor import parse_collection_ids
from core.platform.url_safety import UrlSafetyError, validate_provider_url

MIN_INTERVAL = 15
DEFAULT_INTERVAL = 60
MAX_NAMES = 50
MAX_SERIES = 200
MAX_LABEL = 128
MAX_BYTES = 1_000_000
TIMEOUT = 10.0


class MetricsError(Exception):
    """A read that failed; ``error_kind`` is what ``kind_of`` reports."""

    def __init__(self, message: str, kind: str = "unknown"):
        super().__init__(message)
        self.error_kind = kind


def interval_of(config: Mapping[str, Any]) -> int:
    return max(MIN_INTERVAL, config.get("interval_seconds") or DEFAULT_INTERVAL)


def refusal(
    config: Mapping[str, Any], *, stored_token: bool
) -> Optional[Tuple[str, str]]:
    """The field these settings cannot be saved for and why, or None.
    ``stored_token``: one is already saved (a blank token field keeps it)."""
    url = str(config.get("url") or "").strip()
    if url:
        try:
            validate_provider_url(url, allow_loopback=True)
        except UrlSafetyError as exc:
            return "url", f"Metrics endpoint: the URL is refused ({exc})."
        if urlsplit(url).scheme != "https":
            if config.get("token"):
                return "url", (
                    "Metrics endpoint: a token is only sent over https. Use an "
                    "https URL, or leave the token empty."
                )
            if stored_token:
                return "url", (
                    "Metrics endpoint: a token is saved and is only sent over "
                    "https. Use an https URL, or remove this instance and add it "
                    "again without a token."
                )
    interval = config.get("interval_seconds")
    if interval not in (None, "") and (
        not str(interval).lstrip("-").isdigit() or int(interval) < MIN_INTERVAL
    ):
        return (
            "interval_seconds",
            f"Metrics endpoint: the interval is at least {MIN_INTERVAL} seconds.",
        )
    if len(parse_collection_ids(config.get("metric_names"))) > MAX_NAMES:
        return (
            "metric_names",
            f"Metrics endpoint: list at most {MAX_NAMES} metric names.",
        )
    return None


async def _fetch(url: str, token: Optional[str]) -> str:
    # A token travels only over https, and a redirect is never followed.
    # identity: a compressed body would be measured only after it is inflated.
    headers = {"Accept": "text/plain;version=0.0.4", "Accept-Encoding": "identity"}
    if token and urlsplit(url).scheme == "https":
        headers["Authorization"] = f"Bearer {token}"
    body = bytearray()
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as client:
        async with client.stream("GET", url, headers=headers) as resp:
            if resp.status_code != 200:
                kind = {401: "auth", 403: "auth", 429: "quota"}.get(
                    resp.status_code,
                    "upstream" if resp.status_code >= 500 else "config",
                )
                raise MetricsError(
                    f"the endpoint answered HTTP {resp.status_code}", kind
                )
            if resp.headers.get("content-encoding", "identity").lower() != "identity":
                raise MetricsError("the response is compressed", "config")
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise MetricsError("the response is over 1 MB", "config")
    return body.decode("utf-8", errors="replace")


def _clean(text: Any) -> str:
    # NUL cannot be stored in the facts' JSON.
    return str(text).replace("\x00", "")[:MAX_LABEL]


def _samples(text: str, names: frozenset) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        for family in text_string_to_metric_families(text):
            for sample in family.samples:
                name = sample.name
                # The parser renames a counter declared without _total.
                if name not in names and name == f"{family.name}_total":
                    name = family.name
                if name not in names:
                    continue
                if len(out) >= MAX_SERIES:
                    return out
                out.append(
                    {
                        "name": name,
                        "labels": {
                            _clean(k): _clean(v) for k, v in sample.labels.items()
                        },
                        # null for NaN and infinity: JSON has no such number
                        "value": sample.value if math.isfinite(sample.value) else None,
                    }
                )
    except ValueError as exc:
        raise MetricsError("the response is not Prometheus text", "upstream") from exc
    return out


async def _get(url: str, token: Optional[str]) -> str:
    try:
        await asyncio.to_thread(validate_provider_url, url, allow_loopback=True)
    except UrlSafetyError as exc:
        raise MetricsError(f"the URL is refused ({exc})", "config") from exc
    return await _fetch(url, token)


async def read(config: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The listed metrics' samples from the saved URL. Raises ``MetricsError``
    or an ``httpx`` error; the URL is checked again here, at every read."""
    url = str(config.get("url") or "").strip()
    names = frozenset(parse_collection_ids(config.get("metric_names")))
    # One bound over the address check and the read.
    text = await asyncio.wait_for(_get(url, config.get("token")), TIMEOUT)
    return await asyncio.to_thread(_samples, text, names)
