"""HTTP feed federation adapter: polls one endpoint speaking contract version 1.

The contract is published in ``docs/http-feed.md``. Vigil, never the feed,
builds the finding id, sets the source and computes the flow digest, so a feed
cannot reuse or suppress another source's findings.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx

from core.config import is_integration_enabled
from core.federation.adapters._base import parse_alert_time
from core.federation.contract import FederationAdapter, FetchResult, register_adapter
from core.findings import netflow_describe
from core.findings.source_evidence import evidence_with_digest
from core.integrations._base.config import resolve
from core.integrations._base.ids import FINDING_ID_MAX, fit_id, instance_prefix
from core.integrations._base.proxy import integration_proxy
from core.integrations.http_feed.descriptor import HTTP_FEED
from core.integrations.integration_bridge_service import LABEL
from core.platform.url_safety import UrlSafetyError, validate_provider_url

CONTRACT = 1
MAX_BODY = 10 * 1024 * 1024
MAX_LIMIT = 500
MAX_CURSOR = 1024
MAX_ID = 200
TITLE_MAX = 200
DESCRIPTION_MAX = 500  # as elastic/ingestion.py caps alert text
TIMEOUT = httpx.Timeout(30.0, connect=10.0)
SEVERITIES = ("low", "medium", "high", "critical")
# An instance label (integration_bridge_service.LABEL) and its hyphen.
_LABEL_LED = re.compile(rf"(?:{LABEL.pattern})-")


class FeedError(Exception):
    """A refused fetch; ``error_kind`` is read by federation.error_kind."""

    def __init__(self, message: str, kind: str = "upstream") -> None:
        super().__init__(message)
        self.error_kind = kind


def _text(value: Any, cap: int) -> Tuple[bool, Optional[str]]:
    """(ok, text cut to ``cap``); a non-string is not ok."""
    if value is None:
        return True, None
    if not isinstance(value, str):
        return False, None
    return True, value.strip()[:cap] or None


def _number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _mitre(value: Any) -> Tuple[bool, Dict[str, Any]]:
    """A ``{technique: score or null}`` map or a list of technique ids."""
    if value is None:
        return True, {}
    if isinstance(value, list) and all(isinstance(t, str) for t in value):
        return True, {t: None for t in value}
    if isinstance(value, dict) and all(
        isinstance(k, str) and (v is None or _number(v)) for k, v in value.items()
    ):
        return True, dict(value)
    return False, {}


class HTTPFeedAdapter:
    def __init__(self, instance: Optional[str] = None) -> None:
        self._instance = instance
        self.name = instance or "http-feed"
        # The registry matches an instance's base on this (instance_sources).
        self.integration_id = instance or "http-feed"
        self._checked: Optional[Tuple[str, str]] = None  # (url, sanitized)

    def is_configured(self) -> bool:
        return is_integration_enabled(self.integration_id)

    def default_interval(self) -> int:
        return 60

    def _url(self, url: Any) -> str:
        """The feed URL, validated once per saved value: https only; private
        addresses allowed (a feed beside Vigil), cloud metadata not."""
        if not isinstance(url, str) or not url.strip():
            raise FeedError("no feed URL is saved", "config")
        if self._checked and self._checked[0] == url:
            return self._checked[1]
        try:
            safe = validate_provider_url(
                url, allow_loopback=True, allowed_schemes=("https",)
            )
        except UrlSafetyError as e:
            raise FeedError(f"feed URL refused: {e}", "config") from e
        self._checked = (url, safe.sanitized)
        return safe.sanitized

    def _settings(self) -> Tuple[Dict[str, Any], str, Optional[str]]:
        config = resolve(HTTP_FEED, self.integration_id)
        # The integration's one proxy block serves every feed, as for Elastic.
        return config, self._url(config.get("url")), integration_proxy(HTTP_FEED.id)

    async def _page(
        self, client: httpx.AsyncClient, url: str, cursor: str, limit: int
    ) -> Dict[str, Any]:
        params = {"cursor": cursor, "limit": str(limit)}
        async with client.stream("GET", url, params=params) as resp:
            if 300 <= resp.status_code < 400:
                raise FeedError(
                    f"feed answered with a redirect ({resp.status_code}); "
                    "redirects are not followed",
                    "config",
                )
            resp.raise_for_status()  # 401/403 -> auth, 5xx -> upstream
            length = resp.headers.get("content-length") or "0"
            if not length.isdigit() or int(length) > MAX_BODY:
                raise FeedError(
                    "feed response is over 10 MB or its length is unreadable"
                )
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_BODY:
                    raise FeedError("feed response is over 10 MB")
        try:
            page = json.loads(bytes(body))
        except ValueError as e:
            raise FeedError("feed response is not JSON") from e
        if not isinstance(page, dict):
            raise FeedError("feed response is not a JSON object")
        if page.get("contract") != CONTRACT or isinstance(page.get("contract"), bool):
            raise FeedError(f"feed does not speak contract {CONTRACT}")
        nxt, findings = page.get("next_cursor"), page.get("findings", [])
        if not isinstance(nxt, str) or not nxt or len(nxt) > MAX_CURSOR:
            raise FeedError("next_cursor must be a non-empty string of at most 1 KB")
        if not isinstance(findings, list):
            raise FeedError("findings must be a list")
        if not isinstance(page.get("has_more", False), bool):
            raise FeedError("has_more must be a boolean")
        return page

    def _finding(self, rec: Any) -> Optional[Dict[str, Any]]:
        """One feed record as a finding, or None when it breaks the contract."""
        if not isinstance(rec, dict):
            return None
        feed_id, ts = rec.get("id"), rec.get("timestamp")
        if not isinstance(feed_id, str) or not feed_id.strip() or len(feed_id) > MAX_ID:
            return None
        if not isinstance(ts, str) or parse_alert_time(ts) is None:
            return None
        ok_t, title = _text(rec.get("title"), TITLE_MAX)
        ok_d, description = _text(rec.get("description"), DESCRIPTION_MAX)
        severity = rec.get("severity")
        if severity is not None:
            if not isinstance(severity, str) or severity.lower() not in SEVERITIES:
                return None
            severity = severity.lower()
        score = rec.get("anomaly_score")
        if score is not None and not (_number(score) and 0 <= score <= 1):
            return None
        ok_m, mitre = _mitre(rec.get("mitre_predictions"))
        context, links = rec.get("entity_context"), rec.get("evidence_links")
        if not (ok_t and ok_d and ok_m):
            return None
        if context is not None and not isinstance(context, dict):
            return None
        if links is not None and not isinstance(links, list):
            return None

        context = dict(context or {})
        # Vigil computes the digest; a feed's own is never trusted.
        context.pop("netflow_digest", None)
        evidence = rec.get("source_evidence", context.pop("source_evidence", None))
        if evidence is not None:
            if isinstance(evidence, dict) and "status" not in evidence:
                evidence = {**evidence, "status": "available"}
            envelope, digest = evidence_with_digest(evidence)
            context["source_evidence"] = envelope  # invalid is kept as invalid
            if digest is not None:
                context["netflow_digest"] = digest
                title = title or netflow_describe.title(digest, None, None)
                description = description or netflow_describe.description(
                    digest, None, None
                )

        feed_id = feed_id.strip()
        # On the base row an id led by "<label>-" would read as an instance's
        # (feed-alpha-1); "_" never starts a label, so the two cannot collide.
        local = (
            f"_{feed_id}"
            if not self._instance and _LABEL_LED.match(feed_id)
            else feed_id
        )
        return {
            "finding_id": fit_id(
                instance_prefix("feed-", self._instance), local, FINDING_ID_MAX
            ),
            "external_id": feed_id,
            "data_source": self.name,
            "timestamp": ts,
            "severity": severity,
            "title": title,
            "description": description,
            "anomaly_score": score,
            "mitre_predictions": mitre,
            "entity_context": context,
            "evidence_links": links,
        }

    async def fetch(self, *, cursor: Dict[str, Any], max_items: int) -> FetchResult:
        # Config and store reads, and the URL's one DNS check, are blocking.
        config, url, proxy = await asyncio.to_thread(self._settings)
        if not config.get("token"):
            raise FeedError("no bearer token is saved", "config")
        page_size = max(1, min(int(config.get("page_size") or 100), MAX_LIMIT))
        headers = {
            "Authorization": f"Bearer {config['token']}",
            "Accept": "application/json",
            "Vigil-Feed-Contract": str(CONTRACT),
        }
        stored = cursor.get("cursor") if isinstance(cursor, dict) else None
        async with httpx.AsyncClient(
            headers=headers,
            timeout=TIMEOUT,
            follow_redirects=False,
            proxy=proxy,
        ) as client:
            if not isinstance(stored, str) or not stored:
                # First fetch: from now, no backfill. Anything sent is ignored.
                page = await self._page(client, url, "latest", page_size)
                return FetchResult(cursor={"cursor": page["next_cursor"]})
            findings: List[Dict[str, Any]] = []
            dropped = 0
            while True:
                limit = min(page_size, max(max_items - len(findings) - dropped, 1))
                page = await self._page(client, url, stored, limit)
                for rec in page["findings"]:
                    try:
                        finding = self._finding(rec)
                    except Exception:  # noqa: BLE001 - one record never fails the page
                        finding = None
                    if finding is None:
                        dropped += 1
                    else:
                        findings.append(finding)
                stored = page["next_cursor"]
                # An empty page ends the pass even with has_more, so a feed that
                # never drains cannot hold the loop.
                if (
                    not page.get("has_more")
                    or not page["findings"]
                    or len(findings) + dropped >= max_items
                ):
                    break
        return FetchResult(
            findings=findings, cursor={"cursor": stored}, dropped=dropped
        )


def _factory(instance: Optional[str] = None) -> FederationAdapter:
    """The base feed, or with ``instance`` that instance's own feed (#5353)."""
    return HTTPFeedAdapter(instance)


register_adapter("http-feed", _factory)
