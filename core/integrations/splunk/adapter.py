"""Splunk federation adapter."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from datetime import timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from core.config import is_integration_enabled
from core.federation.adapters._base import (
    fresh_cursor,
    full_batch_cursor,
    parse_alert_time,
    parse_cursor_since,
)
from core.federation.contract import (
    FederationAdapter,
    FetchResult,
    register_adapter,
)
from core.integrations._base.config import resolve
from core.integrations._base.ids import (
    EXTERNAL_ID_MAX,
    FINDING_ID_MAX,
    fit_id,
    instance_prefix,
)
from core.integrations.splunk.descriptor import SPLUNK
from core.time import utcnow

logger = logging.getLogger(__name__)

# Search candidates ported from the original poller.py loop. We try the more
# specific notable index first, falling back to broader queries if it's empty
# (matching pre-federation behavior). Oldest first: when the window holds more
# than max_items events, the ones left out must be the newest (#1571).
# `fields *`: a REST search job returns only the fields its SPL names, so without
# it a notable's search-time fields (search_name, orig_sid, urgency, src...) are
# never extracted and the finding cannot name its saved search (#3791).
_QUERIES = [
    "index=notable | fields * | sort 0 _time | head {limit}",
    "index=security sourcetype=*:alert* | fields * | sort 0 _time | head {limit}",
    "`notable` | fields * | sort 0 _time | head {limit}",
]

_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    # Informational ranks below low, so a floor can tell it from a low finding.
    "info": "info",
    "informational": "info",
}


class SplunkAdapter:
    def __init__(self, instance: Optional[str] = None) -> None:
        # An instance (#5353) is its own source: its id names the source,
        # its findings' data_source and the label in their ids.
        self._instance = instance
        self.name = self.integration_id = instance or "splunk"
        self._service = None

    def is_configured(self) -> bool:
        return is_integration_enabled(self.integration_id)

    def default_interval(self) -> int:
        return 300  # 5 min — SIEM cadence

    def _get_service(self):
        if self._service is not None:
            return self._service
        if not self.is_configured():
            return None
        from core.integrations.splunk.client import SplunkService

        # A configured source whose service cannot be built is failing, not
        # empty: let the error reach the runner so the cursor is kept.
        # resolve() reads the password from the secrets store; unset fields are None.
        cfg = resolve(SPLUNK, self.integration_id)
        self._service = SplunkService(
            server_url=cfg["server_url"] or "",
            username=cfg["username"] or "",
            password=cfg["password"] or "",
            verify_ssl=cfg["verify_ssl"],
            ca_cert_path=cfg["ca_cert_path"],
            integration_id=self.integration_id,
        )
        return self._service

    async def fetch(
        self,
        *,
        cursor: Dict[str, Any],
        max_items: int,
    ) -> FetchResult:
        svc = self._get_service()
        if svc is None:
            return FetchResult(findings=[], cursor=fresh_cursor())

        # Taken before the fetch: the cursor never moves past this instant.
        now = utcnow()
        # Use cursor's last_poll_at when available; otherwise "now" sentinel
        # (no cold-start backfill — federation MVP design).
        last = parse_cursor_since(cursor)
        if last is not None:
            # Absolute epoch seconds: a relative "-Nm" is rounded up to the
            # minute, which widens the window behind a mid-minute cursor and
            # can re-read the same oldest page forever on a full batch.
            earliest_time = f"{last.replace(tzinfo=timezone.utc).timestamp():.3f}"
        else:
            # First run: tiny window so we don't replay history.
            earliest_time = "-1m"
            last = now - timedelta(minutes=1)

        # search() raises on any error, so a query failed if it raised. An empty
        # result ran and found nothing; it falls through, since on non-ES installs
        # `index=notable` is empty by design and the fallbacks must be reached.
        # A failed query fails the tick (the runner keeps the cursor and records
        # last_error), else a fallback's results would hide the events it missed.
        # The one exception is the last query: the `notable` macro is undefined
        # without Enterprise Security, so it fails at job creation there. As a
        # last resort after empty queries it cannot discard anything.
        events = []
        for i, query_tmpl in enumerate(_QUERIES):
            query = query_tmpl.format(limit=max_items)
            try:
                # search() polls its job with time.sleep for up to SEARCH_DEADLINE_S.
                results = (
                    await asyncio.to_thread(
                        svc.search,
                        query=query,
                        earliest_time=earliest_time,
                        latest_time="now",
                        max_count=max_items,
                    )
                ).results
            except Exception as e:
                logger.warning("Splunk query failed (%s): %s", query, e)
                if i < len(_QUERIES) - 1:
                    raise RuntimeError(f"Splunk: query failed ({query}): {e}") from e
                continue
            if results:
                events = results
                break

        events = events[:max_items]
        findings = []
        for event in events:
            f = _splunk_event_to_finding(event, self._instance)
            if f is not None:
                findings.append(f)

        # A full batch may have left newer events behind: stop at the newest
        # returned _time; the next tick re-reads it and dedup absorbs it.
        cursor_out = len(events) >= max_items and full_batch_cursor(
            [parse_alert_time(e.get("_time")) for e in events],
            start=last,
            now=now,
            source=self.name,
            count=len(events),
            # Splunk selects earliest_time at whole seconds, so a stuck batch
            # must step a full second to leave it (#2909).
            step=timedelta(seconds=1),
        )
        return FetchResult(findings=findings, cursor=cursor_out or fresh_cursor())


def _splunk_event_to_finding(
    event: Dict[str, Any], instance: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    # The notable's own id first: `_cd` addresses one copy of the event in the
    # index, so a notable stored in two buckets would become two findings (#6684).
    raw_id = str(
        _one(event.get("source_event_id"))
        or _one(event.get("source_guid"))
        or _one(event.get("event_id"))
        or _one(event.get("_cd"))
        or uuid.uuid4().hex
    )
    external_id = fit_id("", raw_id, EXTERNAL_ID_MAX)
    finding_id = fit_id(instance_prefix("splunk-", instance), raw_id, FINDING_ID_MAX)

    severity_raw = (event.get("urgency") or event.get("severity") or "medium").lower()
    severity = _SEVERITY_MAP.get(severity_raw, "medium")

    entity_context: Dict[str, Any] = {
        "src_ips": [],
        "dest_ips": [],
        "hostnames": [],
        "usernames": [],
    }
    for f in ("src_ip", "src", "source_ip"):
        if event.get(f):
            entity_context["src_ips"].append(event[f])
    for f in ("dest_ip", "dest", "destination_ip"):
        if event.get(f):
            entity_context["dest_ips"].append(event[f])
    for f in ("host", "hostname", "src_host", "dest_host"):
        if event.get(f):
            entity_context["hostnames"].append(event[f])
    for f in ("user", "username", "src_user"):
        if event.get(f):
            entity_context["usernames"].append(event[f])

    return {
        "finding_id": finding_id,
        "data_source": instance or "splunk",
        "external_id": external_id,
        "timestamp": event.get("_time") or utcnow().isoformat(),
        "severity": severity,
        "title": event.get("search_name") or event.get("rule_name") or "Splunk Alert",
        "description": event.get("description") or event.get("_raw", "")[:500],
        "entity_context": entity_context,
        "raw_data": event,
        "anomaly_score": None,
        # Splunk names the techniques but gives no confidence: store null.
        "mitre_predictions": _mitre_from_annotations(event),
    }


def _one(value: Any) -> Any:
    """A scalar from a field Splunk may return multivalue (a list): str() of a
    list would put brackets in the id. Empty values read as absent."""
    while isinstance(value, (list, tuple)):
        value = next((v for v in value if v not in (None, "", [], ())), None)
    return value or None


# ES detection annotations: Vigil has no captured notable, so every documented
# form is read and the union kept. A present but unreadable annotation warns
# once per search, since that is the only sign the forms were read wrongly.
_TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
_MITRE_FIELDS = ("annotations.mitre_attack", "annotations.mitre_attack{}")
_MITRE_SUBFIELD = "annotations.mitre_attack."
_warned_annotation_keys: Set[str] = set()


class _Unreadable(ValueError):
    pass


def _annotation_tokens(value: Any) -> List[str]:
    """Non-empty comma-separated tokens of a string or list of strings."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise _Unreadable(type(value).__name__)
    return [t.strip().upper() for v in value for t in v.split(",") if t.strip()]


def _mitre_from_annotations(event: Dict[str, Any]) -> Dict[str, Optional[float]]:
    """ATT&CK technique ids from a notable's ``mitre_attack`` annotation.

    Never raises: an unreadable annotation gives no techniques and a warning.
    """
    found: List[str] = []  # annotation fields present, for the warning
    tokens: List[str] = []
    unreadable = False
    try:
        for field in _MITRE_FIELDS:
            if field in event:
                found.append(field)
                try:
                    tokens += _annotation_tokens(event[field])
                except _Unreadable:
                    unreadable = True
        # Enrichment sub-fields are not parsed, only noticed.
        found += [k for k in event if k.startswith(_MITRE_SUBFIELD) and event[k]]

        raw = event.get("annotations")
        if isinstance(raw, str) and raw.strip():
            try:
                decoded = json.loads(raw)
            except ValueError:
                decoded = None
            if not isinstance(decoded, dict):
                found.append("annotations")
                unreadable = True
            elif "mitre_attack" in decoded:
                found.append("annotations")
                try:
                    tokens += _annotation_tokens(decoded["mitre_attack"])
                except _Unreadable:
                    unreadable = True
        elif raw is not None and not isinstance(raw, str):
            found.append("annotations")
            unreadable = True
    except Exception:  # never let one notable fail its batch
        unreadable = True

    techniques: Dict[str, Optional[float]] = {
        t: None for t in tokens if _TECHNIQUE_ID.fullmatch(t)
    }
    # Silent when nothing is present or the values are empty.
    subfield = any(f.startswith(_MITRE_SUBFIELD) for f in found)
    if not techniques and (unreadable or tokens or subfield):
        _warn_unreadable(event, found)
    return techniques


def _warn_unreadable(event: Dict[str, Any], fields: List[str]) -> None:
    # Keyed per search, not per title: fallback-query events share "Splunk Alert".
    key = str(
        event.get("search_name")
        or event.get("rule_name")
        or event.get("sourcetype")
        or "unknown"
    )
    if key in _warned_annotation_keys:
        return
    _warned_annotation_keys.add(key)
    logger.warning(
        "Splunk %r: ATT&CK annotation in %s gave no readable technique ids; "
        "ingesting without them (warned once per search)",
        key,
        ", ".join(fields) or "event",
    )


def _factory(instance: Optional[str] = None) -> FederationAdapter:
    """The base source, or with ``instance`` that instance's own source (#5353)."""
    return SplunkAdapter(instance)


register_adapter("splunk", _factory)
