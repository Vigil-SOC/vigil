"""What the connected sources send, read from the findings themselves.

The console decides which columns, charts and filters to show from this
profile instead of from product names: an install with only a scoring model,
one with only SIEM and EDR alerts, and one with both each get the screens
their data can fill. Nothing here names a product. A capability is true when
some finding in the window carries that kind of data, except ``anomaly_scores``,
which is true when any finding ever carried a score: score history stays
reachable after a quiet month, and its screens show the window's emptiness.

Sources that observe Vigil itself (``probe`` and the other
``NOT_EVIDENCE_SOURCES``) are left out of every count.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping, Optional

from sqlalchemy import and_, cast, exists, func, literal, or_
from sqlalchemy.dialects.postgresql import JSONB

from core.findings.arrival_counts import is_evidence_source
from core.findings.demo_reads import parse_utc
from core.findings.source_evidence import normalize_source_evidence
from core.memory.source_tier import NOT_EVIDENCE_SOURCES
from core.storage.connection import get_db_manager
from core.storage.models import FederationSource, Finding, FindingMitrePrediction
from core.time import utcnow

PROFILE_WINDOWS = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "90d": timedelta(days=90),
    "all": None,
}
DEFAULT_WINDOW = "30d"

CAPABILITIES = (
    "anomaly_scores",
    "host_entities",
    "user_entities",
    "ip_entities",
    "mitre_techniques",
    "source_evidence",
    "rule_detections",
)

# entity_context keys that name each kind of entity. Ingest paths differ in
# spelling, so each capability reads every spelling the readers already accept.
HOST_KEYS = ("hostnames", "hostname", "host", "src_host", "dst_host", "device")
USER_KEYS = ("usernames", "users", "username", "user", "user_id", "account")
IP_KEYS = ("src_ip", "dst_ip", "dest_ip", "ip_address", "src_ips", "dst_ips")
# A finding a detection rule raised names it (core.detections.inventory.catalog).
RULE_KEYS = ("detection_rule", "rule_id", "rule_name", "rule", "search_name")

# Integration categories whose integrations enrich, notify or act, and never
# send findings. Any other enabled integration, or one with no descriptor (an
# extension), counts as a source that may send them.
NON_SOURCE_CATEGORIES = frozenset(
    {
        "Threat Intelligence",
        "Sandbox Analysis",
        "Communications",
        "Incident Management",
        "Forensics & Analysis",
        "Asset & CMDB",
        "Observability",
    }
)

_EMPTY_JSON = ("null", '""', "[]", "{}")


def window_bounds(
    window: str, now: Optional[datetime] = None
) -> Optional[tuple[datetime, datetime]]:
    """``[start, end)`` for a profile window, naive UTC like the columns; None for ``all``."""
    span = PROFILE_WINDOWS[window]
    if span is None:
        return None
    if now is None:
        now = utcnow()
    now = now.replace(tzinfo=None)
    return now - span, now


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.replace(tzinfo=None) - (value.utcoffset() or timedelta())
    return value.isoformat() + "Z"


def _present(key):
    """The finding's ``entity_context`` has ``key`` (a key, or a path tuple) with
    a non-empty value."""
    return Finding.entity_context[key].notin_(
        [cast(literal(empty), JSONB) for empty in _EMPTY_JSON]
    )


def _any_present(keys: Iterable[str]):
    return or_(*(_present(key) for key in keys))


def _exportable_evidence():
    """Stored source evidence with records or raw text to export, which
    ``normalize_source_evidence`` reads as available."""
    status = Finding.entity_context[("source_evidence", "status")].astext
    return and_(
        func.trim(status) == "available",
        _any_present([("source_evidence", "records"), ("source_evidence", "raw_text")]),
    )


def _capability_columns():
    has_mitre = exists().where(FindingMitrePrediction.finding_id == Finding.finding_id)
    return (
        func.count().filter(Finding.anomaly_score.isnot(None)).label("scored"),
        func.count().filter(_any_present(HOST_KEYS)).label("host_entities"),
        func.count().filter(_any_present(USER_KEYS)).label("user_entities"),
        func.count()
        .filter(
            or_(
                func.coalesce(func.cardinality(Finding.ip_addresses), 0) > 0,
                _any_present(IP_KEYS),
            )
        )
        .label("ip_entities"),
        func.count().filter(has_mitre).label("mitre_techniques"),
        func.count().filter(_exportable_evidence()).label("source_evidence"),
        func.count().filter(_any_present(RULE_KEYS)).label("rule_detections"),
    )


def source_rows(bounds: Optional[tuple[datetime, datetime]]) -> list[dict]:
    """One row per evidence source with findings in ``bounds``: counts per capability."""
    criteria = [Finding.data_source.notin_(sorted(NOT_EVIDENCE_SOURCES))]
    if bounds is not None:
        start, end = bounds
        criteria += [Finding.created_at >= start, Finding.created_at < end]
    with get_db_manager().session_scope() as session:
        rows = (
            session.query(
                Finding.data_source,
                func.count().label("findings"),
                func.max(Finding.created_at).label("last_seen"),
                *_capability_columns(),
            )
            .filter(and_(*criteria))
            .group_by(Finding.data_source)
            .all()
        )
        return [dict(row._mapping) for row in rows]


def _has_value(value: Any) -> bool:
    return value not in (None, "", [], {})


def _context_has(context: Any, keys: Iterable[str]) -> bool:
    return isinstance(context, Mapping) and any(
        _has_value(context.get(key)) for key in keys
    )


def rows_from_findings(
    findings: Iterable[Mapping[str, Any]],
    bounds: Optional[tuple[datetime, datetime]] = None,
) -> list[dict]:
    """``source_rows`` over finding dicts already read (demo mode), by the same rules."""
    rows: dict[str, dict] = {}
    for finding in findings:
        name = finding.get("data_source")
        if not name or not is_evidence_source(name):
            continue
        created = parse_utc(finding.get("created_at"))
        if bounds is not None and (
            created is None or not bounds[0] <= created < bounds[1]
        ):
            continue
        context = finding.get("entity_context")
        evidence = (
            context.get("source_evidence") if isinstance(context, Mapping) else None
        )
        row = rows.setdefault(
            name,
            {"data_source": name, "findings": 0, "last_seen": None, "scored": 0}
            | {capability: 0 for capability in CAPABILITIES[1:]},
        )
        row["findings"] += 1
        if created is not None and (
            row["last_seen"] is None or created > row["last_seen"]
        ):
            row["last_seen"] = created
        flags = {
            "scored": finding.get("anomaly_score") is not None,
            "host_entities": _context_has(context, HOST_KEYS),
            "user_entities": _context_has(context, USER_KEYS),
            "ip_entities": bool(finding.get("ip_addresses"))
            or _context_has(context, IP_KEYS),
            "mitre_techniques": bool(
                finding.get("mitre_predictions") or finding.get("predicted_techniques")
            ),
            "source_evidence": evidence is not None
            and normalize_source_evidence(evidence)["status"] == "available",
            "rule_detections": _context_has(context, RULE_KEYS),
        }
        for key, on in flags.items():
            row[key] += int(on)
    return list(rows.values())


def any_evidence_finding() -> bool:
    """Whether any finding from an evidence source exists, ever."""
    with get_db_manager().session_scope() as session:
        return (
            session.query(Finding.finding_id)
            .filter(Finding.data_source.notin_(sorted(NOT_EVIDENCE_SOURCES)))
            .limit(1)
            .first()
            is not None
        )


def any_scored_finding() -> bool:
    """Whether any finding from an evidence source carries a score, ever."""
    with get_db_manager().session_scope() as session:
        return (
            session.query(Finding.finding_id)
            .filter(
                Finding.data_source.notin_(sorted(NOT_EVIDENCE_SOURCES)),
                Finding.anomaly_score.isnot(None),
            )
            .limit(1)
            .first()
            is not None
        )


def any_source_evidence() -> bool:
    """Whether any finding from an evidence source has exportable evidence, ever."""
    with get_db_manager().session_scope() as session:
        return (
            session.query(Finding.finding_id)
            .filter(
                Finding.data_source.notin_(sorted(NOT_EVIDENCE_SOURCES)),
                _exportable_evidence(),
            )
            .limit(1)
            .first()
            is not None
        )


def _sends_findings(integration_id: str) -> bool:
    from core.integrations._base.descriptor import get_descriptor

    descriptor = get_descriptor(integration_id)
    return descriptor is None or descriptor.category not in NON_SOURCE_CATEGORIES


def enabled_sources() -> set[str]:
    """Enabled integrations that may send findings, and enabled federation sources.

    Booleans only: no integration config leaves this module.
    """
    from core.config import load_integrations_config

    names = {
        integration_id
        for integration_id in load_integrations_config()["enabled_integrations"]
        if _sends_findings(integration_id)
    }
    with get_db_manager().session_scope() as session:
        names.update(
            row[0]
            for row in session.query(FederationSource.source_id)
            .filter(FederationSource.enabled.is_(True))
            .all()
        )
    return {name for name in names if is_evidence_source(name)}


def has_any_source(enabled: Optional[set[str]] = None) -> bool:
    """A source is enabled, or an evidence source has sent a finding."""
    if enabled is None:
        enabled = enabled_sources()
    return bool(enabled) or any_evidence_finding()


def build_profile(
    window: str,
    rows: Iterable[Mapping[str, Any]],
    enabled: Iterable[str],
    any_finding: bool,
    bounds: Optional[tuple[datetime, datetime]] = None,
    scored_ever: bool = False,
    evidence_ever: bool = False,
) -> dict:
    """The response from per-source rows; pure, so every install shape is testable.
    ``scored_ever`` and ``evidence_ever`` cover history outside the window."""
    enabled = {name for name in enabled if is_evidence_source(name)}
    by_name = {
        row["data_source"]: row
        for row in rows
        if row.get("data_source") and is_evidence_source(row["data_source"])
    }
    capabilities = {name: False for name in CAPABILITIES}
    capabilities["anomaly_scores"] = scored_ever
    capabilities["source_evidence"] = evidence_ever
    sources = []
    for name in sorted(set(by_name) | enabled):
        row = by_name.get(name) or {}
        findings = int(row.get("findings") or 0)
        scored = int(row.get("scored") or 0)
        if scored:
            capabilities["anomaly_scores"] = True
        for capability in CAPABILITIES[1:]:
            if int(row.get(capability) or 0) > 0:
                capabilities[capability] = True
        sources.append(
            {
                "data_source": name,
                "findings": findings,
                "last_seen": _iso(row.get("last_seen")),
                "scored_share": (scored / findings) if findings else None,
                "enabled": name in enabled,
            }
        )
    return {
        "window": window,
        "window_start": _iso(bounds[0]) if bounds else None,
        "window_end": _iso(bounds[1]) if bounds else None,
        "sources": sources,
        "capabilities": capabilities,
        "has_any_source": bool(enabled) or bool(by_name) or any_finding,
    }


def source_profile(
    window: str = DEFAULT_WINDOW, now: Optional[datetime] = None
) -> dict:
    """The profile for ``window`` (a ``PROFILE_WINDOWS`` key)."""
    bounds = window_bounds(window, now)
    from core.config import is_demo_mode

    if is_demo_mode():
        from core.findings.demo_reads import load_demo

        findings, _ = load_demo()
        rows = rows_from_findings(findings, bounds)
        everything = rows_from_findings(findings)
        scored_ever = any(row["scored"] for row in everything)
        evidence_ever = any(row["source_evidence"] for row in everything)
        return build_profile(
            window, rows, set(), bool(everything), bounds, scored_ever, evidence_ever
        )
    rows = source_rows(bounds)
    enabled = enabled_sources()
    any_finding = bool(rows) or bool(enabled) or any_evidence_finding()
    scored_ever = any(row.get("scored") for row in rows) or any_scored_finding()
    evidence_ever = (
        any(row.get("source_evidence") for row in rows) or any_source_evidence()
    )
    return build_profile(
        window, rows, enabled, any_finding, bounds, scored_ever, evidence_ever
    )
