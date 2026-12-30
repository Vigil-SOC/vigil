"""Analytics queries behind the /analytics endpoints.

Aggregations over findings, cases, and LLM interaction logs. Callers pass the
request-scoped ``Session``; nothing here commits — the unit of work owns that.
"""

import logging
import math
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import Text, and_
from sqlalchemy import case as sql_case
from sqlalchemy import column, func, literal, literal_column, select, text, true
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from core.agents.run_record import FIRST_TERMINAL
from core.auth.permissions import case_read_clause
from core.cases.closure import (
    KIND_PERSON,
    KIND_RUN,
    NEITHER_KINDS,
    NOT_REAL_CATEGORIES,
    closer_kind,
    closure_says_real,
    says_false,
)
from core.config import get_settings
from core.ingestion.sample_alerts import practice_case_sql
from core.llm.providers.registry import get_registry, infer_provider_type
from core.memory.source_tier import NOT_EVIDENCE_SOURCES
from core.storage.call_bodies import BODY_RETENTION_DAYS
from core.storage.ip_address import FINDING_IP_KEYS
from core.storage.models import ApprovalAction as ApprovalActionRow
from core.storage.models import (
    Case,
    CaseClosureInfo,
    Finding,
    FindingMitrePrediction,
    WorkflowRun,
)
from core.threat_intel.mitre_lookup import get_time_range, resolve_technique

logger = logging.getLogger(__name__)

# Every character Python's str.isspace() matches (all below U+3001), so btrim
# in SQL removes what str.strip() does (a tab, a no-break space), not only the
# ASCII space.
_PYTHON_WHITESPACE = "".join(c for c in map(chr, range(0x3001)) if c.isspace())


def _strip(value):
    """``value.strip()`` in SQL."""
    return func.btrim(value, _PYTHON_WHITESPACE)


def _folded(value):
    """``value.strip().lower()`` in SQL."""
    return func.lower(_strip(value))


# Sources and severities as the ingest paths spell them can differ in case and
# surrounding space (" SPLUNK ", "High"); every read below folds them first, so
# one source or severity is one row.
_SOURCE = _folded(Finding.data_source)
_SEVERITY = _folded(Finding.severity)

# Known-answer probes (#923) and the other sources that observe Vigil itself,
# not the estate: out of the headline totals, the trend buckets and the
# severity, source, entity, heatmap and technique breakdowns, so those add up
# to the total.
_EVIDENCE_ONLY = _SOURCE.notin_(sorted(NOT_EVIDENCE_SOURCES))

# Each kind of entity, by every entity_context key the ingest paths spell it
# with, scalar or list. The address keys are the ones findings.ip_addresses
# reads.
ENTITY_TYPES = {
    **dict.fromkeys(
        ("hostnames", "hostname", "host", "src_host", "dst_host", "device"), "host"
    ),
    **dict.fromkeys(FINDING_IP_KEYS, "ip"),
    **dict.fromkeys(
        ("usernames", "users", "username", "user", "user_id", "account"), "user"
    ),
}

SEVERITY_COLORS = {
    "critical": "#d32f2f",
    "high": "#f57c00",
    "medium": "#fbc02d",
    "low": "#388e3c",
    "informational": "#757575",
}

# The metrics that count cases, None for a caller without cases.read.
CASE_METRICS = (
    "totalCases",
    "avgResponseTime",
    "falsePositiveRate",
    "casesChange",
    "responseTimeChange",
    "falsePositiveChange",
    "restrictedNotCounted",
)


def _percent_change(now: float, before: float) -> float:
    return round(((now - before) / before * 100) if before > 0 else 0, 1)


def _findings_in(db: Session, start_time: datetime, end_time: datetime) -> int:
    return (
        db.query(func.count(Finding.finding_id))
        .filter(Finding.created_at.between(start_time, end_time), _EVIDENCE_ONLY)
        .scalar()
        or 0
    )


def _case_period(
    db: Session, start_time: datetime, end_time: datetime, readable
) -> Tuple[int, float, float]:
    """Cases created in the window: how many, the mean minutes to first
    analyst interaction, and the false-positive percent of those closed."""
    in_window = (Case.created_at.between(start_time, end_time), readable)
    total = db.query(func.count(Case.case_id)).filter(*in_window).scalar() or 0
    # float(): SQL AVG() returns Decimal, and subtracting a float from a Decimal
    # (the previous period has data, the current one none) raises TypeError.
    response = float(
        round(
            db.query(
                func.avg(func.extract("epoch", Case.updated_at - Case.created_at) / 60)
            )
            .filter(*in_window, Case.status != "new")
            .scalar()
            or 0,
            1,
        )
    )
    closed = (
        db.query(func.count(Case.case_id))
        .filter(*in_window, Case.status == "closed")
        .scalar()
        or 0
    )
    false_positives = (
        db.query(func.count(CaseClosureInfo.case_id)).join(
            Case, Case.case_id == CaseClosureInfo.case_id
        )
        # Closed only, as the denominator: a reopen may keep a category (#7004).
        .filter(
            *in_window,
            Case.status == "closed",
            CaseClosureInfo.closure_category.in_(NOT_REAL_CATEGORIES),
        ).scalar()
        or 0
    )
    rate = round((false_positives / closed * 100) if closed > 0 else 0, 1)
    return total, response, rate


def calculate_metrics(
    db: Session,
    start_time: datetime,
    end_time: datetime,
    prev_start: datetime,
    prev_end: datetime,
    readable=None,
    *,
    cases: bool = True,
) -> Dict[str, Any]:
    """Calculate key SOC metrics and their period-over-period changes.

    Cases are those ``readable`` (the caller's read rule by default) admits;
    ``restrictedNotCounted`` is how many it left out, over every case (#4356).
    With ``cases`` False no case is read and each of ``CASE_METRICS`` is None.
    """
    total_findings = _findings_in(db, start_time, end_time)
    metrics: Dict[str, Any] = {
        "totalFindings": total_findings,
        "findingsChange": _percent_change(
            total_findings, _findings_in(db, prev_start, prev_end)
        ),
    }
    if not cases:
        return {**metrics, **dict.fromkeys(CASE_METRICS)}

    readable = case_read_clause() if readable is None else readable
    total_cases, response, fp_rate = _case_period(db, start_time, end_time, readable)
    prev_cases, prev_response, prev_fp_rate = _case_period(
        db, prev_start, prev_end, readable
    )
    return {
        **metrics,
        "totalCases": total_cases,
        "avgResponseTime": response,
        "falsePositiveRate": fp_rate,
        "casesChange": _percent_change(total_cases, prev_cases),
        "responseTimeChange": _percent_change(response, prev_response),
        "falsePositiveChange": round(fp_rate - prev_fp_rate, 1),
        "restrictedNotCounted": db.query(func.count(Case.case_id))
        .filter(~readable)
        .scalar()
        or 0,
    }


_BUCKET_COUNTS = {"24h": 24, "7d": 28}


def get_time_series_data(
    db: Session,
    start_time: datetime,
    end_time: datetime,
    time_range: str,
    readable=None,
    *,
    cases: bool = True,
) -> List[Dict[str, Any]]:
    """Get time series data for findings, cases (those ``readable`` admits, the
    caller's read rule by default; None each with ``cases`` False), and alerts.
    Each bucket runs from ``timestamp`` to ``end``, the next bucket's start."""
    readable = case_read_clause() if readable is None else readable
    bucket_count = _BUCKET_COUNTS.get(time_range, 30)
    window = end_time - start_time

    time_series = []
    current_time = start_time

    for i in range(1, bucket_count + 1):
        bucket_end = start_time + window * i / bucket_count

        findings_count = (
            db.query(func.count(Finding.finding_id))
            .filter(
                Finding.created_at.between(current_time, bucket_end), _EVIDENCE_ONLY
            )
            .scalar()
            or 0
        )

        cases_count = (
            (
                db.query(func.count(Case.case_id))
                .filter(Case.created_at.between(current_time, bucket_end), readable)
                .scalar()
                or 0
            )
            if cases
            else None
        )

        # Alerts are high/critical severity findings
        alerts_count = (
            db.query(func.count(Finding.finding_id))
            .filter(
                and_(
                    Finding.created_at.between(current_time, bucket_end),
                    _SEVERITY.in_(["high", "critical"]),
                    _EVIDENCE_ONLY,
                )
            )
            .scalar()
            or 0
        )

        time_series.append(
            {
                "timestamp": current_time.isoformat(),
                "end": bucket_end.isoformat(),
                "findings": findings_count,
                "cases": cases_count,
                "alerts": alerts_count,
            }
        )

        current_time = bucket_end

    return time_series


def get_severity_distribution(
    db: Session, start_time: datetime, end_time: datetime
) -> List[Dict[str, Any]]:
    """Get distribution of findings by severity, case and space folded."""
    severity = func.nullif(_SEVERITY, "")
    return severity_rows(
        db.query(severity, func.count(Finding.finding_id))
        .filter(Finding.created_at.between(start_time, end_time), _EVIDENCE_ONLY)
        .group_by(severity)
        .all()
    )


def severity_rows(counts: Iterable[Tuple[Optional[str], int]]) -> List[Dict[str, Any]]:
    """The severity distribution from (folded severity or None, count) rows."""
    return [
        {
            "name": severity.capitalize() if severity else "Unknown",
            "value": count,
            "color": SEVERITY_COLORS.get(severity or "", "#757575"),
        }
        for severity, count in counts
    ]


def get_top_alert_sources(
    db: Session, start_time: datetime, end_time: datetime, limit: int = 10
) -> List[Dict[str, Any]]:
    """Get top alert sources by finding count, case and space folded."""
    source = func.nullif(_SOURCE, "")
    top_sources = (
        db.query(source, func.count(Finding.finding_id))
        .filter(Finding.created_at.between(start_time, end_time), _EVIDENCE_ONLY)
        .group_by(source)
        .order_by(func.count(Finding.finding_id).desc(), source)
        .limit(limit)
        .all()
    )

    return [
        {"name": source or "Unknown", "count": count} for source, count in top_sources
    ]


def count_distinct_sources(
    db: Session, start_time: datetime, end_time: datetime
) -> int:
    """How many sources sent findings in the window, uncapped by the top list:
    the rows of ``get_top_alert_sources`` there would be with no limit."""
    return (
        db.query(func.count(func.distinct(_SOURCE)))
        .filter(Finding.created_at.between(start_time, end_time), _EVIDENCE_ONLY)
        .scalar()
        or 0
    )


def get_affected_entities(
    db: Session, start_time: datetime, end_time: datetime, limit: int = 15
) -> List[Dict[str, Any]]:
    """The riskiest hosts, IP addresses and users the findings name: up to
    ``limit`` of each, each with its ``type``."""

    # Only counted entity fields leave the database. Loading whole findings here
    # moved every row's stored evidence to the API for each read: 9 s on 34,000
    # findings. A list value (``hostnames``) counts each entry, and a finding
    # naming one entity under two keys (``hostname``, ``hostnames``) counts once.
    context = sql_case(
        (func.jsonb_typeof(Finding.entity_context) == "object", Finding.entity_context),
        else_=literal_column("'{}'::jsonb"),
    )
    field = (
        func.jsonb_each(context)
        .table_valued(column("key", Text), column("value", JSONB))
        .lateral()
    )
    items = sql_case(
        (func.jsonb_typeof(field.c.value) == "array", field.c.value),
        else_=func.jsonb_build_array(field.c.value),
    )
    item = (
        func.jsonb_array_elements_text(items)
        .table_valued(column("value", Text))
        .lateral()
    )
    kind = sql_case(
        *((field.c.key == key, literal(type_)) for key, type_ in ENTITY_TYPES.items())
    )
    entity = func.nullif(_strip(item.c.value), "")
    rows = (
        db.query(
            _SEVERITY,
            kind,
            entity,
            func.count(func.distinct(Finding.finding_id)),
        )
        .select_from(Finding)
        .join(field, true())
        .join(item, true())
        .filter(
            Finding.created_at.between(start_time, end_time),
            _EVIDENCE_ONLY,
            field.c.key.in_(sorted(ENTITY_TYPES)),
            entity.isnot(None),
        )
        .group_by(_SEVERITY, kind, entity)
        .all()
    )
    by_type: Dict[str, List[Tuple[Optional[str], Any, int]]] = {}
    for severity, type_, value, findings in rows:
        by_type.setdefault(type_, []).append((severity, value, findings))
    return [
        {**ranked, "type": type_}
        for type_, typed in sorted(by_type.items())
        for ranked in rank_entities(typed, limit)
    ]


def rank_entities(
    rows: Iterable[Tuple[Optional[str], Any, int]], limit: int
) -> List[Dict[str, Any]]:
    """The riskiest entities from (finding severity, entity value, sightings) rows.
    A severity is case and space folded here too: callers group by the stored one."""
    severities: Dict[str, Dict[str, int]] = {}
    counts: Dict[str, int] = {}
    for severity, value, sightings in rows:
        if not value or value == "null":
            continue
        entity = str(value)
        by_severity = severities.setdefault(
            entity, {"critical": 0, "high": 0, "medium": 0, "low": 0}
        )
        counts[entity] = counts.get(entity, 0) + sightings
        severity = (severity or "").strip().lower() or "low"
        if severity in by_severity:
            by_severity[severity] += sightings

    entities = [
        {
            "entity": entity,
            "count": counts[entity],
            **by_severity,
            "riskScore": (
                by_severity["critical"] * 10
                + by_severity["high"] * 5
                + by_severity["medium"] * 2
                + by_severity["low"]
            ),
        }
        for entity, by_severity in severities.items()
    ]
    entities.sort(key=lambda e: (-e["riskScore"], e["entity"]))
    return entities[:limit]


def get_attack_time_heatmap(
    db: Session, start_time: datetime, end_time: datetime
) -> List[Dict[str, Any]]:
    """Get attack time heatmap data (hour of day x day of week).

    Binned in SQL on ``Finding.timestamp``. That column is nullable (LogLM
    ingest leaves it NULL when a row has no event time), and an undated
    finding has no hour or weekday to land in, so it is left out of the grid.
    """

    # isodow is Monday=1 .. Sunday=7; minus one (below) matches Python's
    # weekday(). Plain dow would put Sunday at 0.
    day_col = func.extract("isodow", Finding.timestamp).label("isodow")
    hour_col = func.extract("hour", Finding.timestamp).label("hour")
    rows = (
        db.query(
            day_col,
            hour_col,
            func.count().label("count"),
            func.count().filter(_SEVERITY == "critical").label("critical"),
            func.count().filter(_SEVERITY == "high").label("high"),
        )
        .filter(
            Finding.created_at.between(start_time, end_time),
            Finding.timestamp.isnot(None),
            _EVIDENCE_ONLY,
        )
        .group_by(day_col, hour_col)
        .all()
    )

    return heatmap_cells(
        {
            (int(row.isodow) - 1, int(row.hour)): (row.count, row.critical, row.high)
            for row in rows
        }
    )


_DAY_NAMES = (
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
)


def heatmap_cells(
    counts: Dict[Tuple[int, int], Tuple[int, int, int]],
) -> List[Dict[str, Any]]:
    """The 7 x 24 grid from (weekday, Monday 0; hour) -> (findings, critical,
    high); a cell not in ``counts`` is zero."""
    cells = []
    for day, day_name in enumerate(_DAY_NAMES):
        for hour in range(24):
            count, critical, high = counts.get((day, hour), (0, 0, 0))
            cells.append(
                {
                    "day": day_name,
                    "dayNum": day,
                    "hour": hour,
                    "count": count,
                    "critical": critical,
                    "high": high,
                    "intensity": count,  # For heatmap color intensity
                }
            )
    return cells


def get_mitre_technique_distribution(
    db: Session, start_time: datetime, end_time: datetime, limit: int = 10
) -> List[Dict[str, Any]]:
    """Get distribution of MITRE ATT&CK techniques from findings.

    Counts child-table rows only. Nested / list-shaped JSONB maps were never a
    findings column contract; numeric ``{key: confidence}`` values are what
    create/update persist and what the backfill copies.
    """

    rows = (
        db.query(
            FindingMitrePrediction.technique_id,
            func.count(FindingMitrePrediction.finding_id),
        )
        .join(Finding, Finding.finding_id == FindingMitrePrediction.finding_id)
        .filter(Finding.created_at.between(start_time, end_time), _EVIDENCE_ONLY)
        .group_by(FindingMitrePrediction.technique_id)
        .order_by(
            func.count(FindingMitrePrediction.finding_id).desc(),
            FindingMitrePrediction.technique_id,
        )
        .limit(limit)
        .all()
    )

    return technique_rows(rows)


def technique_rows(rows: Iterable[Tuple[str, int]]) -> List[Dict[str, Any]]:
    """The technique distribution from (technique id, findings) rows, busiest
    first; an id that resolves to nothing is left out."""
    techniques_list = []
    for tech_id, count in rows:
        resolved_id, name, tactic = resolve_technique(tech_id)
        if not resolved_id:
            continue
        techniques_list.append(
            {
                "techniqueId": resolved_id,
                "techniqueName": name,
                "tactic": tactic,
                "count": count,
            }
        )

    return techniques_list


def _cache_hit_rate(input_tokens: int, cache_read_tokens: int) -> float:
    """Fraction of the prompt served from the provider's cache.

    Both writers store `input_tokens` as the whole prompt, cached share included
    (services/agent/core/wire.ts `tokensOf`, core/llm/router/router.py), so the
    denominator is `input_tokens` alone.
    """
    if input_tokens <= 0:
        return 0.0
    return round(cache_read_tokens / input_tokens, 4)


# Every model call Vigil makes, one row each, from its two records (#5905): spend
# events on the agent ledger (agent runs, the caller is the run kind) and
# llm_interaction_logs (the router's calls outside a run, #5903). A child run's spend
# sits on its parent's ledger only, so no call is counted twice. ``ts`` is timestamptz
# and ``created_at`` naive UTC; both come out as timestamptz. A ledger spend with
# usage_reported false (#5904) has an unknown cost, never $0. A caller or outcome the
# row does not carry reads as not_recorded, never ok. ``{run}`` and ``{call}`` take
# extra filters, ordering and a limit for each branch.
_RUN_CALLS = """
    SELECT 'run' AS source, e.ts AS at, e.run_kind AS caller,
           coalesce(e.payload->>'model_id', 'unknown') AS model,
           e.payload->>'provider_type' AS provider_type,
           coalesce((e.payload->'tokens'->>'input')::numeric, 0) AS input_tokens,
           coalesce((e.payload->'tokens'->>'output')::numeric, 0) AS output_tokens,
           coalesce((e.payload->'tokens'->>'cache_read')::numeric, 0) AS cache_read_tokens,
           coalesce((e.payload->'tokens'->>'cache_write')::numeric, 0) AS cache_creation_tokens,
           CASE WHEN e.payload->>'usage_reported' = 'false' THEN NULL
                ELSE (e.payload->>'cost_usd')::numeric END AS cost_usd,
           coalesce(e.payload->>'outcome', 'not_recorded') AS outcome,
           (e.payload->>'usage_reported')::boolean AS usage_reported,
           e.payload->'attempts' AS attempts,
           left(e.payload->>'error', 500) AS error,
           e.run_id::text AS run_id, NULL::text AS served,
           e.run_id::text || ':' || e.seq AS key
    FROM agent_events e
    WHERE e.kind = 'spend' AND e.ts >= :start AND e.ts <= :end {run}
"""
# Named columns, so it also reads on its own (an alert's triage calls, #5906).
_TABLE_CALLS = """
    SELECT 'call' AS source, l.created_at AT TIME ZONE 'UTC' AS at,
           coalesce(l.caller, 'not_recorded') AS caller,
           coalesce(l.model, 'unknown') AS model, l.provider_type,
           l.input_tokens, l.output_tokens, l.cache_read_tokens, l.cache_creation_tokens,
           l.cost_usd, coalesce(l.outcome, 'not_recorded') AS outcome, l.usage_reported,
           l.attempts, left(l.error, 500) AS error, NULL::text AS run_id, l.served,
           l.id::text AS key
    FROM llm_interaction_logs l
    WHERE true {call}
"""

# Unpriced: answered, yet nothing could price it (#1115). Unreported: answered, but the
# provider sent no usage, so its cost is unknown. A failed or stopped call has no price
# because it has no answer (#5903), and the router marks its usage unreported, so it is
# neither.
# One row per request (``first`` marks each call's first), so the call counts and the
# request times come from one pass. A call with no timed request keeps one row, ms NULL.
# The call classes, one definition: the panel's rows and the Proof Report read these.
# Priced: has a cost (a stopped call that reported usage may). Left out of dollars: the
# rest, by class. Written over the columns of ``calls`` / ``b`` below.
CLASS_PRICED = "cost_usd IS NOT NULL"
CLASS_UNPRICED = "cost_usd IS NULL AND outcome IN ('ok', 'not_recorded') AND usage_reported IS NOT FALSE"
CLASS_UNREPORTED = "usage_reported IS FALSE AND outcome IN ('ok', 'not_recorded')"
CLASS_FAILED_UNCOSTED = "outcome IN ('failed', 'stopped') AND cost_usd IS NULL"
_SPEND_BY = f"""
WITH calls AS ({{calls}}),
b AS (
    SELECT c.source, c.caller, c.model, c.provider_type, c.input_tokens, c.output_tokens,
           c.cache_read_tokens, c.cache_creation_tokens, c.cost_usd, c.outcome,
           c.usage_reported, date_trunc(:unit, c.at AT TIME ZONE 'UTC') AS bucket,
           t.ms, coalesce(t.n = 1, true) AS first
    FROM calls c
    LEFT JOIN LATERAL (
        SELECT (a->>'duration_ms')::numeric AS ms, row_number() OVER () AS n
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(c.attempts) = 'array'
                                       THEN c.attempts ELSE '[]'::jsonb END) a
        WHERE jsonb_typeof(a->'duration_ms') = 'number'
    ) t ON true
)
SELECT GROUPING(bucket, model, source, caller) AS g, bucket, model, source, caller,
    count(*) FILTER (WHERE first) AS calls,
    count(*) FILTER (WHERE first AND outcome = 'failed') AS failed_calls,
    count(*) FILTER (WHERE first AND outcome = 'stopped') AS stopped_calls,
    count(*) FILTER (WHERE first AND outcome = 'not_recorded') AS unrecorded_calls,
    count(*) FILTER (WHERE first AND {CLASS_UNPRICED}) AS unpriced_calls,
    count(*) FILTER (WHERE first AND {CLASS_UNREPORTED}) AS unreported_calls,
    count(*) FILTER (WHERE first AND {CLASS_FAILED_UNCOSTED}) AS uncosted_failed_calls,
    count(*) FILTER (WHERE first AND {CLASS_PRICED}) AS priced_calls,
    coalesce(sum(input_tokens) FILTER (WHERE first AND {CLASS_PRICED}), 0) AS priced_input_tokens,
    coalesce(sum(output_tokens) FILTER (WHERE first AND {CLASS_PRICED}), 0) AS priced_output_tokens,
    coalesce(sum(cache_read_tokens) FILTER (WHERE first AND {CLASS_PRICED}), 0) AS priced_cache_read_tokens,
    coalesce(sum(cache_creation_tokens) FILTER (WHERE first AND {CLASS_PRICED}), 0) AS priced_cache_creation_tokens,
    coalesce(sum(input_tokens) FILTER (WHERE first), 0) AS input_tokens,
    coalesce(sum(output_tokens) FILTER (WHERE first), 0) AS output_tokens,
    coalesce(sum(cache_read_tokens) FILTER (WHERE first), 0) AS cache_read_tokens,
    coalesce(sum(cache_creation_tokens) FILTER (WHERE first), 0) AS cache_creation_tokens,
    coalesce(sum(cost_usd) FILTER (WHERE first), 0) AS cost_usd,
    max(provider_type) AS provider_type,
    percentile_cont(0.5) WITHIN GROUP (ORDER BY ms) AS p50_ms,
    percentile_cont(0.9) WITHIN GROUP (ORDER BY ms) AS p90_ms
FROM b
GROUP BY GROUPING SETS ((), (model), (source, caller), (bucket), (bucket, model),
                        (bucket, source, caller))
"""
# Each grouping set, named by GROUPING(bucket, model, source, caller): a 1 bit is a
# column aggregated away.
_SET_NAMES = {
    15: "total",
    11: "model",
    12: "caller",
    7: "bucket",
    3: "bucket_model",
    4: "bucket_caller",
}


def _calls_sql(run: str = "", call: str = "") -> str:
    window = " AND l.created_at >= :start_naive AND l.created_at <= :end_naive"
    return f"({_RUN_CALLS.format(run=run)}) UNION ALL ({_TABLE_CALLS.format(call=window + call)})"


def _spend_window(
    time_range: str, start: Optional[datetime], end: Optional[datetime]
) -> Tuple[datetime, datetime, str]:
    """The window as naive UTC, and its trend bucket: hourly up to two days, else daily."""
    if start is not None or end is not None:
        lo, hi = get_time_range("24h")
        start = _naive_utc(start) if start is not None else lo
        end = _naive_utc(end) if end is not None else hi
    else:
        start, end = get_time_range(time_range)
    unit = "hour" if end - start <= timedelta(hours=48) else "day"
    return start, end, unit


def _naive_utc(at: datetime) -> datetime:
    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at


def _window_params(start: datetime, end: datetime) -> Dict[str, Any]:
    return {
        "start": start.replace(tzinfo=timezone.utc),
        "end": end.replace(tzinfo=timezone.utc),
        "start_naive": start,
        "end_naive": end,
    }


def _ms(v: Any) -> Optional[int]:
    return None if v is None else int(round(float(v)))


def _spend_row(r: Any) -> Dict[str, Any]:
    input_tokens, cache_read = int(r.input_tokens), int(r.cache_read_tokens)
    return {
        "calls": int(r.calls),
        "failed_calls": int(r.failed_calls),
        "stopped_calls": int(r.stopped_calls),
        "unrecorded_calls": int(r.unrecorded_calls),
        "unpriced_calls": int(r.unpriced_calls),
        "unreported_calls": int(r.unreported_calls),
        # additive: the calls with a cost, for the Proof Report's totals
        "uncosted_failed_calls": int(r.uncosted_failed_calls),
        "priced_calls": int(r.priced_calls),
        "priced_input_tokens": int(r.priced_input_tokens),
        "priced_output_tokens": int(r.priced_output_tokens),
        "priced_cache_read_tokens": int(r.priced_cache_read_tokens),
        "priced_cache_creation_tokens": int(r.priced_cache_creation_tokens),
        "input_tokens": input_tokens,
        "output_tokens": int(r.output_tokens),
        "cache_read_tokens": cache_read,
        "cache_creation_tokens": int(r.cache_creation_tokens),
        "cost_usd": float(r.cost_usd),
        "cache_hit_rate": _cache_hit_rate(input_tokens, cache_read),
    }


def _bucket_iso(b: datetime) -> str:
    return b.replace(tzinfo=timezone.utc).isoformat()


def get_cost_breakdown(
    db: Session,
    time_range: str,
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Spend over every model call in the window: totals, by model, by caller, trend.

    ``start``/``end`` (a deep link's window) override ``time_range``.
    """
    start, end, unit = _spend_window(time_range, start, end)
    params = {**_window_params(start, end), "unit": unit}
    # JIT compiles for longer than this read runs; the grouping sets sort in memory
    db.execute(text("SET LOCAL jit = off"))
    db.execute(text("SET LOCAL work_mem = '64MB'"))
    spend = db.execute(text(_SPEND_BY.format(calls=_calls_sql())), params).all()

    totals: Dict[str, Any] = {}
    by_model: List[Dict[str, Any]] = []
    by_caller: List[Dict[str, Any]] = []
    trend: Dict[str, Any] = {"overall": [], "by_model": {}, "by_caller": {}}
    registry = get_registry()
    for r in spend:
        kind = _SET_NAMES.get(r.g)
        p50, p90 = _ms(r.p50_ms), _ms(r.p90_ms)
        row = {**_spend_row(r), "p50_ms": p50, "p90_ms": p90}
        if kind == "total":
            totals = row
        elif kind == "model":
            provider = r.provider_type or infer_provider_type(r.model)
            by_model.append(
                {
                    "model": r.model,
                    "provider_type": provider,
                    "pricing_source": registry.get_pricing_source(r.model, provider),
                    **row,
                }
            )
        elif kind == "caller":
            by_caller.append({"caller": r.caller, "source": r.source, **row})
        else:
            point = {
                "at": _bucket_iso(r.bucket),
                "calls": row["calls"],
                "failed_calls": row["failed_calls"],
                "cost_usd": row["cost_usd"],
                "p50_ms": p50,
                "p90_ms": p90,
            }
            if kind == "bucket":
                trend["overall"].append(point)
            elif kind == "bucket_model":
                trend["by_model"].setdefault(r.model, []).append(point)
            elif kind == "bucket_caller":
                trend["by_caller"].setdefault(f"{r.source}:{r.caller}", []).append(
                    point
                )
    for points in [
        trend["overall"],
        *trend["by_model"].values(),
        *trend["by_caller"].values(),
    ]:
        points.sort(key=lambda p: p["at"])

    by_model.sort(key=lambda m: (-m["cost_usd"], -m["calls"]))
    # agent run kinds first, then the router's callers; each by cost
    by_caller.sort(key=lambda c: (c["source"] != "run", -c["cost_usd"], -c["calls"]))

    # every bucket from the window's first (or, for All, the first call's) to its last
    first = start
    if time_range == "all" and not trend["overall"]:
        first = end  # no calls at all: one bucket, not every day since 2000
    elif time_range == "all":
        first = datetime.fromisoformat(trend["overall"][0]["at"]).replace(tzinfo=None)
    step = timedelta(hours=1) if unit == "hour" else timedelta(days=1)
    at = first.replace(minute=0, second=0, microsecond=0)
    if unit == "day":
        at = at.replace(hour=0)
    buckets = []
    while at <= end:
        buckets.append(_bucket_iso(at))
        at += step

    if not totals:
        totals = {**_spend_row(_EMPTY_SPEND), "p50_ms": None, "p90_ms": None}
    scanner = (get_settings().vigil_skill_scanner_model or "").strip()
    return {
        "window": {
            "start": _bucket_iso(start),
            "end": _bucket_iso(end),
            "bucket": unit,
        },
        "totals": totals,
        "by_model": by_model,
        "by_caller": by_caller,
        "trend": {"buckets": buckets, **trend},
        # Calls the total leaves out: a replayed case that didn't answer has no
        # calls to read, and the skill scanner calls Bifrost from its own process.
        "not_counted": {"replay": True, "skill_scanner_model": scanner or None},
    }


class _EmptySpend:
    calls = failed_calls = stopped_calls = unrecorded_calls = 0
    unpriced_calls = unreported_calls = uncosted_failed_calls = priced_calls = 0
    priced_input_tokens = priced_output_tokens = 0
    priced_cache_read_tokens = priced_cache_creation_tokens = 0
    input_tokens = output_tokens = cache_read_tokens = cache_creation_tokens = 0
    cost_usd = 0


_EMPTY_SPEND = _EmptySpend()

_ATTEMPT_KEYS = ("attempt", "outcome", "status", "message", "duration_ms")


def get_cost_calls(
    db: Session,
    time_range: str,
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
    caller: Optional[str] = None,
    source: Optional[str] = None,
    outcome: Optional[str] = None,
    model: Optional[str] = None,
    limit: int = 50,
) -> Dict[str, Any]:
    """The newest calls in the window, optionally for one caller, outcome or model.

    The facts of each call, its error and its requests. Never its input or reply.
    """
    start, end, _ = _spend_window(time_range, start, end)
    params: Dict[str, Any] = {**_window_params(start, end), "limit": limit}
    run, call = [], []
    if caller is not None:
        params["caller"] = caller
        run.append("e.run_kind = :caller")
        call.append("coalesce(l.caller, 'not_recorded') = :caller")
    if outcome is not None:
        params["outcome"] = outcome
        run.append("coalesce(e.payload->>'outcome', 'not_recorded') = :outcome")
        call.append("coalesce(l.outcome, 'not_recorded') = :outcome")
    if model is not None:
        params["model"] = model
        run.append("coalesce(e.payload->>'model_id', 'unknown') = :model")
        call.append("coalesce(l.model, 'unknown') = :model")
    # the other record's branch drops out when one source is asked for
    if source == "run":
        call.append("false")
    elif source == "call":
        run.append("false")
    # each branch is ordered and cut on its own index before the two are merged
    run_sql = "".join(f" AND {c}" for c in run) + " ORDER BY e.ts DESC LIMIT :limit"
    call_sql = (
        "".join(f" AND {c}" for c in call) + " ORDER BY l.created_at DESC LIMIT :limit"
    )
    rows = db.execute(
        text(
            f"SELECT * FROM ({_calls_sql(run_sql, call_sql)}) c ORDER BY at DESC LIMIT :limit"
        ),
        params,
    ).all()
    return {"calls": [_call_row(r) for r in rows]}


def get_calls_served(
    db: Session, caller: str, start: datetime, end: datetime
) -> List[Dict[str, Any]]:
    """One caller's calls outside runs in the window, grouped by what they served
    (triage: ``finding:<id>``), in the panel's classes. ``end`` is included."""
    start, end, _ = _spend_window("24h", start, end)
    calls = _TABLE_CALLS.format(
        call=" AND l.caller = :caller AND l.created_at >= :start_naive"
        " AND l.created_at <= :end_naive"
    )
    rows = db.execute(
        text(f"""SELECT served, count(*) AS calls,
                   count(*) FILTER (WHERE {CLASS_PRICED}) AS priced_calls,
                   coalesce(sum(cost_usd), 0) AS cost_usd,
                   count(*) FILTER (WHERE {CLASS_UNPRICED} OR {CLASS_UNREPORTED}) AS unpriced_calls,
                   count(*) FILTER (WHERE {CLASS_FAILED_UNCOSTED}) AS uncosted_failed_calls
            FROM ({calls}) c GROUP BY served"""),
        {**_window_params(start, end), "caller": caller},
    ).all()
    return [
        {
            "served": r.served,
            "calls": int(r.calls),
            "priced_calls": int(r.priced_calls),
            "cost_usd": float(r.cost_usd),
            "unpriced_calls": int(r.unpriced_calls),
            "uncosted_failed_calls": int(r.uncosted_failed_calls),
        }
        for r in rows
    ]


def get_finding_calls(db: Session, finding_id: str, limit: int = 50) -> Dict[str, Any]:
    """The newest model calls made for one alert (triage's, #5906), any age.

    Same facts as ``get_cost_calls`` plus each call's masked input, read by id
    here and nowhere else (``_TABLE_CALLS`` feeds Spend, which stays facts-only).
    No reply is kept. Uses idx_llm_interaction_served.
    """
    rows = db.execute(
        text(
            _TABLE_CALLS.format(
                call=" AND l.served = :served ORDER BY l.created_at DESC, l.id DESC LIMIT :limit"
            )
        ),
        {"served": f"finding:{finding_id}", "limit": limit},
    ).all()
    if not rows:
        return {"calls": [], "retention_days": BODY_RETENTION_DAYS}
    bodies = {
        str(b.id): b
        for b in db.execute(
            text(
                "SELECT id, request_messages, system_prompt FROM llm_interaction_logs"
                " WHERE id = ANY(:ids)"
            ),
            {"ids": [int(r.key) for r in rows]},
        )
    }
    calls = []
    for r in rows:
        call, b = _call_row(r), bodies.get(r.key)
        messages = (
            b.request_messages if b and isinstance(b.request_messages, list) else []
        )
        if messages or (b and b.system_prompt):
            call["input"] = {"system_prompt": b.system_prompt, "messages": messages}
        else:
            # never kept (older code), or cleared by the 30-day sweep
            aged = r.at < datetime.now(timezone.utc) - timedelta(
                days=BODY_RETENTION_DAYS
            )
            call["input_gone"] = "aged_out" if aged else "not_kept"
        calls.append(call)
    return {"calls": calls, "retention_days": BODY_RETENTION_DAYS}


def _call_row(r: Any) -> Dict[str, Any]:
    attempts = [
        {k: a[k] for k in _ATTEMPT_KEYS if k in a}
        for a in (r.attempts if isinstance(r.attempts, list) else [])
        if isinstance(a, dict)
    ]
    # a run opens in Watch run, except chat; a triage call opens its alert
    run_id = r.run_id if r.source == "run" and r.caller != "chat" else None
    served = r.served or ""
    finding = served[len("finding:") :] if served.startswith("finding:") else None
    case = served[len("case:") :] if served.startswith("case:") else None
    return {
        "key": f"{r.source}:{r.key}",
        "source": r.source,
        "at": r.at.isoformat(),
        "caller": r.caller,
        "model": r.model,
        "provider_type": r.provider_type,
        "outcome": r.outcome,
        "input_tokens": int(r.input_tokens),
        "output_tokens": int(r.output_tokens),
        "cost_usd": None if r.cost_usd is None else float(r.cost_usd),
        "usage_reported": r.usage_reported,
        "attempts": attempts,
        "error": r.error,
        "served": served or None,
        "run_id": run_id,
        "finding_id": finding,
        "case_id": case,
    }


_EPOCH = datetime(1970, 1, 1)


# Agent agreement: the investigation's verdict scored against the closure.
#
# Each Case with a closure row, and two investigation verdicts, each the newest
# investigate-kind terminal of a run started on it (trigger_context.case_id, not
# deleted) that carries a disposition: ``t``, sealed at or before the close, is what a
# person agreed with or overruled; ``s``, sealed at or before the draw, is what the
# agent concluded when its close was drawn, so a later run that gets it right does not
# turn that error into an agreement. ``closed_at`` and ``sampled_at`` are naive UTC and
# ``ts`` timestamptz, so each is cast rather than read in the server's zone. A run id
# that is not a uuid has no ledger rows, and is cast to NULL rather than failing the
# query. An open case stays in, for its draw: a reopen does not clear it. A Case opened
# from a re-check carries cases.recheck_mark and is left out, and so is a practice Case
# (core.ingestion.sample_alerts), so sample closes never move the autonomy record.
def _verdict_at(alias: str, moment: str) -> str:
    return f"""
    LEFT JOIN LATERAL (
        SELECT r.run_id, r.workflow_id, r.step_score,
               e.payload->>'disposition' AS disposition,
               e.payload->>'confidence' AS confidence
        FROM workflow_runs r
        JOIN agent_events e
          ON e.run_id = CAST(substring(r.run_id FROM
                 '^[0-9a-fA-F]{{8}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{12}}$'
             ) AS uuid)
        WHERE r.trigger_context->>'case_id' = ci.case_id
          AND r.deleted_at IS NULL
          AND {FIRST_TERMINAL}
          AND e.run_kind = 'investigate'
          AND coalesce(e.payload->>'disposition', '') <> ''
          AND e.ts <= ({moment} AT TIME ZONE 'UTC')
        ORDER BY e.ts DESC, e.seq DESC
        LIMIT 1
    ) {alias} ON true"""


_CLOSURE_VERDICTS = text(f"""
    SELECT ci.case_id, c.status, ci.closure_category, ci.close_channel,
           ci.closed_by_run_id, ci.closed_at, ci.sampled_at, ci.evidence_opened,
           ci.sample_answer, ci.sample_answered_at,
           t.run_id, t.workflow_id, t.disposition, t.confidence, t.step_score,
           s.run_id AS s_run_id, s.workflow_id AS s_workflow_id,
           s.disposition AS s_disposition
    FROM case_closure_info ci
    JOIN cases c ON c.case_id = ci.case_id
    {_verdict_at("t", "ci.closed_at")}
    {_verdict_at("s", "ci.sampled_at")}
    WHERE c.recheck_mark IS NULL
      AND NOT {practice_case_sql("ci.case_id")}
      AND (
        (c.status = 'closed' AND ci.closed_at >= :start AND ci.closed_at <= :end)
        OR (ci.sampled_at >= :start AND ci.sampled_at <= :end)
      )
    """)

# The system_config key the upgrade stores its time under (migration 0214).
RULES_FROM_KEY = "autonomy.agreement_rules_from"

# 95% two-sided Wilson interval. z is the standard normal 0.975 quantile.
_WILSON_Z = 1.959963984540054

# A blocked attempt is a real claim that was stopped, never a dismissal (#5365).
_REAL = {"malicious", "suspicious", "blocked_attempt"}
_NOT_REAL = {"benign", "false_positive"}
_CONFIDENCES = ("low", "medium", "high")
# Step-score bands as stored (core.response.step_confidence): "none" is no factors
# in force; unknown, none and unscored are counted apart from the three bands.
_STEP_BANDS = ("high", "medium", "low", "unknown", "none", "unscored")
_SCORED_STEPS = ("dismissal", "blocked_attempt")


def _band_split() -> Dict[str, Dict[str, Any]]:
    return {band: {"agreed": 0, "disagreed": 0} for band in _STEP_BANDS}


def _stored_band(score: Any) -> str:
    """The band stored on the run's score, never recomputed from its value."""
    if not isinstance(score, dict) or score.get("unscored") or not score.get("band"):
        return "unscored"
    band = score["band"]
    return band if band in _STEP_BANDS[:-1] else "unknown"


def _step_band(score: Any, disposition: str) -> Tuple[Optional[str], str]:
    """(step, band) of a scored close; step is None when neither the score nor the
    disposition names one."""
    from core.workflows.run_bridge_router import CLOSES

    step = score.get("step") if isinstance(score, dict) else None
    if not step:
        close = CLOSES.get(disposition)
        if close is None:
            return None, "unscored"
        step = close[2]
    return step, _stored_band(score)


def _agreement_tally() -> Dict[str, Any]:
    return {
        "agreed": 0,
        "disagreed": 0,
        "agreement_rate": None,
        # 95% Wilson range on agreed / (agreed + disagreed). The wilson_* pair
        # below is the false-close range; the two are not interchangeable.
        "agreement_wilson_low": None,
        "agreement_wilson_high": None,
        "abstained": 0,
        "closed_without_determination": 0,
        # A Vigil run's close; the other non-person kinds are counted apart (#7056).
        "closed_by_agent_alone": 0,
        "closed_by_chat": 0,
        "closed_by_api_token": 0,
        "closed_by_mcp": 0,
        "closed_by_unrecorded": 0,
        "agreed_unchecked": 0,
        # Agreed where Vigil does not know whether the person opened the evidence.
        # Out of the rate, as ``agreed_unchecked`` is.
        "agreed_unknown": 0,
        "draws": 0,
        "answered": 0,
        # Draws no person has answered, on an open case or a closed one.
        "not_checked_yet": 0,
        "false_closes": 0,
        "false_close_rate": None,
        "wilson_low": None,
        "wilson_high": None,
        "by_confidence": {
            level: {"agreed": 0, "disagreed": 0}
            for level in (*_CONFIDENCES, "unstated")
        },
        # Agreed and disagreed by the run's stored step and band; a close whose run
        # names no step is no_step. Sums to agreed and disagreed above.
        "by_step_score": {step: _band_split() for step in _SCORED_STEPS},
        "no_step": {"agreed": 0, "disagreed": 0},
    }


def _note(tally: Dict[str, Any], key: str, case_id: str, with_cases: bool) -> None:
    """Count one row under ``key``; with ``with_cases`` also keep its case, so a
    figure and the list it opens come from the same row (``core.cases.figure_lists``).
    ``scored`` is agreed and disagreed together, the panel's reviews."""
    tally[key] += 1
    if with_cases:
        ids = tally.setdefault("case_ids", {"disagreed": [], "false_closed": []})
        # The ceiling stores the false closes under their older name.
        ids.setdefault("false_closed" if key == "false_closes" else key, []).append(
            case_id
        )
        if key in ("agreed", "disagreed"):
            ids.setdefault("scored", []).append(case_id)


def _wilson(successes: int, n: int) -> Optional[Tuple[float, float]]:
    """95% Wilson low and high for ``successes`` out of ``n``, or None when ``n`` is 0."""
    if n <= 0:
        return None
    z2 = _WILSON_Z * _WILSON_Z
    p = successes / n
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    margin = _WILSON_Z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / denom
    low = min(1.0, max(0.0, center - margin))
    high = min(1.0, max(0.0, center + margin))
    return round(low, 4), round(high, 4)


def _in_window(moment: Optional[datetime], start: datetime, end: datetime) -> bool:
    return moment is not None and start <= moment <= end


def _finish(tally: Dict[str, Any]) -> None:
    """Fill the rates and the Wilson bounds from the counts."""
    scored = tally["agreed"] + tally["disagreed"]
    tally["agreement_rate"] = round(tally["agreed"] / scored, 4) if scored else None
    spread = _wilson(tally["agreed"], scored)
    if spread is not None:
        tally["agreement_wilson_low"], tally["agreement_wilson_high"] = spread
    answered = tally["answered"]
    if answered:
        tally["false_close_rate"] = round(tally["false_closes"] / answered, 4)
        bounds = _wilson(tally["false_closes"], answered)
        if bounds is not None:
            tally["wilson_low"], tally["wilson_high"] = bounds
    for bands in tally["by_step_score"].values():
        for cell in bands.values():
            n = cell["agreed"] + cell["disagreed"]
            cell["rate"] = round(cell["agreed"] / n, 4) if n else None
            span = _wilson(cell["agreed"], n) or (None, None)
            cell["wilson_low"], cell["wilson_high"] = span


def _run_models(db: Session, run_ids: set) -> Dict[str, str]:
    """Each investigate run's model, by the rule the run judge reads; a run under
    no model is left out."""
    if not run_ids:
        return {}
    from core.supervisory.run_model import attributed, ledger_of, run_model

    model, models = run_model(literal("investigate"), ledger_of(WorkflowRun.run_id))
    rows = db.execute(
        select(WorkflowRun.run_id, model, models).where(WorkflowRun.run_id.in_(run_ids))
    )
    return {
        run_id: name for run_id, m, n in rows if (name := attributed(m, n)) is not None
    }


def get_agent_agreement(
    db: Session, start_time: datetime, end_time: datetime
) -> Dict[str, Any]:
    # Shown to a person: closures of cases they may not read are not scored.
    readable = case_read_clause()
    return {
        **agent_agreement(db, start_time, end_time, readable=readable),
        "step_scores": step_score_tally(db, start_time, end_time, readable),
        "target_holds": target_hold_tally(db, start_time, end_time, readable),
    }


def target_hold_tally(
    db: Session, start_time: datetime, end_time: datetime, readable=None
) -> Dict[str, Dict[str, int]]:
    """Per workflow, how many of its runs' containments filed in the window a
    hold on unnamed targets would have held (#7711): ``held`` is not named and
    unknown, ``of`` adds named. Not applicable, and a row with no stored result,
    is in neither."""
    result = ApprovalActionRow.parameters["target_named"]["result"].astext
    run_id = func.coalesce(
        ApprovalActionRow.workflow_run_id, ApprovalActionRow.parameters["run_id"].astext
    )
    query = (
        select(WorkflowRun.workflow_id, result, func.count())
        .select_from(ApprovalActionRow)
        .join(WorkflowRun, WorkflowRun.run_id == run_id)
        .where(
            result.in_(("named", "not_named", "unknown")),
            WorkflowRun.deleted_at.is_(None),
            ApprovalActionRow.created_at >= start_time,
            ApprovalActionRow.created_at <= end_time,
        )
        .group_by(WorkflowRun.workflow_id, result)
    )
    if readable is not None:
        query = query.join(
            Case, Case.case_id == WorkflowRun.trigger_context["case_id"].astext
        ).where(readable)
    out: Dict[str, Dict[str, int]] = {}
    for workflow_id, said, n in db.execute(query):
        tally = out.setdefault(workflow_id, {"held": 0, "of": 0})
        tally["of"] += n
        tally["held"] += n if said != "named" else 0
    return out


def _after_hold() -> Dict[str, int]:
    return {
        "open": 0,
        "not_real": 0,
        "real": 0,
        "no_determination": 0,
        "by_agent": 0,
        "by_other": 0,
    }


def step_score_tally(
    db: Session, start_time: datetime, end_time: datetime, readable=None
) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Each workflow's scored steps in the window, from ``workflow_runs.step_score`` (#5276),
    keyed by the stored step (a row without one is an older dismissal).

    ``bands``: scored runs by stored band; ``none`` is no factors in force,
    ``unscored`` a score that could not be worked out or carries no band. ``held_by_bar``
    and ``passed_bar``: those a bar held, and those that closed past one.
    ``held_by_cap``: those a priority cap held (#5770).
    ``held_by_autonomy``: held by the tier, stop, the lock or a crown jewel.
    ``after_hold``: how each kind of hold's cases stand now: still open, or
    closed by a person as not real, real or neither, by a Vigil run (``by_agent``),
    or by something else that is neither (``by_other``: chat, a token, an outside
    client, an older close that names no run). A case closed in Jira, or in dev
    mode's local account, is in none of them.
    """
    query = (
        select(
            WorkflowRun.workflow_id,
            WorkflowRun.step_score,
            Case.status,
            CaseClosureInfo.closure_category,
            CaseClosureInfo.close_channel,
            CaseClosureInfo.closed_by_run_id,
        )
        .join(Case, Case.case_id == WorkflowRun.trigger_context["case_id"].astext)
        .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
        .where(
            WorkflowRun.step_score.isnot(None),
            WorkflowRun.deleted_at.is_(None),
            WorkflowRun.started_at >= start_time,
            WorkflowRun.started_at <= end_time,
        )
    )
    if readable is not None:
        query = query.where(readable)
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for workflow_id, score, status, category, channel, closer_run in db.execute(query):
        steps = out.setdefault(workflow_id, {})
        tally = steps.setdefault(
            score.get("step") or "dismissal",
            {
                "bands": {band: 0 for band in _STEP_BANDS},
                "held_by_bar": 0,
                "held_by_cap": 0,
                "passed_bar": 0,
                "held_by_autonomy": 0,
                "after_hold": {
                    "bar": _after_hold(),
                    "cap": _after_hold(),
                    "autonomy": _after_hold(),
                },
            },
        )
        tally["bands"][_stored_band(score)] += 1
        check = score.get("check")
        if check == "closed":
            tally["passed_bar"] += score.get("bar") is not None
            continue
        if check in ("held_by_merge", "held_by_merged_conclusion"):
            continue  # a merge's hold (#7078) is neither a bar's, a cap's nor autonomy's
        kind = {"held_by_bar": "bar", "held_by_cap": "cap"}.get(check, "autonomy")
        tally[f"held_by_{kind}"] += 1
        if status != "closed":
            key = "open"
        elif (who := closer_kind(channel, closer_run)) in NEITHER_KINDS:
            continue  # Jira's or dev mode's: neither a person's nor an agent's
        elif who == KIND_RUN:
            key = "by_agent"
        elif who != KIND_PERSON:
            key = "by_other"  # chat, a token, an outside client, or not recorded
        else:
            real = closure_says_real(category)
            key = (
                "no_determination" if real is None else ("real" if real else "not_real")
            )
        tally["after_hold"][kind][key] += 1
    return out


def _rules_from(db: Session) -> Optional[datetime]:
    """When these agreement rules began (stored once by the upgrade); None if absent."""
    stored = db.execute(
        text("SELECT value #>> '{}' FROM system_config WHERE key = :k"),
        {"k": RULES_FROM_KEY},
    ).scalar()
    try:
        return datetime.fromisoformat(str(stored).replace("Z", "+00:00")).replace(
            tzinfo=None
        )
    except ValueError:
        return None


def agent_agreement(
    db: Session,
    start_time: datetime,
    end_time: datetime,
    readable=None,
    with_cases: bool = False,
) -> Dict[str, Any]:
    """How often the investigation's verdict matched the closure, overall and per workflow.

    Only closures of a Case with a dispositioned investigation count, and only a
    closed Case. A person's closure is scored against the verdict sealed before it:
    agreed or disagreed when both sides took a side, abstained when the agent said
    inconclusive or needs_review, closed without a determination when the closure
    was neither real nor not real (a duplicate included). An agreement with
    ``evidence_opened`` false is ``agreed_unchecked``, and one with it null (Vigil
    does not know) is ``agreed_unknown``; both stay out of ``agreed`` and the rate.
    Before this release the second counted as agreed, and a close made then still
    does (the stored time, ``_rules_from``). A Vigil run's close is
    ``closed_by_agent_alone``; chat, a token, an outside /mcp client and an agent
    close that names no run are counted apart (``closed_by_chat``,
    ``closed_by_api_token``, ``closed_by_mcp``, ``closed_by_unrecorded``). None is
    scored. A close made in Jira, or by dev mode's local account, is in no figure.

    The sample is the rows whose ``sampled_at`` falls in the window, open Cases
    included: the draw outlives a reopen. ``draws`` is how many, ``answered`` those
    a person answered with an attack or no-attack conclusion (``sample_answer``),
    ``not_checked_yet`` the rest, and ``false_closes`` an answered draw whose
    drawn verdict was not real and whose answer says real. The drawn verdict is the
    one sealed at the draw, not a later run's. A draw answered before this release
    is judged on the verdict at that close, as it was. The rate and the Wilson
    bounds are null when none are answered.

    Each workflow's tally is also split ``by_model``, the model that ran the
    investigation whose verdict is scored (:mod:`core.supervisory.run_model`);
    ``unattributed`` counts its rows whose run used more than one model or none.
    ``readable``, a read clause on cases, leaves out the closures it does not admit.
    ``with_cases`` adds ``case_ids`` to each tally: the cases behind each figure (the
    key is the figure's name; ``false_closed`` for ``false_closes``; ``scored`` is
    agreed and disagreed together), newest first, and a workflow's ``unknown_model``
    ids for its rows under no single model. The autonomy ceiling and the lists the
    panel's figures open read them, so a figure and its list are the same rows.
    """
    rows = list(db.execute(_CLOSURE_VERDICTS, {"start": start_time, "end": end_time}))
    if with_cases:
        rows.sort(key=lambda r: r.closed_at or r.sampled_at or _EPOCH, reverse=True)
    if readable is not None and rows:
        kept = set(
            db.scalars(
                select(Case.case_id).where(
                    Case.case_id.in_({row.case_id for row in rows}), readable
                )
            )
        )
        rows = [row for row in rows if row.case_id in kept]
    run_models = _run_models(
        db, {r for row in rows for r in (row.run_id, row.s_run_id) if r}
    )
    from_time = _rules_from(db)
    overall = _agreement_tally()
    by_workflow: Dict[str, Dict[str, Any]] = {}
    # Per workflow: model id -> tally, and the rows under no model.
    by_model: Dict[str, Dict[str, Dict[str, Any]]] = {}
    unattributed: Dict[str, int] = {}
    # Per workflow, the rows under no single model, tallied apart for ``with_cases``.
    unknown: Dict[str, Dict[str, Any]] = {}

    unattributed_cases: set = set()

    def tallies_of(case_id: str, workflow_id: str, run_id: Optional[str]) -> tuple:
        found = (overall, by_workflow.setdefault(workflow_id, _agreement_tally()))
        models = by_model.setdefault(workflow_id, {})
        if (model := run_models.get(run_id)) is None:
            gap = unknown.setdefault(workflow_id, _agreement_tally())
            # Once per case, though its close and its draw are both counted.
            if case_id not in unattributed_cases:
                unattributed_cases.add(case_id)
                unattributed[workflow_id] = unattributed.get(workflow_id, 0) + 1
                gap.setdefault("case_ids", {}).setdefault("unattributed", []).append(
                    case_id
                )
            return found + (gap,) if with_cases else found
        return found + (models.setdefault(model, _agreement_tally()),)

    def old_rules(moment: Optional[datetime]) -> bool:
        """An event before this release's rules began counts as it did then, so an
        upgrade lowers nothing by itself."""
        return from_time is not None and moment is not None and moment <= from_time

    for row in rows:
        who = closer_kind(row.close_channel, row.closed_by_run_id)
        if (
            row.status == "closed"
            and who not in NEITHER_KINDS
            and row.workflow_id
            and _in_window(row.closed_at, start_time, end_time)
        ):
            tallies = tallies_of(row.case_id, row.workflow_id, row.run_id)
            if who != KIND_PERSON:
                key = "closed_by_agent_alone" if who == KIND_RUN else f"closed_by_{who}"
            else:
                disposition = (row.disposition or "").strip().lower()
                closure = closure_says_real(row.closure_category)
                if closure is None:
                    key = "closed_without_determination"
                elif disposition in _REAL or disposition in _NOT_REAL:
                    agreed = (disposition in _REAL) == closure
                    # An agreement the person did not open stays out of the rate, and
                    # so does one Vigil cannot tell. Before this release the second
                    # counted as full agreement, and its close keeps counting so.
                    if agreed and row.evidence_opened is False:
                        key = "agreed_unchecked"
                    elif (
                        agreed
                        and row.evidence_opened is None
                        and not old_rules(row.closed_at)
                    ):
                        key = "agreed_unknown"
                    else:
                        key = "agreed" if agreed else "disagreed"
                else:
                    key = "abstained"
            level = row.confidence if row.confidence in _CONFIDENCES else "unstated"
            step, band = _step_band(
                row.step_score, (row.disposition or "").strip().lower()
            )
            for tally in tallies:
                _note(tally, key, row.case_id, with_cases)
                if with_cases and key == "closed_by_agent_alone":
                    # "What else went the same way": a run's no-attack close, the
                    # ones no person has checked first.
                    if says_false(row.closure_category):
                        tally["case_ids"].setdefault(
                            (
                                "same_way"
                                if row.sample_answer is None
                                else "same_way_checked"
                            ),
                            [],
                        ).append(row.case_id)
                if key in ("agreed", "disagreed"):
                    tally["by_confidence"][level][key] += 1
                    if step is None:
                        tally["no_step"][key] += 1
                    else:
                        split = tally["by_step_score"]
                        split.setdefault(step, _band_split())[band][key] += 1
        if not _in_window(row.sampled_at, start_time, end_time):
            continue
        # The draw is judged on what the agent concluded when it was drawn. One a
        # person answered before this release is judged as it was then: on the
        # verdict standing at that close.
        answered = row.sample_answer is not None
        old = answered and old_rules(row.sample_answered_at) and row.workflow_id
        workflow_id, run_id, disposition = (
            (row.workflow_id, row.run_id, row.disposition)
            if old
            else (row.s_workflow_id, row.s_run_id, row.s_disposition)
        )
        if not workflow_id:
            continue  # no investigation behind the draw, so no workflow to count it for
        false_close = (
            answered
            and (disposition or "").strip().lower() in _NOT_REAL
            and closure_says_real(row.sample_answer) is True
        )
        for tally in tallies_of(row.case_id, workflow_id, run_id):
            _note(tally, "draws", row.case_id, with_cases)
            if not answered:
                _note(tally, "not_checked_yet", row.case_id, with_cases)
                continue
            _note(tally, "answered", row.case_id, with_cases)
            if false_close:
                _note(tally, "false_closes", row.case_id, with_cases)
    for tally in (overall, *by_workflow.values()):
        _finish(tally)
    for models in by_model.values():
        for tally in models.values():
            _finish(tally)
    return {
        "overall": overall,
        "by_workflow": [
            {
                "workflow_id": workflow_id,
                **tally,
                "by_model": [
                    {"model": model, **m}
                    for model, m in sorted(by_model[workflow_id].items())
                ],
                "unattributed": unattributed.get(workflow_id, 0),
                **(
                    {"unknown_model": unknown[workflow_id].get("case_ids", {})}
                    if with_cases and workflow_id in unknown
                    else {}
                ),
            }
            for workflow_id, tally in sorted(by_workflow.items())
        ],
    }
