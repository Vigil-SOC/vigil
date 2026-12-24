"""GET /analytics over the demo rows.

Demo mode keeps findings and cases in memory and never opens the database, so
the payload ``analytics_service`` reads from PostgreSQL is worked out here from
the rows, with the same folding (case and surrounding space) and the same
sources left out.
"""

import json
from collections import Counter
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from core.cases.closure import closure_says_real
from core.findings.demo_reads import parse_utc
from core.memory.source_tier import NOT_EVIDENCE_SOURCES
from core.reporting.analytics_service import (
    _BUCKET_COUNTS,
    CASE_METRICS,
    ENTITY_TYPES,
    _percent_change,
    heatmap_cells,
    rank_entities,
    severity_rows,
    technique_rows,
)
from core.threat_intel.mitre_lookup import get_time_range

_TOP_SOURCES = 10
_TOP_TECHNIQUES = 10
_ENTITIES_PER_TYPE = 15


def _fold(value: object) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _created(row: dict) -> Optional[datetime]:
    # A demo finding carries only its event time.
    return parse_utc(row.get("created_at")) or parse_utc(row.get("timestamp"))


def _between(rows: Iterable[dict], start: datetime, end: datetime) -> List[dict]:
    return [r for r in rows if (at := _created(r)) is not None and start <= at <= end]


def _case_period(cases: List[dict], start: datetime, end: datetime):
    in_window = _between(cases, start, end)
    minutes = [
        (updated - _created(c)).total_seconds() / 60
        for c in in_window
        if c.get("status") != "new" and (updated := parse_utc(c.get("updated_at")))
    ]
    closed = [c for c in in_window if c.get("status") == "closed"]
    false_positives = sum(
        1 for c in closed if closure_says_real(c.get("closure_category")) is False
    )
    return (
        len(in_window),
        round(sum(minutes) / len(minutes), 1) if minutes else 0.0,
        round(false_positives / len(closed) * 100, 1) if closed else 0,
    )


def _case_metrics(cases, start, end, prev_start) -> Dict[str, Any]:
    total, response, fp_rate = _case_period(cases, start, end)
    prev_total, prev_response, prev_fp_rate = _case_period(cases, prev_start, start)
    return {
        "totalCases": total,
        "avgResponseTime": response,
        "falsePositiveRate": fp_rate,
        "casesChange": _percent_change(total, prev_total),
        "responseTimeChange": _percent_change(response, prev_response),
        "falsePositiveChange": round(fp_rate - prev_fp_rate, 1),
        # Demo cases name no readers.
        "restrictedNotCounted": 0,
    }


def _entity_values(value: Any) -> Iterable[str]:
    """Each entry of a scalar or list value, as ``jsonb_array_elements_text`` reads it."""
    for item in value if isinstance(value, list) else [value]:
        if item is None:
            continue
        text = (item if isinstance(item, str) else json.dumps(item)).strip()
        if text:
            yield text


def _entities(findings: List[dict]) -> List[Dict[str, Any]]:
    by_type: Dict[str, list] = {}
    for finding in findings:
        context = finding.get("entity_context")
        named = {
            (type_, value)
            for key, raw in (context.items() if isinstance(context, dict) else [])
            if (type_ := ENTITY_TYPES.get(key))
            for value in _entity_values(raw)
        }
        for type_, value in named:
            by_type.setdefault(type_, []).append((finding.get("severity"), value, 1))
    return [
        {**ranked, "type": type_}
        for type_, rows in sorted(by_type.items())
        for ranked in rank_entities(rows, _ENTITIES_PER_TYPE)
    ]


def _heatmap(findings: List[dict]) -> List[Dict[str, Any]]:
    counts: Dict[tuple, list] = {}
    for finding in findings:
        at = parse_utc(finding.get("timestamp"))
        if at is None:
            continue
        cell = counts.setdefault((at.weekday(), at.hour), [0, 0, 0])
        severity = _fold(finding.get("severity"))
        cell[0] += 1
        cell[1] += severity == "critical"
        cell[2] += severity == "high"
    return heatmap_cells({key: tuple(cell) for key, cell in counts.items()})


def demo_analytics(
    findings: List[dict], cases: List[dict], time_range: str, *, cases_read: bool
) -> Dict[str, Any]:
    """The GET /analytics payload over the demo rows. Without ``cases_read``
    every case aggregate is None, as the database read leaves them."""
    start, end = get_time_range(time_range)
    prev_start = start - (end - start)
    evidence = [
        f for f in findings if _fold(f.get("data_source")) not in NOT_EVIDENCE_SOURCES
    ]
    current = _between(evidence, start, end)

    metrics: Dict[str, Any] = {
        "totalFindings": len(current),
        "findingsChange": _percent_change(
            len(current), len(_between(evidence, prev_start, start))
        ),
        **(
            _case_metrics(cases, start, end, prev_start)
            if cases_read
            else dict.fromkeys(CASE_METRICS)
        ),
    }

    buckets = _BUCKET_COUNTS.get(time_range, 30)
    time_series = []
    bucket_start = start
    for i in range(1, buckets + 1):
        bucket_end = start + (end - start) * i / buckets
        in_bucket = _between(current, bucket_start, bucket_end)
        time_series.append(
            {
                "timestamp": bucket_start.isoformat(),
                "end": bucket_end.isoformat(),
                "findings": len(in_bucket),
                "cases": (
                    len(_between(cases, bucket_start, bucket_end))
                    if cases_read
                    else None
                ),
                "alerts": sum(
                    1
                    for f in in_bucket
                    if _fold(f.get("severity")) in ("high", "critical")
                ),
            }
        )
        bucket_start = bucket_end

    sources = Counter(_fold(f.get("data_source")) or None for f in current)
    top_sources = sorted(
        sources.items(), key=lambda kv: (-kv[1], kv[0] is None, kv[0] or "")
    )[:_TOP_SOURCES]
    techniques = Counter(
        technique
        for f in current
        if isinstance(f.get("mitre_predictions"), dict)
        for technique in f["mitre_predictions"]
    )

    return {
        "metrics": metrics,
        "timeSeriesData": time_series,
        "severityDistribution": severity_rows(
            Counter(_fold(f.get("severity")) or None for f in current).items()
        ),
        "topSources": [
            {"name": name or "Unknown", "count": count} for name, count in top_sources
        ],
        "distinctSources": len(sources),
        "affectedEntities": _entities(current),
        "attackHeatmap": _heatmap(current),
        "mitreTechniques": technique_rows(
            sorted(techniques.items(), key=lambda kv: (-kv[1], kv[0]))[:_TOP_TECHNIQUES]
        ),
        # Demo mode runs no investigation, so no closure has a verdict to score.
        "agent_agreement": None,
    }
