"""Anomaly-score analytics: distribution, drift, alert budget, scored share.

Computed from ``Finding.anomaly_score`` alone, so any source that scores its
findings is covered and none is named. Findings a source did not score count
toward ``unscored`` and the per-source share, never toward the score figures.
Sources that observe Vigil itself (``probe`` and the rest of
``NOT_EVIDENCE_SOURCES``) are left out.

Bins and thresholds share one rule: a score belongs to bin ``k`` when exactly
``k`` of the thresholds 0.05 … 0.95 are at or below it. So the count at or
above a threshold is the sum of the bins from it up, with no rounding drift
between the histogram and the budget. Scores below 0 land in the first bin and
scores above 1 in the last.
"""

from __future__ import annotations

from bisect import bisect_right
from datetime import datetime
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from sqlalchemy import Float, and_, cast, func
from sqlalchemy.dialects.postgresql import ARRAY, array
from sqlalchemy.orm import Session

from core.memory.source_tier import NOT_EVIDENCE_SOURCES
from core.storage.models import Finding

SCORE_BINS = 20
BIN_WIDTH = 1 / SCORE_BINS
# 0.05 … 0.95, each the same double as its decimal literal.
THRESHOLDS: tuple[float, ...] = tuple(round(k * BIN_WIDTH, 2) for k in range(1, 20))
DRIFT_QUANTILES = (0.5, 0.99)


def score_bin(score: float) -> int:
    """The bin of one score: how many thresholds are at or below it (0 … 19)."""
    return bisect_right(THRESHOLDS, score)


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.replace(tzinfo=None) - (value.utcoffset())
    return value.isoformat() + "Z"


def histogram(bin_counts: Mapping[int, int]) -> List[Dict[str, Any]]:
    """Twenty bins ``[0.00, 0.05)`` … ``[0.95, 1.00]``, zeros included."""
    bounds = (0.0, *THRESHOLDS, 1.0)
    return [
        {
            "bin": k,
            "lower": bounds[k],
            "upper": bounds[k + 1],
            "count": int(bin_counts.get(k, 0)),
        }
        for k in range(SCORE_BINS)
    ]


def alert_budget(bin_counts: Mapping[int, int]) -> List[Dict[str, Any]]:
    """For each threshold, how many scored findings are at or above it, and their share."""
    scored = sum(int(n) for n in bin_counts.values())
    rows = []
    for k, threshold in enumerate(THRESHOLDS, start=1):
        at_or_above = sum(int(bin_counts.get(b, 0)) for b in range(k, SCORE_BINS))
        rows.append(
            {
                "threshold": threshold,
                "count": at_or_above,
                "share": (at_or_above / scored) if scored else None,
            }
        )
    return rows


def source_shares(rows: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """``{data_source, total, scored, unscored, scored_share}`` per source, busiest first."""
    shares = []
    for row in rows:
        total = int(row.get("total") or 0)
        scored = int(row.get("scored") or 0)
        shares.append(
            {
                "data_source": row["data_source"],
                "total": total,
                "scored": scored,
                "unscored": total - scored,
                "scored_share": (scored / total) if total else None,
            }
        )
    shares.sort(key=lambda r: (-r["total"], r["data_source"]))
    return shares


def drift_points(rows: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Median and 99th-percentile score per time bucket, oldest first."""
    points = []
    for row in rows:
        points.append(
            {
                "bucket": _iso(row["bucket"]),
                "count": int(row["count"]),
                "median": _float(row.get("median")),
                "p99": _float(row.get("p99")),
            }
        )
    points.sort(key=lambda p: p["bucket"] or "")
    return points


def _float(value: Any) -> Optional[float]:
    return None if value is None else float(value)


def assemble(
    *,
    time_range: str,
    start: datetime,
    end: datetime,
    unit: str,
    data_source: Optional[str],
    bin_counts: Mapping[int, int],
    drift: Iterable[Mapping[str, Any]],
    sources: Iterable[Mapping[str, Any]],
) -> Dict[str, Any]:
    """The response from the three grouped reads; pure, so testable without a database."""
    shares = source_shares(sources)
    scored = sum(int(n) for n in bin_counts.values())
    total = sum(r["total"] for r in shares)
    return {
        "range": time_range,
        "window_start": _iso(start),
        "window_end": _iso(end),
        "data_source": data_source,
        "total": total,
        "scored": scored,
        "unscored": total - scored,
        "thresholds": list(THRESHOLDS),
        "histogram": histogram(bin_counts),
        "drift": {"unit": unit, "points": drift_points(drift)},
        "alert_budget": alert_budget(bin_counts),
        "sources": shares,
    }


def _criteria(start: datetime, end: datetime, data_source: Optional[str]) -> list:
    criteria = [
        Finding.created_at >= start,
        Finding.created_at <= end,
        Finding.data_source.notin_(sorted(NOT_EVIDENCE_SOURCES)),
    ]
    if data_source:
        criteria.append(Finding.data_source == data_source)
    return criteria


def _bin_expression():
    # width_bucket against the thresholds as double precision: the bin is the
    # count of thresholds at or below the score, as score_bin computes it.
    bounds = cast(array([float(t) for t in THRESHOLDS]), ARRAY(Float))
    return func.width_bucket(Finding.anomaly_score, bounds)


def read_bin_counts(db: Session, criteria: Sequence) -> Dict[int, int]:
    binned = _bin_expression().label("bin")
    rows = (
        db.query(binned, func.count())
        .filter(and_(*criteria), Finding.anomaly_score.isnot(None))
        .group_by(binned)
        .all()
    )
    return {int(k): int(n) for k, n in rows}


def read_drift(db: Session, criteria: Sequence, unit: str) -> List[Dict[str, Any]]:
    bucket = func.date_trunc(unit, Finding.created_at).label("bucket")
    median, p99 = (
        func.percentile_cont(q).within_group(Finding.anomaly_score)
        for q in DRIFT_QUANTILES
    )
    rows = (
        db.query(bucket, func.count(), median, p99)
        .filter(and_(*criteria), Finding.anomaly_score.isnot(None))
        .group_by(bucket)
        .order_by(bucket)
        .all()
    )
    return [
        {"bucket": b, "count": n, "median": med, "p99": high}
        for b, n, med, high in rows
    ]


def read_source_counts(db: Session, criteria: Sequence) -> List[Dict[str, Any]]:
    rows = (
        db.query(
            Finding.data_source,
            func.count(),
            func.count(Finding.anomaly_score),
        )
        .filter(and_(*criteria))
        .group_by(Finding.data_source)
        .all()
    )
    return [
        {"data_source": source, "total": total, "scored": scored}
        for source, total, scored in rows
    ]


def score_analytics(
    db: Session,
    *,
    time_range: str,
    start: datetime,
    end: datetime,
    unit: str,
    data_source: Optional[str] = None,
) -> Dict[str, Any]:
    """Histogram, drift, alert budget and scored share for findings created in the window."""
    criteria = _criteria(start, end, data_source)
    return assemble(
        time_range=time_range,
        start=start,
        end=end,
        unit=unit,
        data_source=data_source,
        bin_counts=read_bin_counts(db, criteria),
        drift=read_drift(db, criteria, unit),
        sources=read_source_counts(db, criteria),
    )
