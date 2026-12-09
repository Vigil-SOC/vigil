"""Finding arrivals in a count range, grouped by source.

Overview and the Triage strip both call this. "today" is the UTC calendar
day and "24h" the rolling ``[now - 24h, now)``, both on the naive timestamps
``utcnow()`` already writes.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Optional

from sqlalchemy import func, or_

from core.memory.source_tier import NOT_EVIDENCE_SOURCES
from core.storage.connection import get_db_manager
from core.storage.models import FederationSource, Finding
from core.time import utcnow


def is_not_evidence_source(name: object) -> bool:
    """True when ``name`` matches a self-observing source after trim + lowercase."""
    return isinstance(name, str) and name.strip().lower() in NOT_EVIDENCE_SOURCES


def is_evidence_source_column(column):
    """SQL predicate matching rows whose source column is not a non-evidence name."""
    # SQL-standard 1-arg TRIM + LOWER works across PostgreSQL and SQLite; strip
    # ASCII whitespace characters via nested replace/trim only if needed.
    normalized = func.lower(
        func.trim(
            func.replace(
                func.replace(func.replace(column, "\t", " "), "\n", " "), "\r", " "
            )
        )
    )
    return or_(column.is_(None), ~normalized.in_(NOT_EVIDENCE_SOURCES))


def is_evidence_finding():
    """SQL predicate keeping self-observing sources (such as ``probe``) out of queues."""
    return is_evidence_source_column(Finding.data_source)


def utc_day_bounds(day: Optional[date] = None) -> tuple[datetime, datetime]:
    """``[start, end)`` for one UTC calendar day, naive like the columns."""
    if day is None:
        day = utcnow().date()
    start = datetime(day.year, day.month, day.day)
    return start, start + timedelta(days=1)


# ``[start, end)`` a count is bounded to; None counts every row.
Window = Optional[tuple[datetime, datetime]]


def range_window(range: str, now: Optional[datetime] = None) -> Window:
    """The window for a count range: ``today``, ``24h``, or None for ``all``."""
    if range == "all":
        return None
    if now is None:
        now = utcnow()
    now = now.replace(tzinfo=None)
    if range == "24h":
        return now - timedelta(hours=24), now
    return utc_day_bounds(now.date())


def window_fields(range: str, window: Window) -> dict:
    """The payload keys naming a ``24h`` window, ISO UTC; empty for the others."""
    if range != "24h" or window is None:
        return {}
    start, end = window
    return {
        "window_start": start.isoformat() + "Z",
        "window_end": end.isoformat() + "Z",
    }


def arrivals_today_by_source(window: Window) -> list[dict]:
    """Findings with ``created_at`` in ``window`` (ever when None), grouped by ``data_source``.

    An enabled federation source with no arrivals is still a source, at
    zero. The group-by alone would drop it.
    """
    db = get_db_manager()
    with db.session_scope() as session:
        query = session.query(
            Finding.data_source, func.count(Finding.finding_id)
        ).filter(is_evidence_finding())
        if window is not None:
            start, end = window
            query = query.filter(Finding.created_at >= start, Finding.created_at < end)
        grouped = query.group_by(Finding.data_source).all()
        enabled = {
            row[0]
            for row in session.query(FederationSource.source_id)
            .filter(
                FederationSource.enabled.is_(True),
                is_evidence_source_column(FederationSource.source_id),
            )
            .all()
        }
    counts = {source: int(count) for source, count in grouped}
    names = sorted(set(counts) | enabled)
    return [{"data_source": name, "count": counts.get(name, 0)} for name in names]
