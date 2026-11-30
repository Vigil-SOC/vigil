"""Did each alert source deliver over the last 30 days, for the Proof Report.

Figures and a flag, stored at ``evidence["proof.delivery"]``. Read from stored
Findings by ``data_source`` in one query, so sample and probe alerts, which
are not health rows, are never counted. Days are 24-hour days counted back
from the window's end. A source needs a person when it has no alert in the
last 7 days or a gap longer than 7 days; the report never says "failed". A
failed read is "not checked"; the other modules still complete.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func

from core.reporting.day1 import _iso
from core.reporting.production_alerts import (
    _arrival,
    _naive,
    _newest,
    alert_sources,
)
from core.storage.models import Finding
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

DAYS = 30
RECENT_DAYS = 7
PUSH_NOTE = (
    "The gap can't be measured: this source's alerts carry the sender's name, "
    "so only its last arrival is shown."
)


def delivery(window_end: datetime) -> dict[str, Any]:
    """The body stored at ``evidence["proof.delivery"]``."""
    try:
        return _delivery(_naive(window_end))
    except Exception as exc:  # noqa: BLE001 - the other modules still complete
        logger.error("Proof Report could not read delivery: %s", type(exc).__name__)
        return {
            "not_checked": f"not checked: could not read alert delivery ({type(exc).__name__})."
        }


def _delivery(end: datetime) -> dict[str, Any]:
    start = end - timedelta(days=DAYS)
    sources, names = alert_sources(end)
    stored = [name for name in names.values() if name]
    newest = _newest(end, stored)
    present = _days(stored, start, end)
    rows = []
    for row in sources:
        source_id = str(row.get("source_id") or "source")
        name = names.get(row.get("source_id"))
        last = _arrival(row, name, newest)
        body: dict[str, Any] = {
            "source": source_id,
            "last_arrival": _iso(last) if last else None,
        }
        if name is None:
            body.update(measured=False, note=PUSH_NOTE)
        else:
            body.update(_figures(present.get(name, set())))
        rows.append(body)
    return {
        "window": {"start": _iso(start), "end": _iso(end), "length": f"{DAYS} days"},
        "days": DAYS,
        "recent_days": RECENT_DAYS,
        "sources": rows,
    }


def _days(names: list[str], start: datetime, end: datetime) -> dict[str, set[int]]:
    """Per data_source, the days back from the end (0 is the latest) with an alert."""
    if not names:
        return {}
    age = func.floor(func.extract("epoch", end - Finding.created_at) / 86400)
    with unit_of_work() as session:
        rows = (
            session.query(Finding.data_source, age)
            .filter(
                Finding.data_source.in_(names),
                Finding.created_at > start,
                Finding.created_at <= end,
            )
            .group_by(Finding.data_source, age)
            .all()
        )
    present: dict[str, set[int]] = {}
    for source, day in rows:
        present.setdefault(source, set()).add(int(day))
    return present


def _figures(present: set[int]) -> dict[str, Any]:
    # Longest run of empty days, counting each edge of the window.
    gap = run = 0
    for day in range(DAYS):
        run = 0 if day in present else run + 1
        gap = max(gap, run)
    quiet_lately = not any(day < RECENT_DAYS for day in present)
    return {
        "measured": True,
        "days_with_alerts": len(present),
        "longest_gap_days": gap,
        "needs_a_person": quiet_lately or gap > RECENT_DAYS,
    }
