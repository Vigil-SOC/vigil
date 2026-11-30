"""A Parallel Run's hold on imported history (#5466).

While a run is open or in its grace, the tickets imported from the analysts' own
work for the run's window are kept out of every read a Vigil run makes of
episodic memory, so Vigil's investigations are not shaped by the answer key. The
window is the run's ``started_at`` to ``planned_end``; the hold lasts until the
cut-off. A run waiting for its tickets, or frozen, holds nothing.

No held set is stored: the window is read from the run row (one small read,
cached a few seconds) and applied in recall's SQL. If the row cannot be read the
window is everything, so every imported row is held.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import NamedTuple, Optional

from sqlalchemy import text

from core.agents.attribution import current_claims
from core.storage.models import ParallelRun
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

_TTL_S = 5.0
_UTC = timezone.utc


class Hold(NamedTuple):
    """The window held, as aware UTC. ``run_id`` is None when the run was unreadable."""

    run_id: Optional[str]
    start: datetime
    end: datetime


# Bound when nothing is held: the predicate is switched off, the values just type.
NO_WINDOW = (datetime(1970, 1, 1, tzinfo=_UTC),) * 2
_EVERYTHING = Hold(
    None, datetime(1, 1, 1, tzinfo=_UTC), datetime(9999, 12, 31, tzinfo=_UTC)
)

_cached: Optional[tuple[float, Optional[Hold]]] = None


def _read() -> Optional[Hold]:
    from core.reporting.parallel_run import GRACE_STATE, OPEN, state_of

    with unit_of_work() as session:
        row = session.query(ParallelRun).filter(ParallelRun.frozen_at.is_(None)).first()
        if row is None or state_of(row, utcnow()) not in (OPEN, GRACE_STATE):
            return None
        # The row is naive UTC; the episodic columns are timestamptz.
        return Hold(
            row.run_id,
            row.started_at.replace(tzinfo=_UTC),
            row.planned_end.replace(tzinfo=_UTC),
        )


def current() -> Optional[Hold]:
    """The window to hold now, or None. An unreadable run row holds everything."""
    global _cached
    if _cached is not None and _cached[0] > time.monotonic():
        return _cached[1]
    try:
        hold = _read()
    except Exception:  # noqa: BLE001 - not cached: "no run" is not what happened
        logger.warning(
            "Could not read the Parallel Run; holding all imported history",
            exc_info=True,
        )
        return _EVERYTHING
    _cached = (time.monotonic() + _TTL_S, hold)
    return hold


def for_caller() -> Optional[Hold]:
    """The hold on the current read: only a run's own read is held. A person's is not."""
    claims = current_claims()
    return current() if claims is not None and claims.run_id else None


_HELD_FOR_CASE = text("""
    SELECT coalesce(sum(coalesce((dropped #>> '{held,verdicts}')::int, 0)
                      + coalesce((dropped #>> '{held,sightings}')::int, 0)), 0)
    FROM episodic_read_log
    WHERE own_case = :case_id AND dropped ? 'held'
""")


def held_for_case(case_id: str) -> int:
    """Imported rows held from reads made for this case, summed from the read log."""
    with unit_of_work() as session:
        return int(session.execute(_HELD_FOR_CASE, {"case_id": case_id}).scalar() or 0)
