"""The one owner of ``workflow_runs.status``.

The statuses, which are live, and the moves between them are declared in
``services/agent/contracts/facts.json`` (``run_statuses``). Every write to the
column goes through ``write_run_status``, which reads the row under a lock, checks
the move against that declaration and only then writes, so a finished run is never
overwritten by a second writer. ``scripts/check_status_writes.py`` fails a write
made anywhere else.

The shape (landed, refused with what the row was, not read) is the daemon's
``StatusWrite``: core cannot import from the daemon. The investigations store is a
sibling's to add: its function takes the same shape over ``INVESTIGATION_STATUS_PROPS``.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Callable, NamedTuple, Optional

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from core.shared_facts import RUN_STATUS_PROPS
from core.storage.connection import get_db_manager
from core.storage.models import WorkflowRun
from core.time import utcnow

logger = logging.getLogger(__name__)

LIVE_RUN_STATUSES = tuple(s for s, p in RUN_STATUS_PROPS.items() if p["live"])
FINISHED_RUN_STATUSES = tuple(s for s, p in RUN_STATUS_PROPS.items() if not p["live"])
# The word the case reads a live run as: a run with no ``Investigation`` row (``/hunt``).
RUN_CASE_STATE = {
    s: p["case_state"] for s, p in RUN_STATUS_PROPS.items() if p["case_state"]
}

# duration_ms columns are int4; a longer duration (~24.8 days) is stored as NULL.
DURATION_MS_MAX = 2_147_483_647

_UUID = "^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$"


class StatusWrite(NamedTuple):
    """How a status write ended: landed, refused (the row moved on) or not_read.

    Truthy when it landed, so a caller that only asks "did it work" keeps working.
    A repeat of the ending the row already has lands as a no-op (``repeat``).
    """

    outcome: str
    was: Optional[str] = None  # the status the row held, when it was read
    repeat: bool = False

    @property
    def landed(self) -> bool:
        return self.outcome == "landed"

    @property
    def refused(self) -> bool:
        return self.outcome == "refused"

    @property
    def already_finished(self) -> bool:
        return self.refused and self.was in FINISHED_RUN_STATUSES

    def __bool__(self) -> bool:
        return self.landed


def _record_ended(session: Any, run_id: str) -> bool:
    """Whether the run's record in ``agent_events`` holds a terminal."""
    return bool(
        session.execute(
            text(
                "SELECT 1 FROM agent_events WHERE kind = 'terminal' "
                "AND run_id = CASE WHEN :run_id ~* :uuid THEN CAST(:run_id AS uuid) END "
                "LIMIT 1"
            ),
            {"run_id": run_id, "uuid": _UUID},
        ).first()
    )


def write_run_status(
    run_id: str,
    status: str,
    apply: Optional[Callable[[WorkflowRun, str], None]] = None,
    *,
    outcome: Optional[str] = None,
    finished_at: Optional[datetime] = None,
    precondition: Optional[Callable[[Any], bool]] = None,
    from_bridge_terminal: bool = False,
) -> StatusWrite:
    """Move a run to ``status`` if the declared moves allow it.

    ``apply(row, was)`` writes the rest of the row, on a write that changes
    something: a repeat of a finished run's ending skips it, so the clock and the
    cost of the first ending stand. ``outcome`` is compared, with the status, to
    tell a repeat from a different ending; it is not written here.
    ``precondition(session)`` is checked under the row lock, for a writer whose
    right to write depends on more than the status (the lost-start pass).
    """
    try:
        with get_db_manager().session_scope() as session:
            # Locked, so two writers cannot both see the row unfinished.
            row = session.get(WorkflowRun, run_id, with_for_update=True)
            if row is None:
                logger.warning("run status write: unknown run %s", run_id)
                return StatusWrite("not_read")
            was = row.status
            if precondition is not None and not precondition(session):
                return StatusWrite("refused", was)
            finished = was in FINISHED_RUN_STATUSES
            # A row finished ahead of its record's terminal yields to the bridge's
            # delivery of that terminal: a hunt's truthful ending after a cancel.
            # Only the bridge writes outcome, so a NULL one is an ending by anyone
            # else. #6305 (stop procedure) deletes this.
            yields = (
                from_bridge_terminal
                and finished
                and row.outcome is None
                and _record_ended(session, run_id)
            )
            if finished and not yields and status == was:
                if (
                    outcome is None
                    or row.outcome is None
                    or row.outcome == outcome[:80]
                ):
                    return StatusWrite("landed", was, repeat=True)
                move = False
            else:
                move = yields or status == was or status in RUN_STATUS_PROPS[was]["to"]
            if not move:
                level = (
                    logging.WARNING if status in FINISHED_RUN_STATUSES else logging.INFO
                )
                logger.log(
                    level,
                    "run %s: refused a write to %s (outcome %s), it is already %s",
                    run_id,
                    status,
                    outcome,
                    was,
                )
                return StatusWrite("refused", was)
            row.status = status
            if status in FINISHED_RUN_STATUSES:
                now = finished_at or utcnow()
                row.finished_at = now
                if row.started_at is not None:
                    ms = int((now - row.started_at).total_seconds() * 1000)
                    row.duration_ms = ms if ms <= DURATION_MS_MAX else None
            if apply is not None:
                apply(row, was)
            return StatusWrite("landed", was)
    except SQLAlchemyError as exc:
        logger.error("Could not write run status %s: %s", run_id, exc)
        return StatusWrite("not_read")
