"""The one owner of ``workflow_runs.status`` and ``investigations.status``.

The statuses, which are live, and the moves between them are declared in
``services/agent/contracts/facts.json`` (``run_statuses``, ``investigation_statuses``).
Every write to either column goes through ``write_run_status`` or
``write_investigation_status``, which read the row under a lock, check the move
against that declaration and only then write, so a finished row is never
overwritten by a second writer. ``scripts/check_status_writes.py`` fails a write
made anywhere else. Both return a ``StatusWrite``.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Callable, NamedTuple, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from core.shared_facts import INVESTIGATION_STATUS_PROPS, RUN_STATUS_PROPS
from core.storage.connection import get_db_manager
from core.storage.models import Investigation, WorkflowRun
from core.time import utcnow

logger = logging.getLogger(__name__)

LIVE_RUN_STATUSES = tuple(s for s, p in RUN_STATUS_PROPS.items() if p["live"])
FINISHED_RUN_STATUSES = tuple(s for s, p in RUN_STATUS_PROPS.items() if not p["live"])
FINISHED_INVESTIGATION_STATUSES = tuple(
    s for s, p in INVESTIGATION_STATUS_PROPS.items() if not p["live"]
)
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
    cost_usd: float = 0.0  # an investigation's cost, read under the same lock

    @property
    def landed(self) -> bool:
        return self.outcome == "landed"

    @property
    def refused(self) -> bool:
        return self.outcome == "refused"

    @property
    def already_finished(self) -> bool:
        # The two stores share no status name that is live in one and finished in the other.
        return self.refused and (
            self.was in FINISHED_RUN_STATUSES
            or self.was in FINISHED_INVESTIGATION_STATUSES
        )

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


def write_investigation_status(
    inv_id: str,
    status: str,
    replaces: Tuple[str, ...],
    *,
    notes: Optional[str] = None,
    activity: Optional[str] = None,
    started: bool = False,
    record_error: bool = True,
    session: Optional[Session] = None,
) -> StatusWrite:
    """Move an investigation to ``status`` if the row still holds one of ``replaces``.

    ``replaces`` is the caller's stale-read guard, checked under the row lock, so a
    decision made on an old read never undoes a kill or a finish; the declared moves
    are checked as well. A same-status write lands (a live row re-asserted); a repeat
    of a finished status, where ``replaces`` allows it, lands as a no-op that keeps
    the first ``completed_at``. A row holding a status that is not declared (a
    ``review_submitted`` row a pre-#2324 daemon left) moves on ``replaces`` alone.

    ``activity`` is the park reason a paused row shows; any other write clears it.
    ``notes`` is ``master_review_notes``, and a failed row's ``last_error`` too
    unless ``record_error`` is off. ``started`` sets ``started_at`` on first enqueue
    only, so a resume keeps the run's clock. With ``session`` the write joins the
    caller's transaction (and its errors are the caller's); without, it has its own.
    """

    def write(db: Session) -> StatusWrite:
        # populate_existing: a row the caller already loaded must be read afresh.
        row = db.get(
            Investigation, inv_id, with_for_update=True, populate_existing=True
        )
        if row is None:
            logger.error("investigation status write: row %s not found", inv_id)
            return StatusWrite("not_read")
        was = row.status
        if was not in replaces:
            return StatusWrite("refused", was)
        finished = was in FINISHED_INVESTIGATION_STATUSES
        if finished and status == was:
            return StatusWrite("landed", was, repeat=True, cost_usd=row.cost_usd or 0.0)
        declared = INVESTIGATION_STATUS_PROPS.get(was)
        if declared is not None and status != was and status not in declared["to"]:
            return StatusWrite("refused", was)
        row.status = status
        row.current_activity = activity
        if notes:
            row.master_review_notes = notes
            if status == "failed" and record_error:
                row.last_error = notes
        # On the move into a finished status only, so the first end time stands.
        if status in FINISHED_INVESTIGATION_STATUSES and not finished:
            row.completed_at = utcnow()
        if started and row.started_at is None:
            row.started_at = utcnow()
        return StatusWrite("landed", was, cost_usd=row.cost_usd or 0.0)

    if session is not None:
        return write(session)
    try:
        with get_db_manager().session_scope() as db:
            return write(db)
    except SQLAlchemyError as exc:
        logger.error("Could not write investigation status %s: %s", inv_id, exc)
        return StatusWrite("not_read")
