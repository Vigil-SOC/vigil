"""A person's close in the console stops the runs working the case.

``CaseWorkflowService.close_case`` queues the close here; the stop runs once the
outermost commit lands, so a rolled-back close stops nothing. Each run stops through
``stop_run`` and its backstop (``escalate_overdue``), and its open asks are settled
Not taken, not rejected: the case closed, nobody said no.
"""

from __future__ import annotations

import logging
from typing import Optional

from sqlalchemy import event
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

_PENDING = "case_close_stops"


def queue(session: Session, case_id: str, closer: str, principal: Optional[str]):
    session.info.setdefault(_PENDING, []).append((case_id, closer, principal))


@event.listens_for(Session, "after_commit")
def _stop_runs(session: Session) -> None:
    # A SAVEPOINT release fires this too; only the outermost commit counts.
    if session.in_nested_transaction():
        return
    pending = session.info.pop(_PENDING, None)
    if pending:
        stop(pending)


@event.listens_for(Session, "after_rollback")
def _drop_stops(session: Session) -> None:
    if not session.in_nested_transaction():
        session.info.pop(_PENDING, None)


def stop(pending: list[tuple[str, str, Optional[str]]]) -> None:
    """Stop the live runs of each (case id, closer, closer's principal). Never raises:
    the case is closed either way."""
    from core.auth import sign_in_runs
    from core.response.approval_service import settle_run_asks

    for case_id, closer, principal in pending:
        try:
            runs = sign_in_runs.case_runs(case_id)
            if not runs:
                continue
            # The closer as actor: a person's stop does not bring the case back
            # under Needs you.
            stopped = sign_in_runs._stop(
                runs,
                reason=f"stopped: case {case_id} was closed",
                actor=closer,
                settle=lambda run_id: settle_run_asks(
                    run_id, case_id, closer, principal
                ),
            )
            logger.info(
                "Closing %s by %s stopped %d of %d runs",
                case_id,
                closer,
                len(stopped),
                len(runs),
            )
        except Exception:  # noqa: BLE001
            logger.exception("could not stop the runs of closed case %s", case_id)
