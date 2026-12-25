"""Which runs may not close or rename a case a merge brought work to (#7078).

A run that began before a merge into the case may be answering about the case
that was merged away, and a run that came with the merge may still be changing
what the case holds. Both rules read the one merge rule (``core.storage.case_merges``).
Only Vigil's own runs are refused; a person's close and an outside caller's are not.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import List, Optional, Tuple

from sqlalchemy.orm import Session

from core.storage import case_merges as merges
from core.storage.models import IntakeTrigger, WorkflowRun
from core.time import utcnow

# How long after a merge its look may hide a close held for a person.
LOOK_WINDOW = timedelta(hours=4)


def _into(session: Session, case_id: str) -> List[Tuple[datetime, str]]:
    """``(when, merged-away case)`` of each merge made into the case, oldest first."""
    return sorted(
        (when, source)
        for source, moves in merges.edges(session).items()
        for when, target in moves
        if target == case_id
    )


def refusal(session: Session, case_id: str, run_id: str) -> Optional[str]:
    """Why this run may not close or rename the case, as a clause that follows
    "the title was not applied:"; None when it may."""
    into = _into(session, case_id)
    if not into:
        return None
    started = merges.naive(
        session.query(WorkflowRun.started_at)
        .filter(WorkflowRun.run_id == run_id)
        .scalar()
    )
    for when, source in into:
        if started is not None and started < when:
            return (
                f"this run began before case {source} was merged into this case, so "
                "only a person may close or rename it"
            )

    from core.cases.case_records_service import moved_working

    if came := moved_working(session, [case_id]).get(case_id):
        return (
            f"a run that came with the merge of case {sorted(came)[0]} is still "
            "working, so only a person may close or rename this case until it ends"
        )
    return None


def look_waits(session: Session, case_id: str) -> bool:
    """Whether the look the latest merge into the case queued is still to come or
    running, so a close held by the merge stays out of Needs you. Over after
    ``LOOK_WINDOW``, or once the look is gone from the queue and no run is live on
    the case: the look never started, was dropped, or ended with the case open."""
    into = _into(session, case_id)
    if not into or utcnow() - into[-1][0] >= LOOK_WINDOW:
        return False
    if (
        session.query(IntakeTrigger.id)
        .filter(
            IntakeTrigger.kind == "case_review",
            IntakeTrigger.state == "queued",
            IntakeTrigger.payload["case_id"].astext == case_id,
        )
        .first()
        is not None
    ):
        return True
    from core.cases.case_records_service import run_liveness

    return bool(run_liveness(session, [case_id]).get(case_id))
