"""Which runs may not close or rename a case a merge brought work to (#7078).

A run that began before a merge into the case may be answering about the case
that was merged away, and a run that came with the merge may still be changing
what the case holds. Both rules read the one merge rule (``core.storage.case_merges``).
Only Vigil's own runs are refused; a person's close and an outside caller's are not.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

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


def _recorded(session: Session, case_id: str) -> List[Tuple[datetime, str, str, dict]]:
    """``(when, merged-away case, its target, conclusions)`` of each merge into the case, at any
    depth, as its ``case_merged`` recorded them (#7075), newest first. Read from
    the case's own activities: a merge's entry is carried on with the rest."""
    from core.storage.models import Case

    case = session.get(Case, case_id)
    entries = [
        entry.get("details") or {}
        for entry in (case.activities if case is not None else None) or []
        if isinstance(entry, dict) and entry.get("activity_type") == "case_merged"
    ]
    if not entries:
        return []
    edges = merges.edges(session)
    fed = merges.merged_into(edges, case_id)
    found: Dict[Tuple[str, str], dict] = {}
    for details in entries:
        source, target = details.get("source_case_id"), details.get("target_case_id")
        if source in fed and isinstance(details.get("conclusions"), dict):
            found[(source, target)] = details["conclusions"]
    out = []
    for (source, target), said in found.items():
        when = next(
            (w for w, t in reversed(edges.get(source, [])) if t == target), None
        )
        if when is not None:
            out.append((when, source, target, said))
    return sorted(out, key=lambda one: one[0], reverse=True)


def _parsed(value: Optional[str]) -> Optional[datetime]:
    """A recorded ``...Z`` time, naive UTC; None when unreadable."""
    try:
        return merges.naive(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except (AttributeError, ValueError):
        return None


def _settled_since(session: Session, closure, when: datetime) -> bool:
    """A person closed or concluded on the case after ``when``."""
    from core.cases.closure import closed_by_person, person_concluded

    at = merges.naive(getattr(closure, "closed_at", None))
    return (
        at is not None
        and at >= when
        and (
            closed_by_person(closure.close_channel)
            or person_concluded(session, closure)
        )
    )


def merged_conclusion(
    session: Session, case_id: str, closure, category: str
) -> Optional[dict]:
    """A person's conclusion that came with a merge into the case and that
    ``category`` contradicts, while no person has chosen what stands since (#7168):
    no choice on that merge, no person's close of the case after it. None when
    the close may land. The caller has checked the case holds no person's own."""
    from core.cases.closure import ClosureCategory, same_conclusion

    if category == ClosureCategory.UNSPECIFIED.value:
        return None
    recorded = _recorded(session, case_id)
    # What each merged-away case concluded when it was merged on, by that case.
    left_with = {source: said.get("source") or {} for _w, source, _t, said in recorded}
    for when, source, target, said in recorded:
        came = said.get("source") or {}
        if not came.get("person_concluded") or said.get("chosen_by"):
            continue
        if _settled_since(session, closure, when):
            continue
        # Deeper in the chain: a person concluded on the case it went into after.
        later = left_with.get(target) or {}
        at = _parsed(later.get("closed_at"))
        if later.get("person_concluded") and at is not None and at >= when:
            continue
        if not same_conclusion(category, came.get("category")):
            return {**came, "case_id": source, "merged_at": when}
    return None


def held_reason(would: str, came: dict) -> str:
    """The held close's reason, naming both conclusions (#7168)."""
    word = lambda v: str(v or "a conclusion").replace("_", " ")  # noqa: E731
    return (
        f"an agent would conclude {word(would)}; {came.get('closed_by') or 'a person'} "
        f"concluded {word(came.get('category'))} on {came.get('case_id')}, merged here"
    )


def recorded_conclusions(session: Session, case_id: str, closure) -> List[dict]:
    """Each conclusion a merge brought to the case, for its page (#7168): which case
    it came from, and whether it is the one standing here. One whose case the
    reader can't read is only marked restricted."""
    from core.auth.permissions import may_read_case
    from core.storage.models import Case

    out = []
    for when, source, _target, said in _recorded(session, case_id):
        came = said.get("source")
        if not came or not came.get("category"):
            continue
        # The choice copies author and time, so the row still reads as this one.
        stands = (
            closure is not None
            and closure.closure_category == came.get("category")
            and (closure.closed_at.isoformat() + "Z" if closure.closed_at else None)
            == came.get("closed_at")
        )
        row = session.get(Case, source)
        merged_at = when.isoformat() + "Z"
        if row is not None and not may_read_case(row):
            out.append({"restricted": True, "stands": stands, "merged_at": merged_at})
            continue
        out.append(
            {
                "case_id": source,
                "title": row.title if row is not None else None,
                "category": came.get("category"),
                "closed_by": came.get("closed_by"),
                "closed_at": came.get("closed_at"),
                "reason": came.get("reason"),
                "person_concluded": bool(came.get("person_concluded")),
                "merged_at": merged_at,
                "choice": said.get("standing") if said.get("chosen_by") else None,
                "stands": stands,
            }
        )
    return out
