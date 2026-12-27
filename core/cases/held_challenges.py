"""A run's challenge to another case's closed conclusion, held on its run (#7170).

``challenge_conclusion`` on a closed case that is not the run's own writes
nothing on that case: the call waits under ``HELD_KEY`` on the run's
``trigger_context``. At the run's end the run bridge decides each one when
the run completed malicious and its review upheld it, and drops them on any
other ending. An agent's conclusion the autonomy setting lets this run close
is corrected in one ``case.close`` entry; anything else is put in question.

A call on another open case whose conclusion is an agent's (``kind`` open,
#7513) is decided when the run completed and its answer stands (upheld, or
nothing to review): it lands there as ``open_disagreements``' activity.
"""

import logging
from typing import Any, Dict, List, Optional

from sqlalchemy import text

from core.cases.agent_closure import CLOSE_ACTION, CLOSED_AS_MODEL, service_session
from core.cases.closure import (
    CHANNEL_AGENT,
    ChallengeRefused,
    ClosureCategory,
    person_concluded,
)
from core.storage.models import Case, CaseClosureInfo, WorkflowRun
from core.time import utcnow

logger = logging.getLogger(__name__)

HELD_KEY = "held_challenges"
DROPPED_ACTION = "agent.challenge_dropped"


def hold(run_id: str, call: Dict[str, Any]) -> None:
    """Keep ``call`` on the run's row; a later call on the same case replaces it."""
    with service_session() as session:
        row = session.get(WorkflowRun, run_id, with_for_update=True)
        if row is None:
            raise LookupError(f"run {run_id} not found")
        context = dict(row.trigger_context or {})
        kept = [
            c
            for c in context.get(HELD_KEY) or []
            if c.get("case_id") != call["case_id"]
        ]
        # A new dict, so the JSONB column is written rather than mutated in place.
        row.trigger_context = {**context, HELD_KEY: [*kept, call]}


def held(run_id: str) -> List[Dict[str, Any]]:
    with service_session() as session:
        row = session.get(WorkflowRun, run_id)
        calls = (row.trigger_context or {}).get(HELD_KEY) if row else None
    return [c for c in calls or [] if isinstance(c, dict) and c.get("case_id")]


def _take(session, run_id: str, case_id: Optional[str] = None) -> None:
    """Remove one held call (or all) from the run's row, in ``session``."""
    row = session.get(WorkflowRun, run_id, with_for_update=True)
    if row is None or HELD_KEY not in (row.trigger_context or {}):
        return
    context = dict(row.trigger_context)
    rest = [
        c
        for c in context.pop(HELD_KEY) or []
        if case_id and c.get("case_id") != case_id
    ]
    row.trigger_context = {**context, **({HELD_KEY: rest} if rest else {})}


def drop(run_id: str) -> None:
    """Whatever the ending left undecided goes; nothing is written on those cases."""
    with service_session() as session:
        _take(session, run_id)


def _standing_close_entry(session, case_id: str) -> Dict[str, Any]:
    """The newest ``case.close`` trail entry of the case, or {}."""
    row = session.execute(
        text(
            "SELECT payload FROM public.audit_trail WHERE payload->>'case_id' = :id "
            "AND payload->>'action' = :close ORDER BY seq DESC LIMIT 1"
        ),
        {"id": case_id, "close": CLOSE_ACTION},
    ).first()
    return row[0] if row and isinstance(row[0], dict) else {}


def _note_dropped(run_id: str, case_id: str, reason: str) -> None:
    """One line on the run's trail; never on the closed case's."""
    from core.audit import trail

    try:
        trail.append_or_hold(
            {
                trail.ACTION: DROPPED_ACTION,
                trail.ACTOR: trail.SYSTEM,
                trail.OUTCOME: trail.OUTCOME_DONE,
                "run_id": run_id,
                "challenged_case": case_id,
                "reason": reason,
            },
            actor_text=trail.SYSTEM,
        )
    except Exception:  # noqa: BLE001 — the call is dropped either way
        logger.exception("dropped challenge of run %s not recorded", run_id)


def decide(run_id: str, from_case: str) -> None:
    """An upheld attack verdict: correct or question each held call's closed case."""
    for call in held(run_id):
        if call.get("kind", "closed") == "closed":
            _decide(run_id, from_case, call)


def decide_open(run_id: str, from_case: str) -> None:
    """An answer that stands: each held call on an open case lands there as
    evidence (#7513)."""
    for call in held(run_id):
        if call.get("kind") == "open":
            _disagree(run_id, from_case, call)


def _disagree(run_id: str, from_case: str, call: Dict[str, Any]) -> bool:
    """One ``agent_run_disagreement`` on the case, read again under its lock;
    dropped when it was closed, or a person's conclusion or a challenge now
    stands there. The case's own fields are never written."""
    from core.cases import open_disagreements
    from core.cases.closure import open_challenge
    from core.storage.service import OPEN, append_to_case, case_for_write

    case_id = call["case_id"]
    dropped: Optional[str] = None
    with service_session() as session:
        case = case_for_write(session, case_id, write=OPEN)
        closure = session.get(CaseClosureInfo, case_id, populate_existing=True)
        if not isinstance(case, Case):
            dropped = "the case is gone"
        elif case.status == "closed":
            dropped = "the case was closed since the call"
        elif person_concluded(session, closure) or open_challenge(closure):
            dropped = "a person's conclusion or a challenge stands on it now"
        else:
            # Once per run: a retried delivery finds it there already.
            append_to_case(
                session,
                case_id,
                {"activities": open_disagreements.entry(from_case, run_id, call)},
                once=True,
                write=OPEN,
            )
        _take(session, run_id, case_id)
    if dropped:
        _note_dropped(run_id, case_id, dropped)
    return dropped is None


def _decide(run_id: str, from_case: str, call: Dict[str, Any]) -> Optional[str]:
    """``corrected`` or ``questioned``; None when the call was dropped. Runs
    with no held entry on the run's row too (#7171): ``_take`` is then a no-op."""
    from core.cases.case_workflow_service import CaseWorkflowService
    from core.response.ceiling import close_authority, close_held, finding_keys
    from core.storage.service import OPEN, case_for_write

    case_id = call["case_id"]
    # Read before the case's lock: the ceiling reads take connections of their own.
    with service_session() as session:
        entry = _standing_close_entry(session, case_id)
        priority = session.query(Case.priority).filter(Case.case_id == case_id).scalar()
    by_agent = entry.get("closed_as") == CLOSED_AS_MODEL
    allowed = by_agent and (
        close_held(run_id, finding_keys(case_id=case_id), priority=priority) is None
    )
    authority = close_authority(run_id) if allowed else None
    dropped: Optional[str] = None
    done = "corrected"
    with service_session() as session:
        case = case_for_write(session, case_id, write=OPEN)
        closure = session.get(CaseClosureInfo, case_id, populate_existing=True)
        if not isinstance(case, Case) or case.status != "closed" or closure is None:
            dropped = "the case was reopened since the call"
        elif closure.closure_category != call.get("standing"):
            dropped = (
                f"its conclusion changed since the call, from {call.get('standing')} "
                f"to {closure.closure_category}"
            )
        elif (
            allowed
            and entry.get("category") == closure.closure_category
            and closure.close_channel == CHANNEL_AGENT
            and not person_concluded(session, closure)
        ):
            evidence = call.get("evidence") or ""
            CaseWorkflowService().close_case(
                session,
                case_id,
                closure_category=ClosureCategory(call["conclusion"]),
                closed_by=run_id,
                closure_notes=f"Corrected from {from_case} by {run_id}: {evidence}",
                reason=evidence,
                by_model=True,
                run_id=run_id,
                authority=authority,
                moved=False,
                write=OPEN,
                take_ownership=False,
                from_case=from_case,
            )
        else:
            done = "questioned"
            try:
                CaseWorkflowService.question(
                    session,
                    case_id,
                    closure,
                    conclusion=ClosureCategory(call["conclusion"]),
                    evidence=call.get("evidence") or "",
                    finding_ids=list(call.get("finding_ids") or []),
                    run_id=run_id,
                    from_case=from_case,
                )
            except ChallengeRefused as exc:
                dropped = f"refused ({exc.code})"
        _take(session, run_id, case_id)
    if dropped:
        _note_dropped(run_id, case_id, dropped)
        return None
    return done


def held_call(
    case_id: str,
    conclusion: str,
    evidence: str,
    finding_ids: List[str],
    standing: Optional[str],
    kind: str = "closed",
) -> Dict[str, Any]:
    """What the tool keeps on the run's row; ``kind`` open is a disagreement
    with an open case's agent conclusion (#7513)."""
    return {
        "case_id": case_id,
        "kind": kind,
        "conclusion": conclusion,
        "evidence": evidence,
        "finding_ids": finding_ids,
        "standing": standing,
        "at": utcnow().isoformat() + "Z",
    }
