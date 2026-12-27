"""A run's challenge to another case's closed conclusion, held on its run (#7170).

``challenge_conclusion`` on a closed case that is not the run's own writes
nothing on that case: the call waits under ``HELD_KEY`` on the run's
``trigger_context``. At the run's end the run bridge decides each one when
the run completed malicious and its review upheld it, and drops them on any
other ending. An agent's conclusion the autonomy setting lets this run close
is corrected in one ``case.close`` entry; anything else is put in question.
"""

import logging
from typing import Any, Dict, List, Optional

from sqlalchemy import text

from core.cases.agent_closure import (
    CLOSE_ACTION,
    CLOSED_AS_MODEL,
    activity_actor,
    service_session,
)
from core.cases.case_trail import DISAGREEMENT_ACTIVITY
from core.cases.closure import (
    CHANNEL_AGENT,
    ChallengeRefused,
    ClosureCategory,
    open_challenge,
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
    """Any ending but an upheld attack: the held calls go, nothing is written."""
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
    """An upheld attack verdict: correct or question each held closed-case call."""
    for call in held(run_id):
        if call.get("kind", "closed") != "open":
            _decide(run_id, from_case, call)


def decide_open(run_id: str, from_case: str) -> None:
    """A standing answer: record held disagreements on other open cases (#7513)."""
    for call in held(run_id):
        if call.get("kind") == "open":
            _decide_open(run_id, from_case, call)


def _decide_open(run_id: str, from_case: str, call: Dict[str, Any]) -> bool:
    """Record one held open-case disagreement; False when dropped."""
    from core.storage.service import OPEN, append_to_case, case_for_write

    case_id = call["case_id"]
    dropped: Optional[str] = None
    with service_session() as session:
        case = case_for_write(session, case_id, write=OPEN)
        closure = session.get(CaseClosureInfo, case_id, populate_existing=True)
        if not from_case:
            dropped = "the run has no case"
        elif not isinstance(case, Case):
            dropped = "the case is gone"
        elif case.status == "closed":
            dropped = "the case was closed since the call"
        elif person_concluded(session, closure) or open_challenge(closure) is not None:
            dropped = "a person's conclusion or challenge now stands on the case"
        else:
            already = any(
                isinstance(a, dict)
                and a.get("activity_type") == DISAGREEMENT_ACTIVITY
                and isinstance(a.get("details"), dict)
                and a["details"].get("from_case") == from_case
                and a["details"].get("run_id") == run_id
                for a in case.activities or []
            )
            if not already:
                now = utcnow().isoformat() + "Z"
                conclusion = str(call.get("conclusion") or "")
                what = conclusion.replace("_", " ") or "otherwise"
                evidence = str(call.get("evidence") or "")
                finding_ids = list(call.get("finding_ids") or [])
                cites = (
                    f" (cites {len(finding_ids)} alert"
                    f"{'' if len(finding_ids) == 1 else 's'})"
                    if finding_ids
                    else ""
                )
                entry = {
                    "timestamp": now,
                    "activity_type": DISAGREEMENT_ACTIVITY,
                    "description": (
                        f"Run {run_id} on {from_case} disagreed: "
                        f"would conclude {what}{cites}. {evidence}"
                    ).strip(),
                    "details": {
                        "from_case": from_case,
                        "run_id": run_id,
                        "conclusion": conclusion,
                        "evidence": evidence,
                        "finding_ids": finding_ids,
                        "at": call.get("at") or now,
                    },
                    **activity_actor(session=session),
                }
                append_to_case(session, case_id, {"activities": entry}, write=OPEN)
        _take(session, run_id, case_id)
    if dropped:
        _note_dropped(run_id, case_id, dropped)
        return False
    return True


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
    standing: Optional[str] = None,
    *,
    kind: str = "closed",
) -> Dict[str, Any]:
    """What the tool keeps on the run's row."""
    return {
        "case_id": case_id,
        "conclusion": conclusion,
        "evidence": evidence,
        "finding_ids": finding_ids,
        "standing": standing,
        "kind": kind,
        "at": utcnow().isoformat() + "Z",
    }
