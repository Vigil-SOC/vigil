"""What a close would leave unsettled on a case (#7149).

One check for every close that asks it: an agent's close waits on what it
returns, the Jira prepared close lists it. Each item has a ``kind`` and a
``reason``; a part that could not be read is an ``unchecked`` item, never
settled. Containment (#7194) and failed steps (#7190) join as their own kinds.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import text

logger = logging.getLogger(__name__)

RUN = "run"
STEP = "step"
FAILED_STEP = "failed_step"
ALERTS = "alerts"
KEEP_OPEN = "keep_open"
ALARM = "alarm"
CONTAINMENT = "containment"
UNCHECKED = "unchecked"

# What a close concludes when it says an attack happened (``resolved`` is the old word).
ATTACK_OUTCOMES = frozenset({"attack_confirmed", "attack_blocked", "resolved"})

# Written by the Needs you work (#7152); only read here.
KEEP_OPEN_ACTION = "case.close.keep_open"


def unsettled(
    case_id: str,
    *,
    closing_run: Optional[str] = None,
    agent: bool = False,
    outcome: Optional[str] = None,
    since: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """The items a close of ``case_id`` would leave, empty when it is settled.

    ``closing_run``: the run making the close, which is not work it waits on.
    ``agent``: an agent's close, which a person's Keep open also holds.
    ``outcome``: what the close concludes; any but an attack (or none) is not one.
    ``since``: when the close began waiting, for a person's answer to a timed act.
    """
    items: List[Dict[str, Any]] = []
    attack = getattr(outcome, "value", outcome) in ATTACK_OUTCOMES
    parts: List[tuple[str, Callable[[], List[Dict[str, Any]]]]] = [
        ("live runs", lambda: _runs(case_id, closing_run)),
        ("steps", lambda: _steps(case_id)),
        ("containment", lambda: _containment(case_id, attack, since)),
        ("failed steps", lambda: _failed_steps(case_id)),
        ("unread alerts", lambda: _alerts(case_id, closing_run)),
    ]
    if agent:
        parts.append(("Keep open", lambda: _kept_open(case_id)))
        parts.append(("confirmed attack", lambda: _alarm(case_id)))
    for part, read in parts:
        try:
            items += read()
        except Exception:  # noqa: BLE001 - unknown is never settled
            logger.exception("could not check the %s of case %s", part, case_id)
            items.append(
                {
                    "kind": UNCHECKED,
                    "part": part,
                    "reason": f"the {part} couldn't be checked",
                }
            )
    # One item per action: an interrupted act is also an accepted step.
    failed = {i["action_id"] for i in items if i["kind"] == FAILED_STEP}
    return [i for i in items if not (i["kind"] == STEP and i["action_id"] in failed)]


def said(items: List[Dict[str, Any]]) -> str:
    """The items as one clause, for an activity or a refusal."""
    return "; ".join(i["reason"] for i in items)


# The optional field an API or outside MCP close sends to close over open work (#7151).
OVER_FIELD = "close_over_open_work"


def holding(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The items that refuse an outside close, or conflict a person's: all but
    unread alerts, which are only recorded (D15), and containment that has an end
    time or someone answering for it, which the close puts in front of a person."""
    return [
        i
        for i in items
        if i["kind"] != ALERTS and not (i["kind"] == CONTAINMENT and i["timed"])
    ]


def fingerprint(items: List[Dict[str, Any]]) -> str:
    """A short hash of what a close would go over (D15): a new run or step
    changes it; a new alert, or a part that couldn't be read once, does not. A
    timed act is left out: whether it is listed depends on the outcome chosen."""
    keys = sorted(
        json.dumps(recorded(i), sort_keys=True)
        for i in holding(items)
        if i["kind"] != UNCHECKED
    )
    return hashlib.sha256("\n".join(keys).encode()).hexdigest()[:16]


def recorded(item: Dict[str, Any]) -> Dict[str, Any]:
    """An item as a close's audit entry keeps it: ids, never its reason text."""
    return {k: v for k, v in item.items() if k != "reason"}


PERSON = "person"
OUTSIDE = "outside"


def closer_kind() -> Optional[str]:
    """Whose close is checked here (#7151): a person (console cookie or the
    dev-mode local account), or an outside caller (API token, bearer session,
    outside /mcp client). None for Vigil's own runs and chat, whose closes
    #7149 handles, and for anything with nobody bound."""
    from core.cases.agent_closure import SEAL_OUTSIDE, closer_is_person, seal_caller

    if closer_is_person():
        return PERSON
    return OUTSIDE if seal_caller() == SEAL_OUTSIDE else None


def outside_refusal(
    items: List[Dict[str, Any]], over: bool, console: bool = False
) -> Optional[str]:
    """Why an outside close of the case is refused, or None when it goes ahead.
    A part that couldn't be checked refuses even with ``OVER_FIELD``. With
    ``console`` (an outside /mcp client) open work refuses whatever ``over`` is,
    and the message points to the console without naming the field."""
    unchecked = [i for i in items if i["kind"] == UNCHECKED]
    if unchecked:
        return (
            f"Not closed: {said(unchecked)}, so what the close would go over is "
            "unknown. Try again. Nothing was changed."
        )
    if (open_ := holding(items)) and (console or not over):
        if console:
            return (
                f"Not closed: work is still open on the case: {said(open_)}. "
                "A person closes over open work from the case's Close dialog, "
                "which lists it. Nothing was changed."
            )
        return (
            f"Not closed: work is still open on the case: {said(open_)}. Send "
            f"{OVER_FIELD}: true to close over it; live runs then stop and "
            "proposed steps become Not taken. Nothing was changed."
        )
    return None


def put_before_person(
    session,
    items: List[Dict[str, Any]],
    outcome: str,
    closer: str,
    principal: Optional[str],
) -> int:
    """What a close over containment does to it (#7194). A person's close: each act
    with no end time goes to the closer when they may approve, with a review a week
    out (D14), else it is due for review now with nobody named. An API or MCP close
    that is not an attack: each act, timed or not, is due for review now (D18)."""
    from core.response.approval_service import put_before_person as put

    kind = closer_kind()
    acts = [i for i in items if i["kind"] == CONTAINMENT]
    if kind == PERSON:
        ids = [i["action_id"] for i in acts if not i["timed"]]
        who = closer if _may_approve(session, principal) else None
    elif kind == OUTSIDE and outcome not in ATTACK_OUTCOMES:
        ids, who = [i["action_id"] for i in acts], None
    else:
        return 0
    return put(session, ids, who) if ids else 0


def _may_approve(session, principal: Optional[str]) -> bool:
    from core.auth.permissions import missing_permission
    from core.response.approval_service import DECIDE_PERMISSION
    from core.storage.models import User

    user = (
        session.query(User).filter(User.principal_id == principal).first()
        if principal
        else None
    )
    return (
        missing_permission(user.user_id if user else "", DECIDE_PERMISSION, session)
        is None
    )


def closed_over_last(case_id: str) -> Optional[List[Dict[str, Any]]]:
    """What the case's latest close went over, from its ``case.close`` entry;
    None when that close recorded nothing."""
    from core.storage.connection import get_db_manager

    with get_db_manager().session_scope() as session:
        over = session.execute(
            text(
                "SELECT payload->'closed_over' FROM audit_trail "
                "WHERE payload->>'action' = 'case.close' AND payload->>'case_id' = :c "
                "ORDER BY occurred_at DESC LIMIT 1"
            ),
            {"c": case_id},
        ).scalar()
    return over or None


def unread(items: List[Dict[str, Any]]) -> List[str]:
    """The unread alert ids among ``items``."""
    return [f for i in items if i["kind"] == ALERTS for f in i["finding_ids"]]


def _runs(case_id: str, closing_run: Optional[str]) -> List[Dict[str, Any]]:
    # Live runs, paused, queued and child ones included. A finished run, one
    # waiting to close among them, is never live.
    from core.auth.sign_in_runs import case_runs

    return [
        {"kind": RUN, "run_id": run_id, "reason": f"{label} ({run_id}) is still going"}
        for run_id, label in case_runs(case_id).items()
        if run_id != closing_run
    ]


def _own(session, actions: list, case_id: str) -> list:
    """The ``actions`` naming ``case_id`` that no other open case also names: those
    are left to that case, as ``settle_for_close`` leaves them."""
    from core.response.approval_service import _case_ids_for_action, _case_lookups
    from core.storage.models import Case

    lookups = _case_lookups(actions, session)[:3]
    named = {a.action_id: _case_ids_for_action(a, *lookups) for a in actions}
    others = {c for cases in named.values() if case_id in cases for c in cases}
    open_ = {
        c
        for (c,) in session.query(Case.case_id).filter(
            Case.case_id.in_(others - {case_id}), Case.status != "closed"
        )
    }
    return [
        a
        for a in actions
        if case_id in named[a.action_id]
        and not any(c in open_ for c in named[a.action_id] if c != case_id)
    ]


def _steps(case_id: str) -> List[Dict[str, Any]]:
    """Steps proposed, or accepted and not yet carried out, on the case."""
    from core.cases.agent_closure import service_session
    from core.response.approval_service import ActionStatus, _row_to_pending
    from core.storage.models import ApprovalAction

    with service_session() as session:
        actions = _own(
            session,
            [
                _row_to_pending(row)
                for row in session.query(ApprovalAction).filter(
                    ApprovalAction.status.in_(
                        (ActionStatus.PENDING.value, ActionStatus.APPROVED.value)
                    )
                )
            ],
            case_id,
        )
    return [
        {
            "kind": STEP,
            "action_id": a.action_id,
            "status": a.status,
            "reason": f"{a.title} is "
            + (
                "proposed"
                if a.status == ActionStatus.PENDING.value
                else "accepted and not yet carried out"
            ),
        }
        for a in actions
    ]


def _containment(
    case_id: str, attack: bool, since: Optional[datetime]
) -> List[Dict[str, Any]]:
    """Carried-out containment in force on the case (or that Vigil can't tell about)
    that the close would leave (#7194). With an end time: never for an attack;
    otherwise until it has ended or a person answered it since ``since``. With
    none: unless someone answers for it."""
    from core.cases.agent_closure import service_session
    from core.response.approval_service import (
        REVIEW_ANSWERS,
        ActionStatus,
        _may_name_case,
        _resolved_cases,
        _row_to_pending,
        answered_for,
        case_rows,
    )
    from core.response.containment import CANT_TELL, IN_FORCE
    from core.response.proposal_targets import UNDONE_STATE
    from core.storage.models import ApprovalAction
    from core.time import utcnow

    now = utcnow()
    with service_session() as session:
        acts = [
            a
            for a in (
                _row_to_pending(row)
                for row in session.query(ApprovalAction).filter(
                    ApprovalAction.status == ActionStatus.EXECUTED.value,
                    ApprovalAction.action_type.in_(list(UNDONE_STATE)),
                    ApprovalAction.parameters["undoes"].astext.is_(None),
                    _may_name_case(case_id),
                )
            )
            if a.in_force["state"] in (IN_FORCE, CANT_TELL)
            # Found in place by a reading: perhaps someone else's call, so Vigil
            # does not hold a close for it (#7355).
            and not (a.execution_result or {}).get("found_in_place")
        ]
        acts = _own(session, acts, case_id) if acts else []
        # Whoever answers must still qualify on the act's cases (#7462).
        answered = {
            a.action_id
            for a in acts
            if not (a.parameters or {}).get("until")
            and answered_for(
                a.parameters or {},
                session,
                case_rows(session, _resolved_cases(session, a)),
            )
        }
    items = []
    for a in acts:
        params = a.parameters or {}
        until = params.get("until")
        # Asked for is not in force: say which one Vigil can speak for (#6990).
        holds = (
            "is in force"
            if a.in_force["state"] == IN_FORCE
            else "may be in force (Vigil can't tell)"
        )
        if until:
            ends = _time(until)
            if attack or params.get("ended") or (ends and ends <= now):
                continue
            if since is not None and any(
                (at := _time(one.get("at"))) and at > _naive(since)
                for one in params.get(REVIEW_ANSWERS) or []
            ):
                continue
            why = f"{a.title} {holds} until {until}"
        elif a.action_id in answered:
            continue
        else:
            why = f"{a.title} {holds}, with no end time and nobody answers for it"
        items.append(
            {
                "kind": CONTAINMENT,
                "action_id": a.action_id,
                "timed": bool(until),
                "reason": why,
            }
        )
    return items


def _time(value: Any) -> Optional[datetime]:
    """A stored ISO time as naive UTC, or None."""
    try:
        return datetime.fromisoformat(str(value).replace("Z", ""))
    except ValueError:
        return None


def _failed_steps(case_id: str) -> List[Dict[str, Any]]:
    """Steps waiting on a person with no answer standing (``step_trigger``, the
    rule Needs you uses) on the case. One that another open case also names is
    left to that case. A closer's close over it does not answer it."""
    from core.cases.agent_closure import service_session
    from core.response.approval_service import (
        _case_ids_for_action,
        _case_lookups,
        _step_reason,
        run_again,
        waiting_steps,
    )
    from core.storage.models import Case
    from core.time import utcnow

    with service_session() as session:
        found = waiting_steps(session, utcnow())
        lookups = _case_lookups([a for a, _ in found], session)[:3]
        named = {a.action_id: _case_ids_for_action(a, *lookups) for a, _ in found}
        others = {c for cases in named.values() if case_id in cases for c in cases}
        open_ = {
            c
            for (c,) in session.query(Case.case_id).filter(
                Case.case_id.in_(others - {case_id}), Case.status != "closed"
            )
        }
    items = []
    for action, trigger in found:
        cases = named[action.action_id]
        if case_id not in cases or any(c in open_ for c in cases if c != case_id):
            continue
        again, via = run_again(action, trigger["why"])
        items.append(
            {
                "kind": FAILED_STEP,
                "action_id": action.action_id,
                "step": trigger["why"],
                "run_again_id": again,
                "run_again_via": via,
                "reason": f"{action.title}: "
                + _step_reason(action, trigger["why"], trigger["since"]),
            }
        )
    return items


def _alerts(case_id: str, closing_run: Optional[str]) -> List[Dict[str, Any]]:
    from core.cases.agent_closure import service_session
    from core.cases.case_records_service import unread_alerts

    with service_session() as session:
        ids = unread_alerts(session, case_id, reading=closing_run)
    return _alerts_item(ids)


def _alerts_item(ids: List[str]) -> List[Dict[str, Any]]:
    if not ids:
        return []
    n = len(ids)
    return [
        {
            "kind": ALERTS,
            "finding_ids": ids,
            "reason": f"{n} alert{'' if n == 1 else 's'} no completed run has read",
        }
    ]


def demo_unsettled(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    """A sample case's list: demo data keeps no runs or steps, so no run has
    read its alerts. The case with a held close also lists a sample failed step."""
    from core.findings.demo_reads import (
        demo_containment,
        demo_failed_step,
        held_case_id,
        load_demo,
    )

    items = _alerts_item(list(case.get("finding_ids") or []))
    if case.get("status") != "closed" and held_case_id(load_demo()[1]) == case.get(
        "case_id"
    ):
        step = demo_failed_step(case["case_id"])
        items.insert(0, {**step, "reason": f"{step['title']}: {step['reason']}"})
        items.insert(1, demo_containment(case["case_id"]))
    return items


def kept_open_at(case_id: str) -> Optional[datetime]:
    """When a person last answered Keep open on the case, or None."""
    from core.storage.connection import get_db_manager

    with get_db_manager().session_scope() as session:
        return session.execute(
            text(
                "SELECT max(occurred_at) FROM audit_trail "
                "WHERE payload->>'action' = :a AND payload->>'case_id' = :c"
            ),
            {"a": KEEP_OPEN_ACTION, "c": case_id},
        ).scalar()


def _kept_open(case_id: str) -> List[Dict[str, Any]]:
    """A Keep open with no alert arrived since: an agent's close waits for a person."""
    from core.cases.agent_closure import service_session
    from core.cases.case_records_service import arrived_since

    at = kept_open_at(case_id)
    if at is None:
        return []
    with service_session() as session:
        if arrived_since(session, case_id, _naive(at)):
            return []
    return [
        {
            "kind": KEEP_OPEN,
            "reason": "a person chose Keep open, so an agent's close waits for a "
            "person until a new alert arrives",
        }
    ]


def _alarm(case_id: str) -> List[Dict[str, Any]]:
    """A confirmed attack nobody has claimed or acknowledged (#7442): an agent's
    close waits for a person, as Needs you lists it."""
    from core.cases import case_alarm
    from core.cases.agent_closure import service_session
    from core.storage.models import Case

    with service_session() as session:
        case = session.get(Case, case_id)
        if case is None:
            return []
        state = case_alarm.alarm_state(
            session, case.alarm, case.assignee, case.status, case.team_id
        )
        if not case_alarm.listed(state):
            return []
        runs = list(case.alarm.get("runs") or [])
    return [
        {
            "kind": ALARM,
            "run_ids": runs,
            "reason": "a confirmed attack on the case has not been claimed or "
            "acknowledged, so an agent's close waits for a person",
        }
    ]


def _naive(at: datetime) -> datetime:
    # The trail stamps with a zone; the case tables store naive UTC.
    from datetime import timezone

    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at
