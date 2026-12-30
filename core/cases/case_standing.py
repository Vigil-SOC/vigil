"""Where a case stands, for whoever picks it up next (#6990, #6991).

One read over records Vigil already keeps: the owner, handover and alarm; the
case's containment as ``standing_of`` words it; its tasks; and what
``close_check`` says a close would leave. Nothing is stored, no vendor is asked,
and nothing here holds, refuses or decides: a run may act and close under the
ceiling exactly as before.

A containment counts as confirmed only on the vendor's word. Asked for, carried
out by hand, or not readable back is ``unconfirmed``. Recovery is never claimed:
Vigil keeps no recovery check, so the read gives the facts one would rest on.
An isolation carries its host capture's state, never worded as arrived unless
its row says so.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.cases import case_alarm, close_check
from core.cases.assignee import task_is_open, with_handoff, with_owner_state
from core.cases.case_records_service import case_to_read, tasks_on_case
from core.cases.case_status import CLOSED
from core.cases.closure import exact_outcome
from core.response import capture
from core.storage.models import CaseClosureInfo, Finding, case_findings
from core.time import utcnow

CONFIRMED, UNCONFIRMED, PROPOSED = "confirmed", "unconfirmed", "proposed"
NOT_CARRIED_OUT, RELEASED = "not_carried_out", "released"
GROUPS = (UNCONFIRMED, CONFIRMED, NOT_CARRIED_OUT, PROPOSED, RELEASED)

# What is owed next: a close_check kind, or one of these.
HANDOVER, REVIEW, TASK, HIDDEN = "handover", "review", "task", "hidden"

# These come before anything not yet due; what has no due time keeps this order.
_URGENT = (close_check.ALARM, close_check.FAILED_STEP)
_UNTIMED = (close_check.CONTAINMENT, close_check.STEP, TASK, close_check.RUN)

RECOVERY_NOTE = (
    "Vigil keeps no recovery check, so it does not say the case has recovered. "
    "These are the records such a check would rest on."
)


def _naive(value: Any) -> Optional[datetime]:
    """A stored time as naive UTC, or None when there is none to read."""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def group_of(action: Any) -> Optional[str]:
    """Which group a containment is in, or None when it is not one to list: an undo,
    practice data, a step declined, or a session revoke that ran (nothing lasts)."""
    from core.response.approval_service import ActionStatus
    from core.response.containment import (
        CANT_TELL,
        IN_FORCE,
        NO_LONGER_IN_FORCE,
        PRACTICE,
    )
    from core.response.proposal_targets import DONE_STATE, UNDONE_STATE

    params = action.parameters or {}
    if action.action_type not in DONE_STATE or params.get("undoes"):
        return None
    if (action.execution_result or {}).get("state") == PRACTICE:
        return None
    status = action.status
    if status == ActionStatus.PENDING.value:
        return PROPOSED
    if status == ActionStatus.FAILED.value:
        return NOT_CARRIED_OUT
    if status not in (
        ActionStatus.APPROVED.value,
        ActionStatus.EXECUTED.value,
        ActionStatus.ACCEPTED.value,
    ):
        return None
    if action.action_type not in UNDONE_STATE:
        return UNCONFIRMED if status != ActionStatus.EXECUTED.value else None
    state = (action.in_force or {}).get("state")
    if state == IN_FORCE:
        return CONFIRMED
    if state == NO_LONGER_IN_FORCE:
        return RELEASED
    if state == CANT_TELL:
        return UNCONFIRMED
    # Vigil says "doesn't apply" of a step it does not carry out, and of one approved
    # and never sent. Neither shows the target contained.
    interrupted = (action.attempt or {}).get("interrupted")
    return NOT_CARRIED_OUT if interrupted else UNCONFIRMED


def _act(session: Session, case: Any, action: Any, group: str) -> Dict[str, Any]:
    from core.response.approval_service import answered_for

    params, standing = action.parameters or {}, action.in_force or {}
    return {
        "action_id": action.action_id,
        "group": group,
        "kind": action.action_type,
        "title": action.title,
        "target": action.target,
        "words": standing.get("words") or "",
        "carried_out_at": _naive(action.executed_at),
        "confirmed_at": _naive(standing.get("at")) if group == CONFIRMED else None,
        "until": _naive(params.get("until")),
        # list_on_case attaches no answerer: read it as close_check does, naming
        # only someone who still qualifies on the case.
        "responsible": (
            answered_for(params, session, [case])
            if group in (CONFIRMED, UNCONFIRMED)
            else None
        ),
        "review_at": None if params.get("until") else _naive(params.get("review_at")),
        # An isolation's host capture as ``capture.reading`` words it (#7658).
        "capture": getattr(action, "capture", None),
    }


def _containment(session: Session, case: Any, actions: Sequence[Any]) -> Dict[str, Any]:
    acts = [
        _act(session, case, a, g) for a in actions if (g := group_of(a)) is not None
    ]
    acts.sort(key=lambda one: GROUPS.index(one["group"]))
    counts = {g: sum(1 for one in acts if one["group"] == g) for g in GROUPS}
    return {"acts": acts, "counts": counts}


def _recovery(
    session: Session, case_id: str, tasks: Sequence[Any], acts: Sequence[Dict[str, Any]]
) -> Dict[str, Any]:
    """The facts a recovery check would rest on, with no verdict. Alerts are the
    case's own; one with no time can't be placed, so it is counted apart."""
    ran = [
        one["carried_out_at"]
        for one in acts
        if one["carried_out_at"] and one["group"] in (CONFIRMED, UNCONFIRMED, RELEASED)
    ]
    last = max(ran, default=None)
    after = None
    if last is not None:
        on_case = (
            select(Finding.timestamp)
            .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
            .where(case_findings.c.case_id == case_id)
            .subquery()
        )
        count, newest, undated = session.execute(
            select(
                func.count().filter(on_case.c.timestamp > last),
                func.max(on_case.c.timestamp).filter(on_case.c.timestamp > last),
                func.count().filter(on_case.c.timestamp.is_(None)),
            )
        ).one()
        after = {"count": count, "last_at": newest, "undated": undated}
    still_open = sum(1 for t in tasks if task_is_open(t.status))
    return {
        "note": RECOVERY_NOTE,
        "tasks_open": still_open,
        "tasks_done": len(tasks) - still_open,
        "last_containment_at": last,
        "alerts_after": after,
    }


def _owed(kind: str, what: str, now: datetime, **more: Any) -> Dict[str, Any]:
    due = _naive(more.pop("due", None))
    return {
        "kind": kind,
        "what": what,
        "who": more.pop("who", None),
        "due_at": due,
        "overdue": due is not None and due <= now,
        "action_id": more.pop("action_id", None),
        "task_id": more.pop("task_id", None),
    }


def _order(one: Dict[str, Any]) -> tuple:
    kind = one["kind"]
    if one["overdue"]:
        return 0, one["due_at"], 0
    if kind in _URGENT:
        return 1, one["due_at"] or datetime.max, _URGENT.index(kind)
    rank = _UNTIMED.index(kind) if kind in _UNTIMED else len(_UNTIMED)
    return 2, one["due_at"] or datetime.max, rank


def _next(
    row: Dict[str, Any],
    alarm: Optional[Dict[str, Any]],
    tasks: Sequence[Any],
    acts: Sequence[Dict[str, Any]],
    readable: Dict[str, Any],
    unsettled: Sequence[Dict[str, Any]],
    now: datetime,
) -> List[Dict[str, Any]]:
    """What is owed on the case, who the records name for it and when it is due:
    overdue first, then a failed step or an attack nobody has, then by due time,
    then what has none. ``who`` is None when no record names anyone; it is never
    guessed from the owner."""
    owed: List[Dict[str, Any]] = []
    if handoff := row.get("handoff"):
        owed.append(
            _owed(
                HANDOVER,
                f"Acknowledge the handover from {handoff['hander']}",
                now,
                who=handoff["recipient"],
                due=handoff["due_at"],
            )
        )
    if alarm and case_alarm.listed(alarm["state"]):
        owes = alarm.get("owes")
        owed.append(
            _owed(
                close_check.ALARM,
                (
                    "Acknowledge the confirmed attack"
                    if owes
                    else "Claim the confirmed attack: nobody has it"
                ),
                now,
                who=owes,
                due=alarm.get("due_at"),
            )
        )
    # A step also on a case the caller can't read is counted, never named.
    hidden = 0
    named = set()
    for item in unsettled:
        action_id = item.get("action_id") or ""
        if action_id and action_id not in readable:
            hidden += 1
            continue
        if action_id:
            named.add(action_id)
        reason = item["reason"]
        owed.append(
            _owed(
                item["kind"],
                reason[:1].upper() + reason[1:],
                now,
                who=getattr(readable.get(action_id), "responsible", None),
                action_id=action_id or None,
            )
        )
    for one in acts:
        if one["group"] == PROPOSED and one["action_id"] not in named:
            # One the close check leaves to another open case it is also on.
            owed.append(
                _owed(
                    close_check.STEP,
                    f"{one['title']} is proposed",
                    now,
                    action_id=one["action_id"],
                )
            )
        # Containment someone answers for: its next review is theirs.
        if (
            one["group"] in (CONFIRMED, UNCONFIRMED)
            and one["review_at"]
            and one["action_id"] not in named
        ):
            owed.append(
                _owed(
                    REVIEW,
                    f"Review {one['title']}: it has no end time",
                    now,
                    who=one["responsible"],
                    due=one["review_at"],
                    action_id=one["action_id"],
                )
            )
    for task in tasks:
        if task_is_open(task.status):
            owed.append(
                _owed(
                    TASK,
                    task.title,
                    now,
                    who=task.assignee,
                    due=task.due_date,
                    task_id=task.task_id,
                )
            )
    if hidden:
        steps = "1 step is" if hidden == 1 else f"{hidden} steps are"
        owed.append(
            _owed(
                HIDDEN, f"{steps} open that you can't read: also on another case", now
            )
        )
    owed.sort(key=_order)
    return owed


def standing(session: Session, case_id: str) -> Dict[str, Any]:
    """Where ``case_id`` stands now, as the caller may see it. Raises NotFoundError
    for a case that is not there or the caller may not read, and lets a failed read
    raise: a part that can't be read is never an empty one."""
    from core.response.approval_service import ApprovalService

    case = case_to_read(session, case_id)
    now = utcnow()
    row: Dict[str, Any] = {"case_id": case_id, "assignee": case.assignee}
    row["team_id"] = case.team_id
    with_owner_state(session, [row])
    with_handoff(session, [row], now)
    alarm = case_alarm.view(session, row)
    tasks = tasks_on_case(session, case_id)
    actions = ApprovalService().list_on_case(case_id)
    capture.attach(actions, session)
    containment = _containment(session, case, actions)
    # Asked as a close of a confirmed attack is: timed containment ends by itself.
    unsettled = close_check.unsettled(case_id, outcome="attack_confirmed")
    closure = session.get(CaseClosureInfo, case_id) if case.status == CLOSED else None
    return {
        "case_id": case_id,
        "as_of": now,
        "closed": case.status == CLOSED,
        "outcome": exact_outcome(closure.closure_category) if closure else None,
        "owner": {
            "name": case.assignee or None,
            "state": row.get("owner_state"),
            "handoff": row["handoff"],
            "alarm": alarm,
        },
        "containment": containment,
        "recovery": _recovery(session, case_id, tasks, containment["acts"]),
        "next": _next(
            row,
            alarm,
            tasks,
            containment["acts"],
            {a.action_id: a for a in actions},
            unsettled,
            now,
        ),
    }
