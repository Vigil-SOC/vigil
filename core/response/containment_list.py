"""Containment across cases (#7184): what is in force, and what Vigil carried out alone.

Both lists read executed approval rows of the kinds in ``DONE_STATE``; nothing is
stored. Whether an act holds is ``standing_of``'s answer as ``_row_to_pending``
sets it, never asked of a vendor. A row's case is ``_case_ids_for_action``'s rule.
A read failure raises: an unreadable list is not an empty one.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from core.cases.case_status import CLOSED
from core.cases.disagreements import _restricted_when_deleted
from core.config import get_settings
from core.response.approval_service import (
    ActionStatus,
    _case_ids_for_action,
    _case_lookups,
    _first_review_answer,
    attach_answerers,
    _restricted_cases,
    _row_to_pending,
    review_due,
)
from core.response.containment import CANT_TELL, IN_FORCE, PRACTICE
from core.response.proposal_targets import DONE_STATE
from core.response.reversals import by_person
from core.storage.connection import get_db_manager
from core.storage.models import ApprovalAction as Row
from core.storage.models import Case
from core.time import utcnow

# Who ran an act: Vigil alone (the ceiling, or a run's direct call), a person, dev
# mode's local account (a person), or a row that does not say.
ALONE, PERSON, LOCAL, UNRECORDED = "alone", "person", "local_account", "unrecorded"
DUE = "due"  # in force or can't tell, with a review due and unanswered


def _review(action, now) -> Dict[str, Any]:
    """The review as a row shows it: its date (none with an end time, unless a close
    left that for a person), whether the current one is answered, and the latest
    answer given, if any."""
    params = action.parameters or {}
    at = params.get("review_at")
    answers = params.get("review_answers") or []
    due = review_due(action, now)
    return {
        "review_at": at if at and (not params.get("until") or due) else None,
        "review_due": due,
        "review_answered": bool(at) and _first_review_answer(params, at) is not None,
        "review_answer": answers[-1] if answers else None,
    }


def _who(by: Optional[str]) -> str:
    if not by:
        return UNRECORDED
    if not by_person(by, None):
        return ALONE
    return LOCAL if get_settings().dev_mode else PERSON


def _carried_out(action) -> bool:
    """Vigil ran it: not practice data, not a step it only recorded."""
    return (
        (action.execution_result or {}).get("state") != PRACTICE
        and action.can_carry_out
        and (action.attempt or {}).get("carried_by", "vigil") == "vigil"
    )


def listing(
    which: str,
    *,
    state: str,
    who: str,
    start: Optional[datetime],
    end: Optional[datetime],
    limit: int,
    offset: int,
) -> Dict[str, Any]:
    """``which`` is ``in_force`` (``state``: in force, can't tell or ``due``, those
    whose review is due and unanswered, either way; no period) or
    ``alone`` (``who``: Vigil alone or a person ran it, by ``executed_at`` in
    ``start``..``end``). Rows of restricted cases are left out and counted."""
    stmt = select(Row).where(
        Row.action_type.in_(list(DONE_STATE)),
        Row.parameters["undoes"].astext.is_(None),
        Row.status == ActionStatus.EXECUTED.value,
    )
    if which == "alone":
        # the column is naive UTC
        if start:
            stmt = stmt.where(Row.executed_at >= start.replace(tzinfo=None))
        if end:
            stmt = stmt.where(Row.executed_at < end.replace(tzinfo=None))
    stmt = stmt.order_by(Row.executed_at.desc(), Row.action_id)
    with get_db_manager().session_scope() as session:
        actions = [_row_to_pending(r) for r in session.execute(stmt).scalars()]
        if which == "alone":
            actions = [a for a in actions if _carried_out(a)]
        else:
            actions = [
                a for a in actions if a.in_force["state"] in (IN_FORCE, CANT_TELL)
            ]
        runs, investigations, evidence, _stored, _statuses = _case_lookups(
            actions, session
        )
        resolved = {
            a.action_id: _case_ids_for_action(a, runs, investigations, evidence)
            for a in actions
        }
        ids = {c for found in resolved.values() for c in found}
        known = {
            r.case_id: r
            for r in session.execute(
                select(Case.case_id, Case.title, Case.status).where(
                    Case.case_id.in_(ids)
                )
            )
        }
    hidden, _readers = _restricted_cases(ids)
    # A deleted case may have been restricted: its trail says, and then nobody may read it.
    gone = sorted(ids - set(known))
    if gone:
        with get_db_manager().session_scope() as session:
            hidden |= _restricted_when_deleted(session, gone)

    def group(a) -> str:
        if which == "alone":
            by = _who((a.execution_result or {}).get("run_by"))
            return PERSON if by == LOCAL else by
        return a.in_force["state"]

    # Per group: what the caller may read (listed and counted) and what is left out.
    shown: Dict[str, list] = {}
    left: Dict[str, int] = {}
    now = utcnow()
    for a in actions:
        # Due overlaps the other groups; it is Needs you's own test.
        groups = [group(a)]
        if which == "in_force" and review_due(a, now):
            groups.append(DUE)
        for g in groups:
            if hidden.intersection(resolved[a.action_id]):
                left[g] = left.get(g, 0) + 1
            else:
                shown.setdefault(g, []).append(a)
    kinds = (
        (ALONE, PERSON, UNRECORDED) if which == "alone" else (IN_FORCE, CANT_TELL, DUE)
    )
    counts = {g: len(shown.get(g, [])) for g in kinds}
    chosen = who if which == "alone" else state
    picked = shown.get(chosen, [])
    rows: List[Dict[str, Any]] = []
    page = picked[offset : offset + limit]
    # Who answers for each, for the page at once; its rows are readable (left-outs are
    # not in ``shown``).
    attach_answerers(page, resolved)
    for a in page:
        result, standing = a.execution_result or {}, a.in_force
        cases = []
        for cid in resolved[a.action_id]:
            case = known.get(cid)
            cases.append(
                {
                    "case_id": cid,
                    "title": case.title if case else None,
                    "closed": bool(case and case.status == CLOSED),
                    "deleted": case is None,
                }
            )
        rows.append(
            {
                "action_id": a.action_id,
                "kind": a.action_type,
                "target": a.target,
                "cases": cases,
                "executed_at": a.executed_at,
                "permitted_by": a.permitted_by,
                "state": standing["state"],
                "words": standing["words"],
                "confirmed_at": str(standing["at"]) if standing.get("at") else None,
                "until": a.parameters.get("until"),
                **_review(a, now),
                "run_by": result.get("run_by"),
                "by": _who(result.get("run_by")),
                "responsible": a.responsible,
                "responsible_state": a.responsible_state,
                "can_change_responsible": a.can_change_responsible,
            }
        )
    return {
        "rows": rows,
        "total": len(picked),
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(rows) < len(picked),
        "left_out": left.get(chosen, 0),
        "counts": counts,
        "since": start,
        "until": end,
    }
