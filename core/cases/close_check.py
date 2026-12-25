"""What a close would leave unsettled on a case (#7149).

One check for every close that asks it: an agent's close waits on what it
returns, the Jira prepared close lists it. Each item has a ``kind`` and a
``reason``; a part that could not be read is an ``unchecked`` item, never
settled. Containment (#7194) and failed steps (#7190) join as their own kinds.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import text

logger = logging.getLogger(__name__)

RUN = "run"
STEP = "step"
ALERTS = "alerts"
KEEP_OPEN = "keep_open"
UNCHECKED = "unchecked"

# Written by the Needs you work (#7152); only read here.
KEEP_OPEN_ACTION = "case.close.keep_open"


def unsettled(
    case_id: str, *, closing_run: Optional[str] = None, agent: bool = False
) -> List[Dict[str, Any]]:
    """The items a close of ``case_id`` would leave, empty when it is settled.

    ``closing_run``: the run making the close, which is not work it waits on.
    ``agent``: an agent's close, which a person's Keep open also holds.
    """
    items: List[Dict[str, Any]] = []
    parts: List[tuple[str, Callable[[], List[Dict[str, Any]]]]] = [
        ("live runs", lambda: _runs(case_id, closing_run)),
        ("steps", lambda: _steps(case_id)),
        ("unread alerts", lambda: _alerts(case_id, closing_run)),
    ]
    if agent:
        parts.append(("Keep open", lambda: _kept_open(case_id)))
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
    return items


def said(items: List[Dict[str, Any]]) -> str:
    """The items as one clause, for an activity or a refusal."""
    return "; ".join(i["reason"] for i in items)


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


def _steps(case_id: str) -> List[Dict[str, Any]]:
    """Steps proposed, or accepted and not yet carried out, on the case. One that
    another open case also names is left to that case, as ``settle_for_close``
    leaves it."""
    from core.cases.agent_closure import service_session
    from core.response.approval_service import (
        ActionStatus,
        _case_ids_for_action,
        _case_lookups,
        _row_to_pending,
    )
    from core.storage.models import ApprovalAction, Case

    with service_session() as session:
        actions = [
            _row_to_pending(row)
            for row in session.query(ApprovalAction).filter(
                ApprovalAction.status.in_(
                    (ActionStatus.PENDING.value, ActionStatus.APPROVED.value)
                )
            )
        ]
        lookups = _case_lookups(actions, session)[:3]
        named = {a.action_id: _case_ids_for_action(a, *lookups) for a in actions}
        others = {c for cases in named.values() if case_id in cases for c in cases}
        open_ = {
            c
            for (c,) in session.query(Case.case_id).filter(
                Case.case_id.in_(others - {case_id}), Case.status != "closed"
            )
        }
    items = []
    for action in actions:
        cases = named[action.action_id]
        if case_id not in cases or any(c in open_ for c in cases if c != case_id):
            continue
        pending = action.status == ActionStatus.PENDING.value
        items.append(
            {
                "kind": STEP,
                "action_id": action.action_id,
                "status": action.status,
                "reason": f"{action.title} is "
                + ("proposed" if pending else "accepted and not yet carried out"),
            }
        )
    return items


def _alerts(case_id: str, closing_run: Optional[str]) -> List[Dict[str, Any]]:
    from core.cases.agent_closure import service_session
    from core.cases.case_records_service import unread_alerts

    with service_session() as session:
        ids = unread_alerts(session, case_id, reading=closing_run)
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


def _naive(at: datetime) -> datetime:
    # The trail stamps with a zone; the case tables store naive UTC.
    from datetime import timezone

    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at
