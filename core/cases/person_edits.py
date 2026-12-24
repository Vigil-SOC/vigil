"""A person's edits to a case since a run began, read from the audit trail (#6966).

A run may not write over a field a person set after it started, unless it names
the value standing. A chat turn counts as the person it acts for; a run's own
agent, a service account and Vigil itself are not people.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional

from sqlalchemy import text

from core.auth.principals import CHAT_PLUGIN_ID, agent_principal_id
from core.cases import case_trail
from core.cases.agent_closure import CLOSE_ACTION

# The fields a run sets that a person's edit holds, by the action that records
# each alone. An edit of several names its fields in ``changed``.
GUARDED = ("status", "priority", "assignee", "description")
_ALONE = {
    case_trail.STATUS: "status",
    CLOSE_ACTION: "status",
    case_trail.REOPEN: "status",
    case_trail.PRIORITY: "priority",
    case_trail.ASSIGN: "assignee",
}

_EDITS = text("""
    SELECT t.payload->>'action', t.payload->'changed', t.occurred_at,
           coalesce(u.username, t.actor_text) AS who
      FROM public.audit_trail t
      JOIN principals p ON p.principal_id = CASE
           WHEN t.payload->>'actor' = :chat THEN t.payload->>'on_behalf_of'
           ELSE t.payload->>'actor' END
      LEFT JOIN users u ON u.principal_id = p.principal_id
     WHERE t.payload->>'case_id' = :case_id
       AND t.payload->>'action' = ANY(:actions)
       AND p.kind = 'person'
       AND t.occurred_at > (
           SELECT started_at AT TIME ZONE 'UTC' FROM workflow_runs WHERE run_id = :run_id)
     ORDER BY t.occurred_at
    """)


def since_run(session, case_id: str, run_id: str) -> Dict[str, Dict[str, Any]]:
    """Each guarded field a person changed after ``run_id`` started: who, and when
    (the latest). Empty for a run with no row, or with no trail in use."""
    rows = session.execute(
        _EDITS,
        {
            "chat": agent_principal_id(CHAT_PLUGIN_ID),
            "case_id": case_id,
            "run_id": run_id,
            "actions": [*_ALONE, case_trail.EDIT],
        },
    ).all()
    edited: Dict[str, Dict[str, Any]] = {}
    for action, changed, when, who in rows:
        fields = [_ALONE[action]] if action in _ALONE else (changed or [])
        for field in fields:
            if field in GUARDED:
                edited[field] = {"set_by": who, "set_at": _iso(when)}
    return edited


def refused(
    session, case: Any, run_id: str, updates: Dict[str, Any]
) -> Dict[str, Dict[str, Any]]:
    """The fields of ``updates`` a person set since the run began, to a value other
    than the call's: each with the value standing and who set it when. ``case`` is
    the row as taken under its lock."""
    wanted = {k: v for k, v in updates.items() if k in GUARDED}
    if not wanted:
        return {}
    edited = since_run(session, case.case_id, run_id)
    return {
        field: {"current": getattr(case, field), **edited[field]}
        for field, value in wanted.items()
        if field in edited and value != getattr(case, field)
    }


def refusal_text(fields: Dict[str, Dict[str, Any]]) -> str:
    return "; ".join(
        f"{field} is {said['current']!r}, set by {said['set_by']} at {said['set_at']} "
        "after this run began: send that value to keep it, or leave the field out"
        for field, said in fields.items()
    )


def _iso(when: Optional[datetime]) -> Optional[str]:
    return when.isoformat() if when else None
