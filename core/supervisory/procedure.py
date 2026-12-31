"""A ``procedure.<workflow_id>.<phase_id>`` card's values, and its write (#7754).

A procedure lives in the ``system_config`` row ``workflow.procedures``:
``{<workflow_id>: {<phase_id>: {calls, version, by, at}}}``. The card's from and
to values are the Phase's ``calls`` as canonical JSON; ``null`` is none in force.
Apply sets only that Phase's entry and undo takes it out, leaving every other
workflow's and Phase's entry as it is.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from core.supervisory.store import PROCEDURE

KEY = "workflow.procedures"
CHANGED = (
    "The Phase's procedure changed since: it is not the one this change starts from"
)


class Refused(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status


def parts(key: str) -> tuple[str, str]:
    """(workflow id, Phase id). A workflow id holds no dot; a Phase id may."""
    workflow_id, _, phase_id = key.removeprefix(PROCEDURE).partition(".")
    return workflow_id, phase_id


def reads(tools: set[str]) -> dict[str, bool]:
    """Whether each tool is positively a read: Vigil's own tool when the playbook
    would not mark it a write, an outside tool when its stored class is a read."""
    from core.response.ceiling import is_read, own_tool_names, tool_classes
    from core.supervisory.checks.run_judge import _vigil_writes

    own, writes = own_tool_names(), set(_vigil_writes())
    classes = tool_classes(tools)
    return {
        t: (t not in writes) if t in own else is_read(classes.get(t)) for t in tools
    }


def canonical(calls: list | None) -> str:
    """One spelling per procedure, so ``same_value`` and the resuggest hold match."""
    return json.dumps(calls, sort_keys=True, separators=(",", ":"))


def stored(session: Session, lock: bool = False):
    """The ``workflow.procedures`` row, or None."""
    from core.storage.models import SystemConfig

    q = select(SystemConfig).where(SystemConfig.key == KEY)
    return session.execute(q.with_for_update() if lock else q).scalar_one_or_none()


def entry(value: Any, key: str) -> dict | None:
    """The Phase's entry in the row's ``value``, or None."""
    workflow_id, phase_id = parts(key)
    phases = value.get(workflow_id) if isinstance(value, dict) else None
    found = phases.get(phase_id) if isinstance(phases, dict) else None
    return found if isinstance(found, dict) else None


def entry_now(session: Session, key: str) -> dict | None:
    """The Phase's entry in force, or None."""
    row = stored(session)
    return entry(row.value if row is not None else None, key)


def in_force(session: Session, key: str) -> str:
    """The Phase's calls in force as canonical JSON; ``null`` for none."""
    found = entry_now(session, key)
    return canonical(found.get("calls") if found else None)


def refusal(session: Session, key: str, expected: str) -> str | None:
    """Why writing over the Phase's entry would be refused now: it is no longer
    ``expected``. None when it still is."""
    if in_force(session, key) != _respelled(expected):
        return CHANGED
    return None


def refusal_of(value: str, expected: str) -> str | None:
    """:data:`CHANGED` when ``value`` (calls as JSON) does not spell ``expected``."""
    return None if _respelled(value) == _respelled(expected) else CHANGED


def _respelled(value: str) -> str:
    try:
        return canonical(json.loads(value))
    except ValueError:
        return value


def write(
    session: Session,
    key: str,
    expected: str,
    value: str,
    by: str,
    version: int | None,
    actor_id: str | None = None,
    restore: dict | None = None,
) -> dict | None:
    """Set the Phase's entry to ``value`` (calls as JSON; ``null`` takes it out)
    in ``session``, if it is ``expected`` now. ``by`` is the name the entry
    records, ``actor_id`` who the config audit names. ``restore`` is the entry an
    apply replaced: an undo puts it back as it was when it holds ``value``.
    Returns the entry replaced. Raises :class:`Refused`."""
    from core.storage.config_service import ConfigService

    try:
        calls = json.loads(value)
    except ValueError:
        raise Refused(422, f"{value} is not a procedure") from None
    if calls is not None and not (isinstance(calls, list) and calls):
        raise Refused(422, f"{value} is not a procedure")
    # Every procedure shares one row: serialise its writers, the first insert too.
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"supervisory:{KEY}"}
    )
    row = stored(session, lock=True)
    now = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
    found = entry(now, key)
    if canonical(found.get("calls") if found else None) != _respelled(expected):
        raise Refused(409, CHANGED)
    workflow_id, phase_id = parts(key)
    held = now.get(workflow_id)
    phases = dict(held) if isinstance(held, dict) else {}
    if calls is None:
        phases.pop(phase_id, None)
    elif restore is not None and canonical(restore.get("calls")) == canonical(calls):
        phases[phase_id] = restore
    else:
        phases[phase_id] = {
            "calls": calls,
            "version": version,
            "by": by,
            "at": datetime.now(UTC).isoformat(),
        }
    if phases:
        now[workflow_id] = phases
    else:
        now.pop(workflow_id, None)
    ConfigService(user_id=actor_id or by).set_system_config(
        KEY,
        now,
        description="Workflow procedures",
        config_type="workflow",
        change_reason=f"{'Procedure for' if calls else 'No procedure for'} {workflow_id} · {phase_id}",
        session=session,
    )
    return found
