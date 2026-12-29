"""Who an agent run acts for, and the trail entries that record it.

The agent service carries the signed token and does not write the trail.
Callers append through :func:`core.audit.trail.append` once the trail table
is there. A database the upgrade has not reached keeps today's writes.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Optional

from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from core.agents.phase_actor import phase_actor  # noqa: F401 - re-exported
from core.audit import trail
from core.auth.principals import SYSTEM_PRINCIPAL_ID, agent_principal_id
from core.auth.tool_principal import Claims, bound_claims, current_claims  # noqa: F401
from core.response.ceiling import REVERSIBLE, effective_act, read_ceiling, workflow_of

logger = logging.getLogger(__name__)

_KIND_PLUGIN = {
    "hunt": "hunt",
    "root_cause": "rootcause",
    "adjudicate": "adjudicate",
    "investigate": "investigate",
    "compose": "compose",
    "chat": "chat",
    "tally": "tally",
    "wide_hunt": "widehunt",
}
_TARGET_KEYS = (
    "target",
    "host",
    "hostname",
    "ip",
    "case_id",
    "finding_id",
    "id",
    "name",
)


class TrailWriteError(Exception):
    """The trail is up and refused the entry. The action must not proceed."""


def plugin_actor(run_kind: str) -> str:
    """``agent:<plugin>`` for a run no phase agent names."""
    return agent_principal_id(_KIND_PLUGIN.get(run_kind, run_kind))


def phase_actors(phases: Any) -> dict[str, str]:
    """Phase id to the agent principal the playbook names for it."""
    found: dict[str, str] = {}
    for index, phase in enumerate(phases or []):
        if not isinstance(phase, dict):
            continue
        agent = phase.get("agent") or phase.get("agent_id") or ""
        if not agent:
            continue
        phase_id = str(phase.get("id") or phase.get("phase_id") or f"phase-{index + 1}")
        named = str(agent)
        found[phase_id] = (
            named if named.startswith("agent:") else agent_principal_id(named)
        )
    return found


def autonomy_label(run_id: Optional[str] = None) -> str:
    """Act when the run's workflow may take a reversible tool, otherwise Assist."""
    try:
        acts = effective_act(read_ceiling(), REVERSIBLE, workflow_of(run_id))
    except Exception:  # noqa: BLE001
        return "Assist"
    return "Act" if acts else "Assist"


def fingerprint(spec: Any) -> str:
    """sha256 of the canonical JSON of a run spec."""
    encoded = json.dumps(spec, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode()).hexdigest()


# Lead verbs of a read. Decided by name, not by the stored effect class: built-in
# tools have no class, and their case writes are effects to record.
_READONLY_LEADS = frozenset(
    {
        "get",
        "list",
        "search",
        "describe",
        "fetch",
        "query",
        "show",
        "read",
        "lookup",
        "count",
        "stats",
        "status",
        "check",
    }
)


def effectful(tool: str) -> bool:
    """A tool is read-only only when its lead token is a known read.

    Every other name, including one this process has never heard of, is an
    effect, Vigil's own case writes included.
    """
    lead = tool.split("_", 1)[0] if tool else ""
    return lead not in _READONLY_LEADS


def target_of(args: Any) -> Optional[str]:
    """One identifier the call names. Never the argument object."""
    if not isinstance(args, dict):
        return None
    for key in _TARGET_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value and len(value) <= 200:
            return value
    return None


def attributed(claims: Optional[Claims]) -> bool:
    return bool(claims and claims.agent_id and claims.run_id)


def trail_writable(session: Session) -> bool:
    """The table is there and the revision that created it has been applied."""
    return trail.in_use(session)


def _open():
    from core.storage.connection import get_db_session

    try:
        return get_db_session()
    except Exception:  # noqa: BLE001 - no database is today's path
        logger.warning("audit trail skipped: no database session")
        return None


def append_now(payload: dict[str, Any]) -> bool:
    """Commit one entry. False when the trail is not in use.

    Raises :class:`TrailWriteError` when it is in use and the write fails,
    so the caller can refuse the action.
    """
    session = _open()
    if session is None:
        return False
    try:
        try:
            writable = trail_writable(session)
        except OperationalError:
            logger.warning("audit trail skipped: database unreachable")
            return False
        if not writable:
            return False
        trail.append(session, payload)
        session.commit()
        return True
    except OperationalError:
        session.rollback()
        logger.warning("audit trail skipped: database unreachable")
        return False
    except Exception as exc:
        session.rollback()
        raise TrailWriteError(str(exc)) from exc
    finally:
        session.close()


def append_here(session: Session, payload: dict[str, Any]) -> bool:
    """Append in the caller's transaction. False when the trail is not in use."""
    if not trail_writable(session):
        return False
    trail.append(session, payload)
    return True


def note_run_start(
    *,
    run_id: str,
    actor: str,
    origin_kind: str,
    origin: str,
    spec: Any,
    model: Optional[str] = None,
) -> None:
    payload: dict[str, Any] = {
        "action": "agent.run.start",
        "actor": actor,
        "origin_kind": origin_kind,
        "origin": origin,
        "autonomy": autonomy_label(run_id),
        "fingerprint": fingerprint(spec),
        "run_id": run_id,
    }
    if origin_kind == "person" and origin:
        payload["on_behalf_of"] = origin
    if model:
        payload["model"] = model
    append_now(payload)


def note_child(
    session: Session,
    *,
    parent_run_id: str,
    child_run_id: str,
    spec: Any,
    role: str = "",
) -> str:
    """A child run's actor is the parent's agent; its origin is the parent run.

    ``written`` when this call appended it, ``present`` when it was already
    there, ``unavailable`` when the trail is not in use, ``unlinked`` when the
    parent's start is not on the trail yet.
    """
    if not trail_writable(session):
        return "unavailable"
    if _start_payload(session, child_run_id) is not None:
        return "present"
    parent = _start_payload(session, parent_run_id)
    if parent is None:
        return "unlinked"
    payload: dict[str, Any] = {
        "action": "agent.run.start",
        "actor": parent.get("actor") or SYSTEM_PRINCIPAL_ID,
        "origin_kind": "parent",
        "origin": parent_run_id,
        "autonomy": parent.get("autonomy") or autonomy_label(parent_run_id),
        "fingerprint": fingerprint(spec),
        "run_id": child_run_id,
    }
    if role:
        payload["role"] = role
    trail.append(session, payload)
    return "written"


def intake_payload(session: Session, investigation_id: str) -> Optional[dict]:
    """The latest intake trigger's payload for an investigation, if any."""
    from core.storage.models import IntakeTrigger

    row = (
        session.query(IntakeTrigger)
        .filter(IntakeTrigger.investigation_id == investigation_id)
        .order_by(IntakeTrigger.id.desc())
        .first()
    )
    payload = row.payload if row is not None else None
    return payload if isinstance(payload, dict) else None


def principal_of_token(token: Optional[str]) -> Optional[str]:
    """The principal a Human Ask's signed token names: a person, else system.

    A username with no user row names no one (None)."""
    from core.auth import tool_principal

    if token:
        try:
            claims = tool_principal.read(token)
        except tool_principal.InvalidPrincipal:
            return SYSTEM_PRINCIPAL_ID
        if claims.person_id:
            return claims.person_id
        if claims.username:
            return principal_id_for_username(claims.username)
    return SYSTEM_PRINCIPAL_ID


def principal_id_for_username(username: Optional[str]) -> Optional[str]:
    """The person's principal, when the token named them and not their id."""
    if not username:
        return None
    session = _open()
    if session is None:
        return None
    try:
        found = session.execute(
            text("SELECT principal_id FROM users WHERE username = :username"),
            {"username": username},
        ).scalar()
        return found if isinstance(found, str) and found else None
    except OperationalError:
        return None
    finally:
        session.close()


def note_terminal(run_id: str, outcome: str, summary: str) -> None:
    session = _open()
    if session is None:
        return
    try:
        if not trail_writable(session):
            return
        start = _start_payload(session, run_id)
        if start is None:
            return
        # Once per run: a retried delivery finds the pair already on the trail.
        # (Both are written in one commit, so the outcome says the conclusion is there.)
        if session.execute(
            text(
                "SELECT 1 FROM audit_trail WHERE payload->>'action' = 'agent.outcome' "
                "AND payload->>'run_id' = :run_id LIMIT 1"
            ),
            {"run_id": run_id},
        ).first():
            return
        actor = start.get("actor") or SYSTEM_PRINCIPAL_ID
        trail.append(
            session,
            {
                "action": "agent.conclusion",
                "actor": actor,
                "run_id": run_id,
                "summary": summary,
            },
        )
        trail.append(
            session,
            {
                "action": "agent.outcome",
                "actor": actor,
                "run_id": run_id,
                "outcome": outcome,
            },
        )
        session.commit()
    except Exception:  # noqa: BLE001 - the run has already ended
        session.rollback()
        logger.exception("run %s ended without a trail outcome", run_id)
    finally:
        session.close()


def _directive_entry(
    *,
    run_id: str,
    directive_id: str,
    kind: str,
    actor: str,
    actor_principal_id: Optional[str],
) -> Optional[dict[str, Any]]:
    principal = actor_principal_id or (
        SYSTEM_PRINCIPAL_ID if actor == "system" else None
    )
    if principal is None:
        return None
    return {
        "action": "agent.directive",
        "actor": principal,
        "run_id": run_id,
        "directive_id": directive_id,
        "kind": kind,
    }


def note_directive(
    session: Session,
    *,
    run_id: str,
    directive_id: str,
    kind: str,
    actor: str,
    actor_principal_id: Optional[str],
) -> None:
    payload = _directive_entry(
        run_id=run_id,
        directive_id=directive_id,
        kind=kind,
        actor=actor,
        actor_principal_id=actor_principal_id,
    )
    if payload is not None:
        append_here(session, payload)


def note_directive_later(
    *,
    run_id: str,
    directive_id: str,
    kind: str,
    actor: str,
    actor_principal_id: Optional[str],
) -> None:
    """Once the directive row has committed: appended, or held to record late."""
    payload = _directive_entry(
        run_id=run_id,
        directive_id=directive_id,
        kind=kind,
        actor=actor,
        actor_principal_id=actor_principal_id,
    )
    if payload is not None:
        trail.append_or_hold(payload)


def note_tool(claims: Claims, tool: str, args: Any, *, outcome: Optional[str]) -> None:
    """Intent when ``outcome`` is None, the result entry otherwise.

    The payload names the tool and, when the call has one, its target.
    Arguments and the result body stay off it.
    """
    # A person running an approved row has no run or agent: they are the actor.
    actor = phase_actor(claims.run_id or "") or claims.agent_id or claims.person_id
    payload: dict[str, Any] = {
        "action": "agent.tool.intent" if outcome is None else "agent.tool.outcome",
        "actor": actor,
        "run_id": claims.run_id,
        "tool": tool,
    }
    if claims.person_id:
        payload["on_behalf_of"] = claims.person_id
    if claims.origin:
        payload["origin_kind"] = claims.origin
        payload["origin"] = (
            claims.person_id
            if claims.origin == "person" and claims.person_id
            else claims.origin
        )
    target = target_of(args)
    if target is not None:
        payload["target"] = target
    if outcome is not None:
        payload["outcome"] = outcome
    append_now(payload)


def originating_person(session: Session, run_id: str) -> Optional[str]:
    """The person a run's start entry resolves to, walking parent origins."""
    seen: set[str] = set()
    current: Optional[str] = run_id
    while current and current not in seen:
        seen.add(current)
        start = _start_payload(session, current)
        if start is None:
            return None
        kind = start.get("origin_kind")
        origin = start.get("origin")
        if kind == "person" and isinstance(origin, str) and origin:
            return origin
        if kind == "parent" and isinstance(origin, str) and origin:
            current = origin
            continue
        return None
    return None


def _start_payload(session: Session, run_id: str) -> Optional[dict[str, Any]]:
    if not trail_writable(session):
        return None
    row = session.execute(
        text(
            "SELECT payload FROM audit_trail "
            "WHERE payload->>'action' = 'agent.run.start' "
            "  AND payload->>'run_id' = :run_id "
            "ORDER BY seq ASC LIMIT 1"
        ),
        {"run_id": run_id},
    ).scalar()
    if isinstance(row, str):
        row = json.loads(row)
    return row if isinstance(row, dict) else None


def column_present(session: Session, table: str, column: str) -> bool:
    return (
        session.execute(
            text(
                "SELECT 1 FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = :table "
                "  AND column_name = :column"
            ),
            {"table": table, "column": column},
        ).scalar()
        is not None
    )
