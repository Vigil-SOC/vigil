# Queue an operator's directive for a running agent. It lands in agent_directives,
# never agent_events: enqueuing is open to any process, journaling is not.

from __future__ import annotations

import json
import logging
import math
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

from core.agents.attribution import (
    TrailWriteError,
    _directive_entry,
    note_directive,
    note_directive_later,
    trail_writable,
)
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

# The vocabulary TypeScript's DIRECTIVE_KINDS declares, duplicated across the
# language boundary so a typo is a 4xx rather than a directive the drain refuses.
DIRECTIVE_KINDS = (
    "note",
    "lead",
    "abort",
    "extend",
    "conclude",
    "approve",
    "reject",
    "benign",
    "gap",
    "boost",
)

# What a directive may carry beyond its text. Anything outside this set is the
# caller's mistake rather than something to persist and puzzle over later.
DIRECTIVE_FIELDS = (
    "checkpoint_id",
    "entity_key",
    "question_id",
    "hypothesis_id",
    "tenant",
    "revoke",
    "grant",
)

# What an extend may buy. Typed rather than left to the prose parser: `extend ""`
# parsed to nothing, journaled a note and left the hunt parked at its ceiling.
GRANT_ARMS = ("iterations", "cost_usd", "wall_ms")


# Answering a checkpoint is the Approvals screen's decision by another door.
# Stopping or growing a run someone else started is the same call as cancelling
# it. Notes and leads only steer, so ai_chat.use is enough for them.
DECISION_KINDS = frozenset({"approve", "reject", "benign"})
RUN_CONTROL_KINDS = frozenset({"abort", "conclude", "extend"})


def started_by(session: Session, run_id: str) -> Optional[str]:
    return session.execute(
        text(
            "SELECT triggered_by_principal_id FROM workflow_runs WHERE run_id = :run_id"
        ),
        {"run_id": run_id},
    ).scalar_one_or_none()


# Whether this person may stop the run: an approver, or whoever started it. A run
# not yet opened has no row, so its starter is the person the intake trigger's signed
# token names. A run no person started (system, or none) is approvers-only. A boolean:
# the routes raise the 403 themselves, and the console reads it as ``can_stop``.
def may_stop_run(
    session: Session,
    user_id: str,
    principal: Optional[str],
    run_id: str,
    investigation_id: Optional[str] = None,
) -> bool:
    from core.auth.permissions import APPROVE_PERMISSION, missing_permission
    from core.auth.principals import SYSTEM_PRINCIPAL_ID

    if missing_permission(user_id, APPROVE_PERMISSION, session) is None:
        return True
    if not principal or missing_permission(user_id, "ai_chat.use", session):
        return False
    starter = started_by(session, run_id)
    if starter is None and investigation_id:
        from core.agents.attribution import intake_payload, principal_of_token

        starter = principal_of_token(
            (intake_payload(session, investigation_id) or {}).get("principal")
        )
    return starter not in (None, SYSTEM_PRINCIPAL_ID) and starter == principal


# The 403 deny_unless gives, so a refused stop reads like any other approval gate.
def refuse_stop(
    session: Session,
    user_id: str,
    principal: Optional[str],
    run_id: str,
    investigation_id: Optional[str] = None,
) -> None:
    from core.auth.permissions import APPROVE_PERMISSION, deny_unless

    if not may_stop_run(session, user_id, principal, run_id, investigation_id):
        deny_unless(user_id, APPROVE_PERMISSION, session)


# Raises the 403 the route answers; the MCP tool turns it into its refusal.
def refuse_unpermitted(
    session: Session,
    run_id: str,
    kind: str,
    fields: Optional[Dict[str, Any]],
    user_id: str,
    principal: Optional[str],
) -> None:
    from fastapi import HTTPException

    from core.auth.permissions import APPROVE_PERMISSION, deny_unless

    if kind in DECISION_KINDS:
        deny_unless(user_id, APPROVE_PERMISSION, session)
        if kind == "approve":
            from core.response.approval_service import four_eyes_refuses

            checkpoint = (fields or {}).get("checkpoint_id")
            if four_eyes_refuses(session, run_id, checkpoint, principal):
                raise HTTPException(
                    status_code=403,
                    detail="Four-eyes: someone else must approve this checkpoint",
                )
    elif kind in RUN_CONTROL_KINDS:
        refuse_stop(session, user_id, principal, run_id)


# Malformed, so it is refused before it reaches the queue.
class InvalidDirective(ValueError):
    pass


# No ledger under that run id, so nothing would ever drain the directive.
class UnknownRun(InvalidDirective):
    pass


# The run journaled its terminal, so no drain will run again.
class RunAlreadyEnded(InvalidDirective):
    pass


def _insert_directive(
    session: Session,
    run_id: str,
    directive: Dict[str, Any],
    actor_principal_id: Optional[str],
) -> None:
    """The text actor stays. The principal column is set when this database has it."""
    from core.agents.attribution import column_present

    has_principal = column_present(session, "agent_directives", "actor_principal_id")
    columns = "run_id, directive_id, kind, actor, created_at, payload"
    values = (
        "CAST(:run_id AS uuid), :directive_id, :kind, :actor, "
        "CAST(:created_at AS timestamptz), CAST(:payload AS jsonb)"
    )
    params: Dict[str, Any] = {
        "run_id": run_id,
        "directive_id": directive["directive_id"],
        "kind": directive["kind"],
        "actor": directive["actor"],
        "created_at": directive["created_at"],
        "payload": json.dumps(directive),
    }
    if has_principal:
        columns += ", actor_principal_id"
        values += ", :actor_principal_id"
        params["actor_principal_id"] = actor_principal_id
    session.execute(
        text(
            f"INSERT INTO agent_directives ({columns}) VALUES ({values}) "
            "ON CONFLICT (directive_id) DO NOTHING"
        ),
        params,
    )


def new_directive_id() -> str:
    return f"dir-{secrets.token_hex(4)}"


def build_directive(
    kind: str,
    body: str,
    actor: str,
    fields: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if kind not in DIRECTIVE_KINDS:
        raise InvalidDirective(f"unknown directive kind {kind}")
    if not actor:
        # Attribution is the point of the record: a directive nobody owns makes
        # the ledger unable to say who steered the run.
        raise InvalidDirective("a directive needs an actor")

    extra = fields or {}
    unknown = sorted(set(extra) - set(DIRECTIVE_FIELDS))
    if unknown:
        raise InvalidDirective(f"unknown directive fields: {', '.join(unknown)}")
    if extra.get("grant") is not None:
        extra = {**extra, "grant": _checked_grant(extra["grant"])}

    return {
        "directive_id": new_directive_id(),
        "actor": actor,
        "kind": kind,
        "text": body,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "origin": "inbox",
        **{name: value for name, value in extra.items() if value is not None},
    }


# A grant is arithmetic on a ceiling: a value that is not a finite number reaches the
# controller as a NaN budget, which is a hunt with no ceiling at all. Refused here so
# the queue never carries one.
def _checked_grant(grant: Any) -> Dict[str, float]:
    if not isinstance(grant, dict):
        raise InvalidDirective("a grant names how many turns, dollars or minutes")
    asked = {}
    for arm in GRANT_ARMS:
        value = grant.get(arm, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise InvalidDirective(f"a grant's {arm} must be a number, not {value!r}")
        if not math.isfinite(value) or value < 0:
            raise InvalidDirective(
                f"a grant's {arm} must be finite and at least 0, not {value!r}"
            )
        # Floored on the two arms that count whole things, as the prose parser does.
        asked[arm] = float(value) if arm == "cost_usd" else float(math.floor(value))
    if not any(asked.values()):
        raise InvalidDirective(
            "an extend that grants nothing leaves the hunt parked where it was; "
            "say how many turns, dollars or minutes"
        )
    return asked


# The reads agent_runs_router already makes, in one pass: a directive is only
# worth queueing while the run has a ledger and has not journaled its terminal.
def _refuse_unless_running(session: Session, run_id: str) -> None:
    row = session.execute(
        text(
            "SELECT count(*) AS events, "
            "count(*) FILTER (WHERE kind = 'terminal') AS ended "
            "FROM agent_events WHERE run_id = CAST(:run_id AS uuid)"
        ),
        {"run_id": run_id},
    ).one()
    if int(row.events) == 0:
        raise UnknownRun(f"no such run: {run_id}")
    if int(row.ended) > 0:
        raise RunAlreadyEnded(f"run {run_id} has already ended")


# A parked run's due date pulled forward, so the watchdog takes it on the next sweep.
# Only a run nobody holds: moving a live worker's deadline would declare it dead.
def _wake(session: Session, run_id: str) -> None:
    session.execute(
        text(
            "UPDATE agent_run_leases SET claim_until = now() "
            "WHERE run_id = CAST(:run_id AS uuid) AND owner IS NULL"
        ),
        {"run_id": run_id},
    )


# Idempotent on directive_id, so a retried request is not a second directive. The
# columns are the shared envelope; the payload carries what only a workflow reads.
def enqueue_directive(
    session: Session,
    run_id: str,
    kind: str,
    body: str,
    actor: str,
    fields: Optional[Dict[str, Any]] = None,
    actor_principal_id: Optional[str] = None,
) -> Dict[str, Any]:
    try:
        uuid.UUID(run_id)
    except ValueError:
        raise InvalidDirective(f"not a run id: {run_id}") from None

    # A well-formed id for a run that never existed or has already ended would
    # queue a row nothing drains, and the operator would be told it took effect.
    _refuse_unless_running(session, run_id)

    directive = build_directive(kind, body, actor, fields)
    if actor_principal_id:
        directive["actor_principal_id"] = actor_principal_id
    # A refused trail insert used to roll the directive back with it. An abort
    # that records (a principal, or the system actor a sign-in ending uses)
    # commits the row first, then appends or holds the entry. Every other kind
    # still refuses. An abort with nothing to record (the console's cancel: a
    # username and no principal) stays in the caller's transaction.
    records = _directive_entry(
        run_id=run_id,
        directive_id=directive["directive_id"],
        kind=directive["kind"],
        actor=actor,
        actor_principal_id=actor_principal_id,
    )
    if kind == "abort" and records is not None and trail_writable(session):
        with unit_of_work() as own:
            _wake(own, run_id)
            _insert_directive(own, run_id, directive, actor_principal_id)
        note_directive_later(
            run_id=run_id,
            directive_id=directive["directive_id"],
            kind=directive["kind"],
            actor=actor,
            actor_principal_id=actor_principal_id,
        )
    else:
        _wake(session, run_id)
        _insert_directive(session, run_id, directive, actor_principal_id)
        try:
            note_directive(
                session,
                run_id=run_id,
                directive_id=directive["directive_id"],
                kind=directive["kind"],
                actor=actor,
                actor_principal_id=actor_principal_id,
            )
        except TrailWriteError:
            raise
        except Exception as exc:  # noqa: BLE001 - a trail that is up must take the row
            # A refused insert aborts the transaction, so asking again whether
            # the trail is writable fails too. The append only ran because it is.
            try:
                writable = trail_writable(session)
            except Exception:
                writable = True
            if writable:
                raise TrailWriteError(str(exc)) from exc
            logger.warning(
                "directive %s was queued without a trail entry",
                directive["directive_id"],
            )
    logger.info(
        "queued %s directive %s for run %s", kind, directive["directive_id"], run_id
    )
    return directive
