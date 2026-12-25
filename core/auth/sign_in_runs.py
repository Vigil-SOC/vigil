"""What a sign-in's agent runs do when it ends for a stopping reason (#4173).

``sign_ins.STOPS_RUNS`` says which endings stop runs; ``sign_ins.end`` and
``end_all_for_user`` queue them and hand them here once their transaction has
committed. The runs stop through the one existing path, ``stop_run``. Nothing is
revoked: MCP credentials stay valid, the notice only counts them.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime
from typing import Iterable, Optional

from sqlalchemy import text

from core.auth import sign_ins
from core.workflows.run_status import LIVE_RUN_STATUSES

logger = logging.getLogger(__name__)

STOP_REASON = sign_ins.STOP_REASON
_ACTOR = "system"


def inherited_sid(run_id: str) -> Optional[str]:
    """The sign-in a run started from, for a run that follows it (a handoff)."""
    from core.storage.connection import get_db_session

    with get_db_session() as session:
        return session.execute(
            text("SELECT sign_in_id FROM workflow_runs WHERE run_id = :run_id"),
            {"run_id": run_id},
        ).scalar()


def live_runs(sign_in_ids: Iterable[str]) -> dict[str, str]:
    """Run id to a label, for the in-flight runs of these sign-ins and every child
    run below them. A child has a ledger of its own and no row of its own."""
    return _tree("sign_in_id = ANY(:sids) AND ", {"sids": list(sign_in_ids)})


def case_runs(case_id: str, before: Optional[datetime] = None) -> dict[str, str]:
    """As ``live_runs``, for the runs working this case, minus the ones already
    asked to stop (an ``abort`` directive is queued; ``escalate_overdue`` makes sure).
    A run a merge moved here from a case merged into this one is this case's
    (#7105), by ``case_merges.follow``.
    ``before``: only runs on this case earlier (naive UTC): started, or moved here
    by a merge (``close_stop.arrival``). Their child runs with them.
    """
    from core.cases.close_stop import arrival
    from core.storage import case_merges as merges
    from core.storage.connection import get_db_session

    with get_db_session() as session:
        edges = merges.edges(session)
        rows = session.execute(
            text(
                "SELECT CAST(run_id AS text), trigger_context->>'case_id', started_at"
                " FROM workflow_runs WHERE trigger_context->>'case_id' = ANY(:ids)"
                " AND status = ANY(:live)"
            ),
            {
                "ids": [case_id, *merges.merged_into(edges, case_id)],
                "live": list(LIVE_RUN_STATUSES),
            },
        ).all()
    roots = []
    for run_id, origin, started in rows:
        home, since = arrival(edges, origin, started)
        if home == case_id and (before is None or since < before):
            roots.append(run_id)
    if not roots:
        return {}
    runs = _tree("CAST(run_id AS text) = ANY(:roots) AND ", {"roots": roots})
    if not runs:
        return runs
    from core.storage.connection import get_db_session

    with get_db_session() as session:
        asked = set(
            session.execute(
                text(
                    "SELECT CAST(run_id AS text) FROM agent_directives"
                    " WHERE kind = 'abort' AND CAST(run_id AS text) = ANY(:ids)"
                ),
                {"ids": list(runs)},
            ).scalars()
        )
    return {run_id: label for run_id, label in runs.items() if run_id not in asked}


def in_flight_runs() -> dict[str, str]:
    """As ``live_runs``, for every in-flight run whatever started it."""
    return _tree("", {})


def _tree(seed: str, params: dict) -> dict[str, str]:
    from core.storage.connection import get_db_session

    with get_db_session() as session:
        rows = session.execute(
            text(
                "WITH RECURSIVE tree(run_id) AS ("
                "  SELECT CAST(run_id AS text) FROM workflow_runs"
                f"  WHERE {seed}status = ANY(:live)"
                "  UNION"
                "  SELECT CAST(e.run_id AS text) FROM agent_events e"
                "  JOIN tree t ON e.kind = 'run'"
                "   AND e.payload->'parent'->>'run_id' = t.run_id"
                ") SELECT t.run_id, w.workflow_name FROM tree t"
                " LEFT JOIN workflow_runs w ON w.run_id = t.run_id"
            ),
            {**params, "live": list(LIVE_RUN_STATUSES)},
        ).all()
    return {run_id: name or "child run" for run_id, name in rows}


def _reject_pending(run_id: str) -> None:
    """A stopped run's open approvals are rejected, as a cancel does."""
    from core.auth.permissions import builtin_reader
    from core.response.approval_service import (
        ActionStatus,
        AlreadyDecided,
        ApprovalService,
    )

    approvals = ApprovalService()
    # The system's own stop, on any case (#4359).
    with builtin_reader():
        for action in approvals.list_actions(
            status=ActionStatus.PENDING, workflow_run_id=run_id
        ):
            try:
                approvals.reject_action(
                    action.action_id, reason=STOP_REASON, rejected_by=_ACTOR
                )
            except AlreadyDecided:
                pass


def _stop(
    runs: dict[str, str],
    reason: str = STOP_REASON,
    actor: str = _ACTOR,
    settle=_reject_pending,
) -> dict[str, str]:
    """Stop each run, then ``settle`` its open asks; the ones that were stopped,
    with their labels."""
    from core.workflows.run_cancel import stop_run
    from core.workflows.workflow_run_service import WorkflowRunService

    service = WorkflowRunService()
    stopped: dict[str, str] = {}
    for run_id, label in runs.items():
        try:
            answer = stop_run(run_id, reason, actor)
            settle(run_id)
            # The row finishes when the run's ending is delivered; only a run with no
            # record to follow is finished here.
            finalized = not answer["recorded"] and service.finalize_run(
                run_id, status="cancelled", error=reason
            )
        except Exception:  # noqa: BLE001 - one run must not keep the rest running
            logger.exception("could not stop run %s of an ended sign-in", run_id)
            continue
        if answer["abort_queued"] or answer["ended_now"] or finalized:
            stopped[run_id] = label
    return stopped


def contain(runs: dict[str, str], reason: str) -> dict[str, str]:
    """End each run now, without asking it (a key-ring emergency, a restore): the
    caller has no workers and may have no orchestrator. The ones ended, with their
    labels."""
    from core.workflows.run_cancel import contain_run

    ended: dict[str, str] = {}
    for run_id, label in runs.items():
        try:
            _reject_pending(run_id)
            if contain_run(run_id, reason):
                ended[run_id] = label
        except Exception:  # noqa: BLE001 - one run must not keep the rest running
            logger.exception("could not contain run %s", run_id)
    return ended


def _tell(
    person: str, name: str, reason: str, stopped: dict[str, str], credentials: int
) -> None:
    """One notice per ending event, to the person and to managers. After an erasure
    to managers only: nobody is left to read it as the person."""
    from core.auth.auth_service import managers
    from core.platform.notices import notify

    why = sign_ins.REASON_WORDS.get(reason, sign_ins.UNNAMED_REASON)
    runs = "\n".join(f"- {label} ({run_id})" for run_id, label in stopped.items())
    count = len(stopped)
    message = (
        f"A sign-in of {name} ended ({why}), so {count} agent "
        f"run{'s' if count != 1 else ''} started from it "
        f"{'were' if count != 1 else 'was'} stopped:\n{runs}\n"
        f"{name} holds {credentials} MCP credential"
        f"{'s' if credentials != 1 else ''}. They are not revoked: revoke any you "
        "do not recognise in Settings."
    )
    title = "Agent runs stopped: a sign-in ended"
    to = managers(person)
    if reason != sign_ins.ERASED:
        to.append(person)
    for principal in to:
        try:
            notify(
                principal,
                "runs_stopped",
                title,
                message,
                link="/settings",
                priority="high",
                about=person,
            )
        except Exception:  # noqa: BLE001 - the runs are already stopped
            logger.exception("could not tell %s that runs were stopped", principal)


def stop(pending: list[tuple[str, str, str]]) -> None:
    """Stop the runs of these (sign-in id, principal id, reason) endings. Never
    raises: the sign-in has ended either way."""
    try:
        from core.auth import mcp_credential_service

        by_person: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for sid, person, reason in pending:
            by_person[person].append((sid, reason))
        for person, ended in by_person.items():
            stopped = _stop(live_runs(sid for sid, _ in ended))
            if not stopped:
                continue
            owner, name = _account(person)
            credentials = (
                len(mcp_credential_service.list_for_user(owner)) if owner else 0
            )
            _tell(person, name, ended[0][1], stopped, credentials)
    except Exception:  # noqa: BLE001
        logger.exception("could not stop the runs of an ended sign-in")


def _account(principal_id: str) -> tuple[Optional[str], str]:
    """The person's user id and the name a notice calls them."""
    from core.storage.connection import get_db_session
    from core.storage.models import User

    with get_db_session() as session:
        found = (
            session.query(User.user_id, User.username)
            .filter(User.principal_id == principal_id)
            .first()
        )
    return (found[0], found[1]) if found else (None, "a person")
