"""Every close stops the runs that were working the case, and they can't act after.

``CaseWorkflowService.close_case`` queues each on-trail close here; the stop runs
once the outermost commit lands, so a rolled-back close stops nothing. Each run
stops through ``stop_run`` and its backstop (``escalate_overdue``), and its open
asks are settled Not taken, not rejected: the case closed, nobody said no.

A run is "from before the close" when it started before its case's newest
on-trail ``case.close`` entry (``last_closes``), not ``case_closure_info.closed_at``:
that does not move when a kept conclusion is closed again (#7004), and a merge's
close (off the trail) stamps it. The tool router's block (``before_close``), the
stop and the daemon's ``sweep`` all read that one time (#7150).
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Iterable, Optional

from sqlalchemy import event, text
from sqlalchemy.orm import Session

from core.storage import case_merges as merges

logger = logging.getLogger(__name__)

_PENDING = "case_close_stops"
SYSTEM = "system"
# One trail entry once the first sweep after the upgrade has run.
SWEEP_ACTION = "agent.close_sweep"

# Each case's newest close on the trail, naive UTC like ``workflow_runs.started_at``.
_LAST_CLOSES = text("""
    SELECT DISTINCT ON (payload->>'case_id')
           payload->>'case_id', occurred_at AT TIME ZONE 'UTC',
           payload->>'run_id', payload->>'actor', actor_text
    FROM audit_trail
    WHERE payload->>'action' = 'case.close' AND payload->>'case_id' = ANY(:ids)
    ORDER BY payload->>'case_id', seq DESC
    """)

# A run's own row; a child run has none and names its parent on its ``run`` event.
_RUN_ROW = text(
    "SELECT trigger_context->>'case_id', started_at FROM workflow_runs"
    " WHERE run_id = :id"
)
_PARENT = text(
    "SELECT payload->'parent'->>'run_id' FROM agent_events"
    " WHERE run_id = CAST(:id AS uuid) AND kind = 'run'"
    " AND payload->'parent'->>'run_id' IS NOT NULL LIMIT 1"
)

# Each live run's origin case and start; ``_live_cases`` takes them to their case.
_LIVE_RUNS = text("""
    SELECT trigger_context->>'case_id', started_at FROM workflow_runs
    WHERE status = ANY(:live) AND trigger_context->>'case_id' IS NOT NULL
    """)


def arrival(
    edges: merges.Edges, origin: str, started: Optional[datetime]
) -> tuple[str, datetime]:
    """``(case, since)``: the case a run started on ``origin`` works now, a merge
    followed (#7105), and since when: its start, or the merge that moved it there.
    A close of that case from before then was not this run's."""
    hops, home = merges.follow(edges, origin, merges.naive(started) or datetime.min)
    return home, hops[-1][2] if hops else (merges.naive(started) or datetime.min)


def _live_cases(session) -> dict[str, datetime]:
    """Each case a live run works now, and when its earliest one arrived there."""
    from core.workflows.run_status import LIVE_RUN_STATUSES

    rows = session.execute(_LIVE_RUNS, {"live": list(LIVE_RUN_STATUSES)}).all()
    edges = merges.edges(session) if rows else {}
    live: dict[str, datetime] = {}
    for origin, started in rows:
        case_id, since = arrival(edges, origin, started)
        live[case_id] = min(live.get(case_id, since), since)
    return live


def _closes(session, case_ids: Iterable[str]) -> dict[str, tuple]:
    from core.audit.trail import in_use

    ids = [c for c in case_ids if c]
    if not ids or not in_use(session):
        return {}
    rows = session.execute(_LAST_CLOSES, {"ids": ids}).all()
    return {row[0]: tuple(row[1:]) for row in rows}


def last_close(case_id: str) -> Optional[datetime]:
    """When this case was last closed on the trail, or None."""
    from core.storage.connection import get_db_session

    with get_db_session() as session:
        found = _closes(session, [case_id]).get(case_id)
    return found[0] if found else None


def _root(session, run_id: str) -> Optional[tuple[str, Optional[str], datetime]]:
    """``(run id, case id, started_at)`` of the run's own row, else its nearest
    parent's."""
    for _ in range(8):
        row = session.execute(_RUN_ROW, {"id": run_id}).first()
        if row is not None:
            return run_id, row[0], row[1]
        try:
            uuid.UUID(run_id)
        except ValueError:
            return None
        run_id = session.execute(_PARENT, {"id": run_id}).scalar()
        if not run_id:
            return None
    return None


def before_close(run_id: str) -> Optional[tuple[str, datetime]]:
    """``(case id, close time)`` when this run was on the case it works now (a
    merge followed) before that case's last close, else None. Holds after a
    reopen: a new run passes, an old one doesn't."""
    from core.storage.connection import get_db_session

    with get_db_session() as session:
        found = _root(session, run_id)
        if found is None or not found[1] or found[2] is None:
            return None
        # The case it works now: a run a merge moved meets its new case's close.
        case_id, since = arrival(merges.edges(session), found[1], found[2])
        close = _closes(session, [case_id]).get(case_id)
    if close is None or not since < close[0]:
        return None
    return case_id, close[0]


def _family(run_id: Optional[str]) -> set[str]:
    """The closing run's whole tree: it finishes its report, children included."""
    if not run_id:
        return set()
    from core.auth import sign_in_runs
    from core.storage.connection import get_db_session

    with get_db_session() as session:
        found = _root(session, run_id)
    if found is None:
        return {run_id}
    tree = sign_in_runs._tree("run_id = :root AND ", {"root": found[0]})
    return {run_id, found[0], *tree}


def queue(
    session: Session,
    case_id: str,
    closer: str,
    principal: Optional[str],
    closing_run: Optional[str] = None,
):
    """Stop the case's runs once this close commits; ``closing_run``, the run
    that closed it, finishes its report."""
    session.info.setdefault(_PENDING, []).append(
        (case_id, closer, principal, f"stopped: case {case_id} was closed", closing_run)
    )


@event.listens_for(Session, "after_commit")
def _stop_runs(session: Session) -> None:
    # A SAVEPOINT release fires this too; only the outermost commit counts.
    if session.in_nested_transaction():
        return
    pending = session.info.pop(_PENDING, None)
    if pending:
        stop(pending)


@event.listens_for(Session, "after_rollback")
def _drop_stops(session: Session) -> None:
    if not session.in_nested_transaction():
        session.info.pop(_PENDING, None)


def stop(pending: list[tuple]) -> int:
    """Stop the live runs started before each case's last close, for each
    (case id, closer, closer's principal, reason, closing run). How many stopped.
    Never raises: the case is closed either way."""
    from core.auth import sign_in_runs
    from core.response.approval_service import settle_run_asks

    total = 0
    for case_id, closer, principal, reason, closing_run in pending:
        try:
            # No close on the trail (one not in use): every live run, as before.
            runs = sign_in_runs.case_runs(case_id, before=last_close(case_id))
            for run_id in _family(closing_run):
                runs.pop(run_id, None)
            if not runs:
                continue
            # The closer as actor: a person's stop does not bring the case back
            # under Needs you.
            stopped = sign_in_runs._stop(
                runs,
                reason=reason,
                actor=closer,
                settle=lambda run_id: settle_run_asks(
                    run_id, case_id, closer, principal
                ),
            )
            total += len(stopped)
            logger.info(
                "Closing %s by %s stopped %d of %d runs",
                case_id,
                closer,
                len(stopped),
                len(runs),
            )
        except Exception:  # noqa: BLE001
            logger.exception("could not stop the runs of closed case %s", case_id)
    return total


_swept_once = False


def _first_sweep_done(session) -> bool:
    global _swept_once
    if not _swept_once:
        _swept_once = (
            session.execute(
                text("SELECT 1 FROM audit_trail WHERE payload->>'action' = :a LIMIT 1"),
                {"a": SWEEP_ACTION},
            ).first()
            is not None
        )
    return _swept_once


def sweep() -> int:
    """Stop the live runs left going on cases closed after they started: a close
    whose stop never ran (the API died after commit). The first pass after the
    upgrade stops them as ``system`` and says so; later ones name the closer."""
    from core.audit.trail import in_use
    from core.storage.connection import get_db_session

    with get_db_session() as session:
        if not in_use(session):
            return 0
        first = not _first_sweep_done(session)
        live = _live_cases(session)
        closes = _closes(session, live)
    pending = []
    for case_id, (closed_at, run_id, principal, actor_text) in closes.items():
        if not live[case_id] < closed_at:
            continue
        if first:
            closer, principal = SYSTEM, None
            reason = f"stopped by the upgrade: case {case_id} was closed before it"
        else:
            closer = run_id or (
                actor_text if actor_text and actor_text != "agent" else SYSTEM
            )
            principal = None if run_id else principal
            reason = f"stopped: case {case_id} was closed"
        pending.append((case_id, closer, principal, reason, run_id))
    stopped = stop(pending)
    if first:
        from core.agents.attribution import append_now

        global _swept_once
        # Once per process even if the trail could not take the entry.
        _swept_once = True
        append_now({"action": SWEEP_ACTION, "actor": SYSTEM, "stopped": stopped})
    return stopped
