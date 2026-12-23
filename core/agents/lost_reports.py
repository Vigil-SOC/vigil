"""Deliver the ending of runs whose report never arrived.

The worker seals a run's terminal in the record (``agent_events``) and then posts
it to the bridge. A post that is lost (no ``VIGIL_RUNS_URL``, an API that was down)
or a delivery the API did not finish leaves the row live, or ``delivery`` pending,
and its report, proposals and handoffs unfiled. This runs the bridge's own delivery
(``deliver_terminal``) for each such run from the record's first terminal.

A run is picked when its row is not deleted, is live or has a delivery pending, and
its record holds a terminal older than ``TERMINAL_GRACE_SECONDS``, so a report still
in flight to the bridge is left to it; the per-run lock in ``deliver_terminal``
covers the rest. A finished row with no delivery mark predates the column and is
left alone. Without the run's principal its proposals are filed unreleased.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, List, Tuple

import anyio.to_thread
from sqlalchemy import text

from core.agents.run_record import FIRST_TERMINAL
from core.storage.connection import get_db_manager
from core.workflows.run_status import LIVE_RUN_STATUSES

logger = logging.getLogger(__name__)

# The worker posts the terminal as it seals it: a request, not minutes.
TERMINAL_GRACE_SECONDS = 60
# Runs per pass; the rest wait for the next.
PAGE = 50

_UUID = "^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$"


def _candidates() -> List[Tuple[str, Any, Any]]:
    """(run_id, first terminal's payload, the row's cost), in no fixed order, so a run that never completes cannot starve the rest."""
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            text(
                "SELECT r.run_id, e.payload, r.total_cost_usd "
                "FROM workflow_runs r JOIN agent_events e "
                "  ON e.run_id = CASE WHEN r.run_id ~* :uuid THEN CAST(r.run_id AS uuid) END "
                f" AND {FIRST_TERMINAL} "
                "WHERE r.deleted_at IS NULL "
                "  AND (r.status = ANY(:live) OR r.delivery = 'pending') "
                "  AND e.ts < now() - make_interval(secs => :grace) "
                "ORDER BY random() LIMIT :limit"
            ),
            {
                "uuid": _UUID,
                "live": list(LIVE_RUN_STATUSES),
                "grace": TERMINAL_GRACE_SECONDS,
                "limit": PAGE,
            },
        ).all()
        return [(str(r[0]), r[1], r[2]) for r in rows]


def _deliver(run_id: str, payload: Any, cost: Any) -> bool:
    from core.auth.permissions import builtin_reader
    from core.response.approval_service import ApprovalService
    from core.workflows.run_bridge_router import TerminalUpdate, deliver_terminal
    from core.workflows.workflow_run_service import WorkflowRunService

    if isinstance(payload, str):
        payload = json.loads(payload)
    # The record's payload carries no cost: the row's is what the run has spent.
    update = TerminalUpdate.model_validate(
        {**payload, "cost_usd": float(cost) if cost is not None else None}
    )
    # The bridge's reader, as its route has: a run's restricted case is still its own.
    with builtin_reader():
        return deliver_terminal(
            run_id, update, None, WorkflowRunService(), ApprovalService(), None
        )


async def deliver_lost_reports() -> int:
    """Deliver each recorded terminal the bridge did not finish; returns how many
    runs it went through. One run failing does not stop the rest."""
    delivered = 0
    for run_id, payload, cost in await asyncio.to_thread(_candidates):
        try:
            # An anyio worker thread, as the bridge's route runs in: the steps that
            # ask the vendors hop back onto this loop.
            if await anyio.to_thread.run_sync(_deliver, run_id, payload, cost):
                delivered += 1
                logger.info("delivered run %s from its record", run_id)
        except Exception:  # noqa: BLE001 - one run must not stop the rest
            logger.exception("could not deliver the report of run %s", run_id)
    return delivered
