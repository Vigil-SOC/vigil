"""Read requested containments' state again with nobody viewing the queue (#6153).

A carrier like Entra ID's disable answers ``requested`` and only its lookup says
when the act holds. The queue re-reads such rows as they are read; this loop does
it on its own, so a confirmed receipt can let a held blocked attempt close.
Every API replica runs it; ``read_state`` already limits each row's reads.
"""

from __future__ import annotations

import asyncio
import logging

from sqlalchemy import select

from core.response import containment
from core.response.approval_service import (
    CONTAINMENT_TYPES,
    ActionStatus,
    _row_to_pending,
)
from core.storage.connection import get_db_manager
from core.storage.models import ApprovalAction

logger = logging.getLogger(__name__)

FIRST_SWEEP_SECONDS = 30
SWEEP_SECONDS = 30


def _requested() -> list:
    """Executed containments still ``requested`` whose carrier can read them again."""
    with get_db_manager().session_scope() as session:
        rows = [
            _row_to_pending(row)
            for row in session.execute(
                select(ApprovalAction).where(
                    ApprovalAction.status == ActionStatus.EXECUTED.value,
                    ApprovalAction.action_type.in_(list(CONTAINMENT_TYPES)),
                    ApprovalAction.execution_result["state"].astext
                    == containment.REQUESTED,
                )
            ).scalars()
        ]
    picked = []
    for row in rows:
        entry = containment._entry(
            row.action_type, (row.execution_result or {}).get("vendor")
        )
        if entry and (entry["state_read"] or entry["lookup"]):
            picked.append(row)
    return picked


async def sweep(registry) -> None:
    rows = await asyncio.to_thread(_requested)
    if not rows:
        return
    registry = await containment.live_registry(registry)
    for row in rows:
        try:
            await containment.read_state(row, registry)
        except Exception:  # noqa: BLE001 - one row's read never stops the rest
            logger.exception("state of %s not read again", row.action_id)


async def run(app) -> None:
    await asyncio.sleep(FIRST_SWEEP_SECONDS)
    while True:
        try:
            await sweep(getattr(app.state, "mcp_registry", None))
        except Exception:  # noqa: BLE001 - the next pass tries again
            logger.exception("requested containment re-read failed")
        await asyncio.sleep(SWEEP_SECONDS)
