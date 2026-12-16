"""The live runs no investigation supervises.

An investigation's run is ended by the supervision loop through its row. A hunt,
root-cause, compose or adjudicate run (a shadow adjudicate run included) has only a
``workflow_runs`` row, and nothing else would end it when no worker holds it or it
overruns its wall limit. This lists them, a page at a time, for that pass.

A run is listed when its row is running or paused and its ``run_kind`` is a queueable
kind other than chat: a conversation has no ending to force. A run is an
investigation's own only when its id is the one derived from the investigation it
carries: a shadow run carries its investigation's id under its own run id.
"""

from __future__ import annotations

from datetime import datetime
from typing import List, NamedTuple, Optional, Tuple

from sqlalchemy import text

from core.agents.projections import run_id_for
from core.agents.queue import RUN_KINDS
from core.storage.connection import get_db_manager

# Chat is queueable but never ended for its silence.
KINDS = [kind for kind in RUN_KINDS if kind != "chat"]

PAGE = 100
# Pages per pass; the caller keeps the cursor, so a long list is walked across ticks.
MAX_PAGES = 10

Cursor = Tuple[datetime, str]


class LiveRun(NamedTuple):
    started_at: datetime
    run_id: str
    run_kind: str
    case_id: Optional[str]


def candidates(after: Optional[Cursor]) -> Tuple[List[LiveRun], Optional[Cursor], bool]:
    """The next page of live runs past ``after``, oldest first: those to supervise,
    where the page ended (investigations' own runs are skipped but still passed),
    and whether it was full (a short page is the end of the list)."""
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            text(
                "SELECT r.started_at, r.run_id, r.trigger_context->>'run_kind', "
                "  r.trigger_context->>'case_id', "
                "  r.trigger_context->>'investigation_id' "
                "FROM workflow_runs r "
                "WHERE r.status IN ('running', 'paused') "
                "AND r.trigger_context->>'run_kind' = ANY(:kinds) "
                "AND (CAST(:after_at AS timestamp) IS NULL "
                "     OR (r.started_at, r.run_id) > (:after_at, :after_id)) "
                "ORDER BY r.started_at, r.run_id LIMIT :limit"
            ),
            {
                "kinds": KINDS,
                "after_at": after[0] if after else None,
                "after_id": after[1] if after else None,
                "limit": PAGE,
            },
        ).all()
    runs = [
        LiveRun(r[0], str(r[1]), r[2], r[3])
        for r in rows
        if not (r[4] and str(r[1]) == run_id_for(r[4]))
    ]
    end = (rows[-1][0], str(rows[-1][1])) if rows else after
    return runs, end, len(rows) == PAGE
