"""What ``llm_interaction_logs`` keeps of a call's input and reply, and for how long.

Only triage's masked prompt is written (``LLMRouter._record_call``). Every body,
whatever its caller, is cleared after ``BODY_RETENTION_DAYS`` and when the
finding that a call served is deleted. The row and its facts (cost, tokens,
outcome, attempts, error, caller, served) always stay, so spend does not move.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Optional

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from core.storage.models import LLMInteractionLog as L
from core.time import utcnow

logger = logging.getLogger(__name__)

# Not a setting: a stored prompt is kept this long, on every install shape.
BODY_RETENTION_DAYS = 30

_EMPTY = text("'[]'::jsonb")
_HAS_BODY = (
    (L.request_messages != _EMPTY)
    | (L.tool_calls != _EMPTY)
    | (L.tool_results != _EMPTY)
    | L.system_prompt.is_not(None)
    | L.response_content.is_not(None)
    | L.thinking_content.is_not(None)
)
_CLEARED = {
    "request_messages": [],
    "tool_calls": [],
    "tool_results": [],
    "system_prompt": None,
    "response_content": None,
    "thinking_content": None,
}


def clear_bodies(session: Session, *where) -> int:
    """Clear the bodies of the rows matching ``where`` that still hold one."""
    return int(
        session.execute(update(L).where(_HAS_BODY, *where).values(**_CLEARED)).rowcount
        or 0
    )


def clear_finding_bodies(session: Session, finding_ids: Optional[list] = None) -> int:
    """Clear the bodies of the calls that served these findings (all when None).

    Joins the caller's transaction, so a finding's delete and its calls' bodies
    go together.
    """
    if finding_ids is None:
        return clear_bodies(session, L.served.like("finding:%"))
    done = 0
    for i in range(0, len(finding_ids), 1000):  # served is indexed; keep the IN short
        served = [f"finding:{f}" for f in finding_ids[i : i + 1000]]
        done += clear_bodies(session, L.served.in_(served))
    return done


def expire_bodies(batch: int = 500, max_batches: int = 200) -> int:
    """Clear the bodies of rows older than the retention period, in batches.

    Walks ``idx_llm_interaction_created`` oldest first and skips rows already
    empty, so a second run rewrites nothing. Returns how many rows were cleared.
    """
    from core.storage.connection import get_db_manager

    cutoff = utcnow() - timedelta(days=BODY_RETENTION_DAYS)
    total = 0
    for _ in range(max_batches):
        with get_db_manager().session_scope() as session:
            ids = list(
                session.scalars(
                    select(L.id)
                    .where(L.created_at < cutoff, _HAS_BODY)
                    .order_by(L.created_at)
                    .limit(batch)
                )
            )
            if not ids:
                break
            total += clear_bodies(session, L.id.in_(ids))
        if len(ids) < batch:
            break
    return total
