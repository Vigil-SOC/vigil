"""Conversation history API — cross-device, per-analyst chat history.

Surfaces the durable conversation store behind the console chat dock:
list past conversations, reopen one with its full message history, rename,
soft-archive, and delete. Every handler is auth-gated and scoped to the
authenticated user via ``get_current_user``.

The text lives in ``conversations`` and ``chat_messages``. Tool calls,
results, and cost live in the agent ledger. Deleting a conversation hides
the row and removes its messages; it does not change ledger rows.
"""

import asyncio
import logging
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from core.agents.projections import read_events
from core.auth.hidden_identities import UNCHECKED, call_results
from core.auth.permissions import (
    HIDE_SCOPE_KEY,
    KNOWN_SCOPE_KEY,
    covered,
    permission_gate,
)
from core.cases.case_access import readable
from core.cases.case_brief import case_values
from core.chat import conversation_service
from core.llm.chat_layers import run_id_for
from core.routing import Auth, RouterMeta
from core.storage.models import User
from services.api.middleware.auth import get_current_user

logger = logging.getLogger(__name__)

router = APIRouter()
router.dependencies.append(permission_gate("ai_chat.use"))

ROUTER_META = RouterMeta(
    prefix="/api/conversations",
    tags=["conversations"],
    auth=Auth.REQUIRED,
)


class UpdateConversationRequest(BaseModel):
    """PATCH body — rename, archive, and/or attach a case."""

    title: Optional[str] = None
    archived: Optional[bool] = None
    # Present and "" clears the attached case. Omitted leaves it alone.
    case_id: Optional[str] = None


@router.get("/")
@covered(hides=True)
async def list_conversations(
    archived: bool = Query(False, description="Include archived conversations"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    q: Optional[str] = Query(None, description="Match title, case id, or page key"),
    case_id: Optional[str] = Query(None, description="Exact case id"),
    current_user: User = Depends(get_current_user),
):
    """List the current user's conversations, newest activity first."""
    items = conversation_service.list_conversations(
        user_id=current_user.user_id,
        include_archived=archived,
        limit=limit,
        offset=offset,
        q=q,
        case_id=case_id,
    )
    return {"conversations": items}


async def _known_values(conversation_id: str, case_id: Optional[str]) -> List[Any]:
    """What the conversation's answers may name: its run's tool results, and
    the attached case the brief put before the model."""
    key = await asyncio.to_thread(conversation_service.ledger_key, conversation_id)
    calls = call_results(await read_events(run_id_for(key)))
    if case_id and await asyncio.to_thread(readable, case_id):
        calls += await case_values(case_id)
    return calls


@router.get("/{conversation_id}")
@covered(hides=True)
async def get_conversation(
    conversation_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
):
    """Fetch a single conversation with its ordered messages."""
    conv = conversation_service.get_conversation(conversation_id, current_user.user_id)
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    # Stored raw; a hidden reader's reply edge hides it with this run's values.
    if request.scope.get(HIDE_SCOPE_KEY):
        try:
            request.scope[KNOWN_SCOPE_KEY] = await _known_values(
                conversation_id, conv.get("case_id")
            )
        except Exception as exc:  # noqa: BLE001 - unchecked is never sent raw
            logger.error("conversation known values unread: %s", exc)
            raise HTTPException(status_code=500, detail=UNCHECKED) from None
    return conv


@router.patch("/{conversation_id}")
@covered(hides=True)
async def update_conversation(
    conversation_id: str,
    body: UpdateConversationRequest,
    current_user: User = Depends(get_current_user),
):
    """Rename, archive, and/or attach a case. Does not create a conversation."""
    if (
        body.title is None
        and body.archived is None
        and "case_id" not in body.model_fields_set
    ):
        raise HTTPException(status_code=400, detail="Nothing to update")

    result = None
    if body.title is not None:
        result = conversation_service.rename(
            conversation_id, current_user.user_id, body.title
        )
    if body.archived is not None:
        result = conversation_service.set_archived(
            conversation_id, current_user.user_id, body.archived
        )
    if "case_id" in body.model_fields_set:
        # Only a case the person can read is attached: absent and restricted are
        # one answer, so a conversation can't probe for a case (#4358).
        wanted = (body.case_id or "").strip()
        if wanted and not readable(wanted):
            raise HTTPException(status_code=404, detail="Case not found")
        result = conversation_service.set_case_id(
            conversation_id, current_user.user_id, body.case_id or ""
        )
    if result is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return result


@router.delete("/{conversation_id}")
@covered
async def delete_conversation(
    conversation_id: str,
    current_user: User = Depends(get_current_user),
):
    """Hide the conversation and drop its messages. Ledger rows stay."""
    ok = conversation_service.delete(conversation_id, current_user.user_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return {"deleted": True, "id": conversation_id}
