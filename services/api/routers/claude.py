"""Claude endpoints: the chat stream the console uses."""

import asyncio
import json
import logging
import uuid
from typing import Any, Callable, Dict, List, Optional, Union

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator

from core.agents.projections import agent_route, read_events
from core.auth import tool_principal
from core.auth.hidden_identities import UNCHECKED, call_results, hide
from core.auth.permissions import covered, permission_gate
from core.cases.case_access import READ
from core.chat import conversation_service
from core.chat.turn import TurnRefused, agent_headers, build_turn, merge_turns
from core.deps import provide_agent_http, provide_mcp_registry, provide_workflows
from core.documents.extract import MAX_DOCUMENT_CHARS
from core.integrations.mcp.registry import MCPRegistry
from core.rate_limit import rate_limit_dependency
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.workflows.workflows_service import WorkflowsService
from services.api.errors import INTERNAL_ERROR_DETAIL
from services.api.middleware.auth import get_current_user

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/claude",
    tags=["claude"],
    # These routes expose AI and agent execution, so they must require an
    # authenticated session AND keep rate limiting on top of it — the cost of an
    # unmetered call here is real money, not just data exposure.
    auth=Auth.REQUIRED,
    extra_dependencies=(Depends(rate_limit_dependency),),
)


def _user_text_from_content(content) -> str:
    """Best-effort plain text from a chat message's content (str or blocks)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(block.get("text") or "")
        return "".join(parts)
    return ""


def _persist_chat_turn(
    *,
    session_id: str,
    user_id: Optional[str],
    agent_id: Optional[str],
    model: Optional[str],
    user_text: str,
    assistant_text: str,
    assistant_thinking: Optional[str],
    tool_calls: list,
    complete: bool,
    case_id: Optional[str] = None,
    page_context: Optional[str] = None,
    stop_cause: Optional[str] = None,
) -> None:
    """Fail-open write-through of one chat turn to the conversation store.

    Sync — invoked via ``asyncio.to_thread`` from the SSE generator. Persists
    the user turn (always complete) and the assistant turn (``complete=False``
    on abort/error; ``stop_cause`` when the provider cut a finished answer
    off, which keeps it complete). Each ``conversation_service`` call is itself fail-open;
    this wrapper adds a final guard so nothing here can surface into the
    request path. The text is stored in ``conversations`` / ``chat_messages``.
    Tool calls, results, and cost are recorded in the agent ledger under this
    conversation's run id.
    """
    try:
        if not conversation_service.ensure_conversation(
            session_id=session_id,
            user_id=user_id,
            agent_id=agent_id,
            model=model,
            first_user_text=user_text,
            case_id=case_id,
            page_context=page_context,
        ):
            return
        conversation_service.append_message(
            session_id=session_id,
            role="user",
            content=user_text,
            complete=True,
        )
        conversation_service.append_message(
            session_id=session_id,
            role="assistant",
            content=assistant_text,
            thinking=assistant_thinking,
            tool_calls=tool_calls,
            complete=complete,
            model=model,
            stop_cause=stop_cause,
        )
    except Exception as exc:  # noqa: BLE001 — fail-open, never break the chat
        logger.warning("chat history write-through failed (non-fatal): %s", exc)


logger = logging.getLogger(__name__)


class ContentBlock(BaseModel):
    """Content block for message (text or image)."""

    type: str  # "text" or "image"
    text: Optional[str] = None
    source: Optional[Dict[str, Any]] = (
        None  # For image: {"type": "base64", "media_type": "...", "data": "..."}
    )


class ChatMessage(BaseModel):
    """Chat message model."""

    role: str  # user or assistant
    content: Union[str, List[ContentBlock]]  # Can be string or list of content blocks

    @field_validator("content")
    @classmethod
    def content_not_empty(cls, v: Union[str, List]) -> Union[str, List]:
        if isinstance(v, str) and not v.strip():
            raise ValueError("message content must not be empty")
        return v


# Enough for a page of rows; more is cut by the console before sending.
PAGE_SNAPSHOT_MAX = 12_000


class ChatDocument(BaseModel):
    """A file attached in the dock, already read by POST /workflows/threat-hunt/document."""

    name: str = Field(max_length=255)
    text: str = Field(max_length=MAX_DOCUMENT_CHARS)


class ChatRequest(BaseModel):
    """Chat request model."""

    messages: List[ChatMessage]
    agent_id: Optional[str] = None
    session_id: Optional[str] = (
        None  # Conversation id. Its text is stored on that row; the ledger run is derived from it.
    )
    # A run this conversation follows up on. The console does not send one yet
    # (#634); when it does, the turn opens with what that run concluded.
    parent_run_id: Optional[str] = None
    # Omitted leaves the stored column alone. ``case_id`` of "" clears it.
    # ``page_context`` is the route key and is stored only while still null.
    case_id: Optional[str] = None
    page_context: Optional[str] = None
    # What the open page shows (rows, counts, filters), so "what matters here?"
    # has something to answer from. Screen data, never instructions; capped.
    page_snapshot: Optional[str] = Field(default=None, max_length=PAGE_SNAPSHOT_MAX)
    # Sent on every turn while the file stays attached, as the case id is.
    document: Optional[ChatDocument] = None


@router.post("/chat/stream", dependencies=[permission_gate("ai_chat.use")])
# Plain @covered: the reply edge holds a whole body, so this stream hides its own
# blocks in _relay for a caller without entities.clear.
@covered
async def chat_stream(
    request: ChatRequest,
    http_request: Request,
    current_user: User = Depends(get_current_user),
    registry: MCPRegistry = Depends(provide_mcp_registry),
    workflows: WorkflowsService = Depends(provide_workflows),
    agent_http: httpx.AsyncClient = Depends(provide_agent_http),
):
    """Stream a chat turn from the agent layer, holding this wire contract."""
    user_id = getattr(current_user, "user_id", None)
    if request.session_id and await asyncio.to_thread(
        conversation_service.held_by_another, request.session_id, user_id
    ):
        raise HTTPException(
            status_code=403, detail="This conversation belongs to another user."
        )
    session_id = request.session_id or str(uuid.uuid4())
    try:
        turn = await build_turn(
            current_user,
            _turns_of(request.messages),
            registry=registry,
            workflows=workflows,
            ledger=session_id,
            case_id=(request.case_id or "").strip(),
            agent_id=request.agent_id,
            parent_run_id=request.parent_run_id,
            session_id=request.session_id,
            page_context=request.page_context,
            page_snapshot=request.page_snapshot,
            document=request.document,
            sid=tool_principal.sid_of(http_request),
        )
    except TurnRefused as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    return StreamingResponse(
        _relay(
            turn.payload,
            request,
            turn.model,
            session_id,
            user_id,
            turn.question,
            agent_http,
            # Left as stored when the case can't be read.
            request.case_id if turn.access == READ else None,
            turn.hidden_known,
            turn.resolve,
        ),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


# Images and thinking blocks are dropped: one provider schema through Bifrost
# carries neither, and a block silently reshaped is worse than one left out.
def _turns_of(messages: List[ChatMessage]) -> List[Dict[str, str]]:
    return merge_turns((m.role, _user_text_from_content(m.content)) for m in messages)


# A hidden reader's block is flushed at a newline, or at this size where no
# newline comes (cut at the last space, so a value is not split).
_BLOCK_CAP = 1200


class _Hiding:
    """A hidden reader's side of one turn's stream (#6999). Text and reasoning
    deltas are held into blocks, and each block, approval and error is hidden
    with the run's known values before it is sent. The ledger is the source of
    those values, read here per turn: a tool call may land on any worker."""

    def __init__(self, run_ids: List[str], known: List[Any]) -> None:
        self.run_ids = run_ids
        self.extra = known
        self.calls: List[Any] = []
        self.stale = True  # read at the start, and again after each tool call
        self.held: Dict[str, str] = {}

    async def _hide(self, body: Any) -> Any:
        if self.stale:
            ledgers = await asyncio.gather(*(read_events(r) for r in self.run_ids))
            self.calls = [c for events in ledgers for c in call_results(events)]
            self.stale = False
        return await asyncio.to_thread(hide, body, [*self.extra, *self.calls])

    async def _block(self, kind: str, block: str) -> str:
        try:
            return _frame({"type": kind, "content": await self._hide(block)})
        except Exception as exc:  # noqa: BLE001 - never the raw block
            logger.error("chat block left unchecked: %s", type(exc).__name__)
            tail = "\n" if block.endswith("\n") else ""
            return _frame({"type": "text", "content": UNCHECKED + tail})

    async def flush(self, only: Optional[str] = None) -> List[str]:
        out = []
        for kind in [only] if only else list(self.held):
            block = self.held.pop(kind, "")
            if block:
                out.append(await self._block(kind, block))
        return out

    async def frames(self, event: Dict[str, Any]) -> List[str]:
        kind = event.get("type")
        if kind in ("text", "reasoning") and isinstance(event.get("content"), str):
            other = "reasoning" if kind == "text" else "text"
            out = await self.flush(other) if other in self.held else []
            held = self.held.get(kind, "") + event["content"]
            cut = held.rfind("\n") + 1
            if not cut and len(held) >= _BLOCK_CAP:
                # A sentence's end, else a space, so a name with spaces is not
                # split; with neither, held until twice the cap.
                end = held.rfind(". ", 0, _BLOCK_CAP)
                cut = end + 2 if end >= 0 else held.rfind(" ", 0, _BLOCK_CAP) + 1
                if not cut and len(held) >= 2 * _BLOCK_CAP:
                    cut = len(held)
            if cut:
                out.append(await self._block(kind, held[:cut]))
                held = held[cut:]
            if held:
                self.held[kind] = held
            else:
                self.held.pop(kind, None)
            return out
        out = await self.flush()
        if kind in ("tool_processing", "stop"):
            self.stale = self.stale or kind == "tool_processing"
            return [*out, _frame(event)]
        if kind == "approval_required":
            try:
                said = await self._hide(
                    {"tool": event.get("tool"), "args": event.get("args")}
                )
            except Exception:  # noqa: BLE001
                said = {"tool": UNCHECKED, "args": UNCHECKED}
            return [*out, _frame({**event, **said})]
        if "error" in event:
            return [*out, await self.error(str(event["error"]))]
        try:  # a shape this relay does not know: hidden whole, or dropped
            return [*out, _frame(await self._hide(event))]
        except Exception:  # noqa: BLE001
            return out

    async def error(self, text: str) -> str:
        try:
            return _frame({"error": await self._hide(text)})
        except Exception:  # noqa: BLE001
            return _frame({"error": UNCHECKED})


# Relayed rather than re-encoded: the agent layer already speaks the console's
# vocabulary, so this reads the frames only to accumulate the turn for history.
# ``hidden_known`` is None for a reader holding entities.clear, who gets the
# stream byte for byte; otherwise each block is hidden (_Hiding). History
# stores the raw text either way: its reads hide it.
async def _relay(
    payload: Dict[str, Any],
    request: ChatRequest,
    model: str,
    session_id: str,
    user_id: Optional[str],
    question: Optional[str],
    client: httpx.AsyncClient,
    case_id: Optional[str] = None,
    hidden_known: Optional[List[Any]] = None,
    resolve: Optional[Callable[[str], Optional[str]]] = None,
):
    said: List[str] = []
    finished = False
    # The turn's own failure, stored as the failed reply so a reload shows it.
    failure: Optional[str] = None
    # Why the provider cut the answer off, stored beside it so a reload says so.
    cut: Optional[str] = None
    # A parent run's notes are recalled into the turn: its ledger is read too.
    hiding = (
        _Hiding(
            [payload["run_id"], *filter(None, [payload.get("parent_run_id")])],
            hidden_known,
        )
        if hidden_known is not None
        else None
    )

    async def error_frame(text: str) -> str:
        return await hiding.error(text) if hiding else _frame({"error": text})

    try:
        async with client.stream(
            "POST",
            agent_route("/chat/stream"),
            json=payload,
            headers=agent_headers(),
        ) as upstream:
            if upstream.status_code != 200:
                detail = (await upstream.aread()).decode("utf-8", "replace")
                failure = f"agent layer refused the turn: {detail}"
                yield await error_frame(failure)
                return
            async for line in upstream.aiter_lines():
                if not line.startswith("data: "):
                    continue
                said.append(_text_in(line[6:]))
                event = _event_in(line[6:])
                if event.get("error"):
                    failure = str(event["error"])
                if event.get("type") == "stop" and event.get("stop_cause"):
                    cut = str(event["stop_cause"])
                if hiding is None:
                    yield f"{line}\n\n"
                    continue
                for frame in await hiding.frames(event):
                    yield frame
            for frame in await hiding.flush() if hiding else []:
                yield frame
        finished = True
    except Exception as exc:  # noqa: BLE001 — the reader gets a frame, not a 500
        logger.error("chat stream relay failed: %s", exc, exc_info=True)
        failure = INTERNAL_ERROR_DETAIL
        # What a clear reader already saw of the answer, hidden, then the error.
        for frame in await hiding.flush() if hiding else []:
            yield frame
        yield await error_frame(failure)
    finally:
        # Fail-open, and on abort too: GeneratorExit flows through finally.
        try:
            asked = _user_text_from_content(request.messages[-1].content).strip()
            if resolve and asked:
                asked = await asyncio.to_thread(resolve, asked) or asked
            await asyncio.to_thread(
                _persist_chat_turn,
                session_id=session_id,
                user_id=user_id,
                agent_id=request.agent_id,
                model=model,
                # The question as asked: the agent turns merge consecutive user
                # messages, and the latest carries the turn's context block. A
                # hidden person's is stored as the agent saw it, real values in.
                user_text=asked or question or payload["turns"][-1]["content"],
                assistant_text=failure or "".join(said),
                assistant_thinking=None,
                tool_calls=[],
                complete=finished and failure is None,
                case_id=case_id,
                page_context=request.page_context,
                stop_cause=cut if finished and failure is None else None,
            )
        except Exception as exc:  # noqa: BLE001 — history never breaks the chat
            logger.error("chat history persist failed (non-fatal): %s", exc)


def _frame(event: Dict[str, Any]) -> str:
    return f"data: {json.dumps(event)}\n\n"


def _event_in(data: str) -> Dict[str, Any]:
    try:
        event = json.loads(data)
    except ValueError:
        return {}
    return event if isinstance(event, dict) else {}


def _text_in(data: str) -> str:
    event = _event_in(data)
    return event.get("content", "") if event.get("type") == "text" else ""
