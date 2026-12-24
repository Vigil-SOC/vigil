"""Answer a question asked in a case's Slack thread with Ask Vigil (#7103).

The thread poll (``core/cases/slack_thread.py``) keeps a mention of the bot from
a bound Slack user as a ``slack_ask`` row. :func:`kick`, called after each poll,
starts one background pass that takes those rows one at a time, oldest first:

1. Post "working" in the thread once and keep its ts in the row's ``cursor``
   (``?`` when Slack's answer was unknown, so it is never posted again).
2. Run the console's turn (``core.chat.turn.assemble``) as that person, with the
   case attached, read-only tools, and the thread's earlier questions and
   answers as history. Its ledger run is the thread's.
3. Hide the answer for a person without ``entities.clear``, check again that the
   person and the case still qualify, and edit "working" into the answer (or a
   fixed line). Then delete the row.

A row is held ``FOR UPDATE SKIP LOCKED`` while it is answered, so a second
replica skips it; a restart leaves it to be answered again in the same message.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from types import SimpleNamespace
from typing import Any, NamedTuple, Optional

import httpx
from sqlalchemy import select, text

from core.auth.permissions import builtin_reader, case_restricted, missing_permission
from core.auth.principals import CHAT_PLUGIN_ID, agent_principal_id
from core.auth.tool_principal import Claims, bound_claims
from core.cases import slack_thread
from core.cases.slack_thread import ASK, SLACK, SYSTEM, _call, _outcome
from core.config import is_integration_enabled
from core.storage.connection import get_db_session
from core.storage.models import Case, CaseExternalLink
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

WORKING = "Working on your question… (Vigil checks this thread every 2 minutes)"
# Fixed lines: they name no case and no error.
REFUSED = "Vigil can't answer this question here. Ask in the Vigil console."
RETRY = "Vigil couldn't answer this time. Ask again in a moment."
TITLE = "Ask Vigil"
LINK = "Open in Vigil: "
# The "working" reply's outcome was unknown: the answer goes out as a new reply.
UNKNOWN = "?"
# The thread's most recent turns carried as history.
HISTORY = 6
# Past the turn's own wall budget (chat_layers DEFAULT_BUDGETS, 300 s).
TURN_TIMEOUT = 330
# A held row's transaction is touched this often, so the idle-in-transaction
# timeout never ends it during a slow turn.
PING_EVERY = 60
NOTE = (
    "This question was asked in the case's Slack thread; everyone in that channel "
    "reads the answer. Answer briefly in plain text, from the case."
)

_task: Optional[asyncio.Task] = None


def kick() -> None:
    """Start answering pending questions unless a pass is already running.
    Never waits: one slow model call must not hold the scheduler."""
    global _task
    if _task is None or _task.done():
        _task = asyncio.create_task(_answer_all())


class Pending(NamedTuple):
    link_id: int
    case_id: str
    ref: str  # <channel_id>:<question ts>
    cursor: Optional[str]
    thread: Optional[str]  # the case's <channel_id>:<thread_ts>


class _Claim:
    """One session holding one row locked while it is answered."""

    def __init__(self) -> None:
        self.session = get_db_session()
        self.row: Optional[CaseExternalLink] = None
        # The ping runs beside the turn: one session, one thread at a time.
        self.lock = threading.Lock()

    def take(self, tried: set[int]) -> Optional[Pending]:
        with builtin_reader():
            query = self.session.query(CaseExternalLink).filter(
                CaseExternalLink.system == ASK
            )
            if tried:
                query = query.filter(CaseExternalLink.link_id.notin_(tried))
            row = (
                query.order_by(CaseExternalLink.link_id)
                .with_for_update(skip_locked=True)
                .first()
            )
            if row is None:
                return None
            thread = self.session.execute(
                select(CaseExternalLink.external_ref)
                .where(
                    CaseExternalLink.case_id == row.case_id,
                    CaseExternalLink.system == SYSTEM,
                )
                .order_by(CaseExternalLink.link_id)
                .limit(1)
            ).scalar_one_or_none()
        self.row = row
        return Pending(row.link_id, row.case_id, row.external_ref, row.cursor, thread)

    def keep(self, cursor: str) -> bool:
        """Commit the "working" reply's ts, then take the row again. False when
        another replica took it in between."""
        with self.lock:
            return self._keep(cursor)

    def _keep(self, cursor: str) -> bool:
        link_id = self.row.link_id
        self.row.cursor = cursor
        self.session.commit()
        with builtin_reader():
            self.row = (
                self.session.query(CaseExternalLink)
                .filter(CaseExternalLink.link_id == link_id)
                .with_for_update(skip_locked=True)
                .one_or_none()
            )
        return self.row is not None

    def ping(self) -> None:
        with self.lock:
            self.session.execute(text("SELECT 1"))

    def done(self) -> None:
        with self.lock:
            self.session.delete(self.row)
            self.session.commit()

    def close(self) -> None:
        with self.lock:
            try:
                self.session.rollback()
            finally:
                self.session.close()


async def _answer_all() -> None:
    if not is_integration_enabled("slack"):
        return
    tried: set[int] = set()
    while True:
        claim = _Claim()
        try:
            try:
                pending = await asyncio.to_thread(claim.take, tried)
            except Exception as exc:  # noqa: BLE001 - the database: the next tick
                logger.warning("Slack questions not read: %s", exc)
                return
            if pending is None:
                return
            tried.add(pending.link_id)
            await _answer(claim, pending)
        except Exception as exc:  # noqa: BLE001 - the row stays for the next pass
            logger.warning("Slack question not answered; retried next tick: %s", exc)
        finally:
            await asyncio.to_thread(claim.close)


async def _answer(claim: _Claim, p: Pending) -> None:
    channel, _, question_ts = p.ref.partition(":")
    if not p.thread:  # the case's thread is gone: nowhere to answer
        await asyncio.to_thread(claim.done)
        return
    thread_ts = p.thread.partition(":")[2]
    cursor = p.cursor
    if cursor is None:
        sent = await _call(
            SLACK,
            "slack_send_alert",
            {
                "channel": channel,
                "thread_ts": thread_ts,
                "message": WORKING,
                "title": TITLE,
                "severity": "low",
            },
        )
        outcome, reason = _outcome(SLACK, sent)
        if outcome == "failed":  # nothing went out: the next pass tries again
            logger.warning("Slack 'working' reply not sent: %s", reason)
            return
        cursor = sent["ts"] if outcome == "delivered" and sent.get("ts") else UNKNOWN
        if not await asyncio.to_thread(claim.keep, cursor):
            return

    async def ping() -> None:
        while True:
            await asyncio.sleep(PING_EVERY)
            await asyncio.to_thread(claim.ping)

    pinger = asyncio.create_task(ping())
    try:
        reply = await _reply(p.case_id, channel, thread_ts, question_ts)
    finally:
        pinger.cancel()
    # Kept when nothing went out (Slack refused both): answered again next tick.
    if await _publish(channel, thread_ts, cursor, reply):
        await asyncio.to_thread(claim.done)


async def _publish(channel: str, thread_ts: str, cursor: str, message: str) -> bool:
    """Whether the message may have gone out."""
    if cursor != UNKNOWN:
        data = await _call(
            SLACK,
            "slack_update_message",
            {"channel": channel, "ts": cursor, "message": message},
        )
        # Not edited (the message was deleted, say): posted as a new reply.
        if _outcome(SLACK, data)[0] != "failed":
            return True
        logger.warning("Slack answer not edited in: %s", data.get("error"))
    data = await _call(
        SLACK,
        "slack_send_alert",
        {
            "channel": channel,
            "thread_ts": thread_ts,
            "message": message,
            "title": TITLE,
            "severity": "low",
        },
    )
    if data.get("error"):
        logger.warning("Slack answer not sent: %s", data["error"])
    return _outcome(SLACK, data)[0] != "failed"


def _person(slack_user: Optional[str]) -> Optional[SimpleNamespace]:
    """Who the turn runs as: the account bound to this Slack user."""
    with unit_of_work() as session:
        user = slack_thread.bound(session, slack_user)
        if user is None:
            return None
        return SimpleNamespace(
            user_id=user.user_id,
            username=user.username,
            principal_id=getattr(user, "principal_id", None),
        )


def _bound_users(slack_users: set[str]) -> set[str]:
    with unit_of_work() as session:
        return {u for u in slack_users if slack_thread.bound(session, u) is not None}


def _history(
    replies: list[dict], own: set[str], askers: set[str], before: str
) -> list[tuple[str, str]]:
    """The thread's earlier questions to the bot and the bot's answers."""
    bot_user = slack_thread._bot_user
    asks = slack_thread.mention(bot_user)
    pairs = []
    for r in sorted(replies, key=lambda r: slack_thread._ts(r.get("ts"))):
        if slack_thread._ts(r.get("ts")) >= slack_thread._ts(before):
            break
        said = (r.get("text") or "").strip()
        if r.get("user") in own or r.get("bot_id") in own:
            # Notices and "working" are attachments, with no text. The link
            # line is Vigil's, not the model's: left in, the model repeats it.
            said = "\n".join(
                line for line in said.splitlines() if not line.startswith(LINK)
            ).strip()
            if said:
                pairs.append(("assistant", said))
        elif r.get("user") in askers and asks and asks.search(said):
            pairs.append(("user", slack_thread.question_of(said, bot_user)))
    # Not the questions after the last answer: one still pending (another
    # replica's, say) would merge into this one and be answered twice.
    answered = max((i for i, p in enumerate(pairs) if p[0] == "assistant"), default=-1)
    return pairs[: answered + 1]


async def _reply(case_id: str, channel: str, thread_ts: str, question_ts: str) -> str:
    """The text to publish: the answer, or a fixed line."""
    from core.chat.turn import TurnRefused, assemble, merge_turns

    data = await _call(
        SLACK, "slack_thread_replies", {"channel": channel, "thread_ts": thread_ts}
    )
    own = await slack_thread._bot_ids()
    if data.get("error") or own is None:
        raise RuntimeError(f"thread not read: {data.get('error') or 'auth.test'}")
    replies = data.get("replies") or []
    question = next((r for r in replies if r.get("ts") == question_ts), None)
    if question is None:
        return REFUSED
    user = await asyncio.to_thread(_person, question.get("user"))
    if user is None:
        return REFUSED
    others = {r["user"] for r in replies if r.get("user") and r["user"] not in own}
    askers = await asyncio.to_thread(_bound_users, others)
    turns = merge_turns(_history(replies, own, askers, question_ts))[-HISTORY:]
    while turns and turns[0]["role"] == "assistant":
        turns.pop(0)
    asked = slack_thread.question_of(question.get("text") or "", slack_thread._bot_user)
    if not asked:  # edited down to a bare mention since
        return REFUSED
    turns = merge_turns([*((t["role"], t["content"]) for t in turns), ("user", asked)])

    claims = Claims(
        username=user.username,
        person_id=user.principal_id or user.user_id,
        agent_id=agent_principal_id(CHAT_PLUGIN_ID),
        run_id=None,
        origin="person",
    )
    # Everything read for the turn is read as the person who asked.
    with bound_claims(claims):
        try:
            turn = await assemble(
                user,
                turns,
                _registry(),
                _workflows(),
                case_id=case_id,
                ledger=f"slack:{channel}:{thread_ts}",
                read_only=True,
                note=NOTE,
            )
        except TurnRefused as refused:
            logger.info("Slack question on %s refused: %s", case_id, refused.detail)
            return REFUSED
        from core.cases.case_access import READ

        if turn.access != READ:
            return REFUSED
        answer = await _run(turn.payload)
        if not answer:
            return RETRY
        if turn.hidden_known is not None:
            from core.agents.projections import read_events
            from core.auth.hidden_identities import call_results, hide

            try:
                events = await read_events(turn.payload["run_id"])
                answer = await asyncio.to_thread(
                    hide, answer, [*turn.hidden_known, *call_results(events)]
                )
            except Exception as exc:  # noqa: BLE001 - never the raw answer
                logger.error("Slack answer left unchecked: %s", type(exc).__name__)
                return RETRY
        if not await asyncio.to_thread(
            _still_may, question.get("user"), user.user_id, case_id
        ):
            return REFUSED
    # Slack's control characters, so the answer pings nobody and hides no link.
    answer = answer.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    link = slack_thread.case_link(case_id)
    return f"{answer}\n\n{LINK}{link}" if link else answer


def _still_may(slack_user: Optional[str], user_id: str, case_id: str) -> bool:
    """Just before publishing: the binding stands, the account is active and
    holds its permissions, and the case is readable, open and unrestricted."""
    from core.cases.case_access import READ, case_access

    with unit_of_work() as session:
        user = slack_thread.bound(session, slack_user)
        if user is None or user.user_id != user_id:
            return False
    if any(missing_permission(user_id, p) for p in ("ai_chat.use", "cases.read")):
        return False
    with builtin_reader(), unit_of_work() as session:
        case = session.get(Case, case_id)
        if case is None or case.status == "closed" or case_restricted(case):
            return False
    return case_access(case_id) == READ


def _registry() -> Any:
    # Empty: live_mcp_tools fills it from this process's tool client each turn.
    from core.integrations.mcp.registry import MCPRegistry

    return MCPRegistry()


_service: Any = None


def _workflows() -> Any:
    global _service
    if _service is None:
        from core.workflows.custom_workflow_service import CustomWorkflowService
        from core.workflows.workflows_service import WorkflowsService

        _service = WorkflowsService(custom_workflows=CustomWorkflowService())
    return _service


async def _run(payload: dict) -> Optional[str]:
    """The turn's text from agent-serve, or None on any failure or timeout."""
    from core.agents.projections import agent_route
    from core.chat.turn import agent_headers

    said: list[str] = []

    async def collect() -> bool:
        async with httpx.AsyncClient(timeout=httpx.Timeout(TURN_TIMEOUT)) as client:
            async with client.stream(
                "POST",
                agent_route("/chat/stream"),
                json=payload,
                headers=agent_headers(),
            ) as upstream:
                if upstream.status_code != 200:
                    logger.warning("agent layer refused the Slack turn")
                    return False
                async for line in upstream.aiter_lines():
                    if not line.startswith("data: "):
                        continue
                    try:
                        event = json.loads(line[6:])
                    except ValueError:
                        continue
                    if not isinstance(event, dict):
                        continue
                    # A read-only turn never parks; if it did, it did not answer.
                    if event.get("error") or event.get("type") == "approval_required":
                        logger.warning("Slack turn failed: %s", event.get("error"))
                        return False
                    if event.get("type") == "text":
                        said.append(str(event.get("content") or ""))
        return True

    try:
        if not await asyncio.wait_for(collect(), TURN_TIMEOUT):
            return None
    except Exception as exc:  # noqa: BLE001 - a timeout or a dropped stream
        logger.warning("Slack turn failed: %s", type(exc).__name__)
        return None
    return "".join(said).strip() or None
