"""Questions asked of Vigil in a case's Slack thread, answered there (#7103).

The thread poll (core/cases/slack_thread.py) keeps each question from a person
with a bound account as a ``slack_ask`` row in ``case_external_links``:
``external_ref`` is ``<channel>:<question ts>``, ``cursor`` the ts of the
"working" reply once posted. :func:`kick` answers them in the background, one
at a time, oldest first, each held with ``FOR UPDATE SKIP LOCKED`` so two
replicas never answer one twice. The answer is an Ask Vigil turn
(core/chat/turn.py) under that person's account, with no agent, the case
attached, the thread as its history and only tools that read. Just before
publishing every check runs again; a failure publishes one fixed line. A row
is deleted once its answer is out, so a restart answers what was left.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from types import SimpleNamespace
from typing import Any, Optional

import httpx
from sqlalchemy import select
from sqlalchemy import text as sql

from core.auth.hidden_identities import hide_in_shared_channels
from core.auth.permissions import (
    ENTITIES_CLEAR,
    RUN_CONTENT_READ,
    builtin_reader,
    case_restricted,
    missing_permission,
)
from core.cases import slack_thread
from core.config import is_integration_enabled
from core.storage.models import Case, CaseExternalLink
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

ASK = "slack_ask"
TITLE = "Ask Vigil"
WORKING = "Working on your question… (Vigil checks this thread every 2 minutes)"
UNBOUND = (
    "Your Slack account isn't linked to a Vigil account, so Vigil can't answer "
    "you here. A Vigil admin can link it."
)
# Fixed lines: no case content and no reason, whatever went wrong.
REFUSED = "Vigil can't answer this question here."
RETRY = "Vigil couldn't answer this question. Ask again in a few minutes."
# ``cursor`` when the "working" reply may or may not have gone out: never posted
# again, and the answer goes out as a new reply.
UNSURE = "?"
# Earlier questions and answers in the thread a turn sees.
HISTORY = 6
# Just past a chat turn's own wall budget (DEFAULT_BUDGETS), which normally ends
# it first. The answer's lock is held in a transaction left idle meanwhile, so
# that transaction's idle limit is raised past it.
TURN_SECONDS = 330

_running: Optional[asyncio.Task] = None
_services: Optional[tuple[Any, Any]] = None


def kick() -> None:
    """Answer the pending questions in the background, unless that is under way."""
    global _running
    if _running is None or _running.done():
        _running = asyncio.create_task(_drain())


async def _drain() -> None:
    try:
        while is_integration_enabled("slack") and await _answer_next():
            pass
    except Exception:  # noqa: BLE001 - the next tick tries again
        logger.exception("Slack questions not answered; retried next tick")


async def post(channel: str, thread_ts: str, text: str) -> dict:
    """A reply in the thread, its outcome kept for the bell."""
    data = await slack_thread._call(
        slack_thread.SLACK,
        "slack_send_alert",
        {
            "channel": channel,
            "thread_ts": thread_ts,
            "message": text,
            "title": TITLE,
            "severity": "low",
        },
    )
    await slack_thread._note(slack_thread.SLACK, data, "a reply in a case thread")
    return data


def _claim(session, link_id: Optional[int] = None):
    """The oldest question no other replica holds (or ``link_id``), locked, with
    its case's thread ref."""
    query = select(CaseExternalLink).where(CaseExternalLink.system == ASK)
    if link_id is not None:
        query = query.where(CaseExternalLink.link_id == link_id)
    row = session.execute(
        query.order_by(CaseExternalLink.link_id)
        .limit(1)
        .with_for_update(skip_locked=True)
    ).scalar()
    if row is None:
        return None, None
    thread = session.execute(
        select(CaseExternalLink.external_ref)
        .where(
            CaseExternalLink.case_id == row.case_id,
            CaseExternalLink.system == slack_thread.SYSTEM,
        )
        .order_by(CaseExternalLink.link_id)
        .limit(1)
    ).scalar()
    return row, thread


async def _answer_next() -> bool:
    """Answer one question; False when none is left to take."""
    with unit_of_work() as session:
        row, thread = _claim(session)
        if row is None:
            return False
        if thread is None:  # the case's thread is gone: nowhere to answer
            session.delete(row)
            return True
        link_id = row.link_id
        if row.cursor is None:
            channel, _, thread_ts = thread.partition(":")
            sent = await post(channel, thread_ts, WORKING)
            ts = sent.get("ts") if sent.get("success") else None
            row.cursor = str(ts) if ts else UNSURE
    # Committed: a restart from here edits the same "working" reply. The lock is
    # held again for the turn; the answer reads as the asker, not as Vigil.
    with unit_of_work() as session:
        row, thread = _claim(session, link_id)
        if row is None:  # answered, or taken by another replica in between
            return True
        if thread is None:
            session.delete(row)
            return True
        session.execute(
            sql("SELECT set_config('idle_in_transaction_session_timeout', :ms, true)"),
            {"ms": str((TURN_SECONDS + 120) * 1000)},
        )
        channel, _, thread_ts = thread.partition(":")
        try:
            text = await _answer(row.case_id, row.external_ref, thread_ts)
        # A question that fails every time must not hold the ones behind it.
        except Exception:  # noqa: BLE001
            logger.exception("Slack question %s not answered", link_id)
            text = RETRY
        sent = "failed"  # no working reply to edit
        if row.cursor != UNSURE:
            data = await slack_thread._call(
                slack_thread.SLACK,
                "slack_update_message",
                {"channel": channel, "ts": row.cursor, "message": text},
            )
            sent = await slack_thread._note(
                slack_thread.SLACK, data, "a reply in a case thread"
            )
        # Only an edit that surely failed: one that may have landed is not doubled.
        if sent == "failed":
            sent = slack_thread._outcome(
                slack_thread.SLACK, await post(channel, thread_ts, text)
            )[0]
        if sent != "delivered":
            logger.warning("Answer to Slack question %s: %s", link_id, sent)
        session.delete(row)
    return True


def _asker(slack_user: Optional[str], case_id: str):
    """The bound account, when it may still be answered about this case: active,
    holding the permissions, and the case readable, open and unrestricted. None
    otherwise."""
    from core.cases.case_access import READ, case_access
    from core.integrations.mcp.surface import acting_as

    with unit_of_work() as session:
        user = slack_thread.bound_user(session, slack_user)
        if user is None:
            return None
        for permission in ("ai_chat.use", "cases.read"):
            if missing_permission(user.user_id, permission, session) is not None:
                return None
        with builtin_reader():
            case = session.get(Case, case_id)
            if case is None or case.status == "closed" or case_restricted(case):
                return None
        asker = SimpleNamespace(
            user_id=user.user_id,
            username=user.username,
            principal_id=user.principal_id,
            hidden=missing_permission(user.user_id, ENTITIES_CLEAR, session)
            is not None,
        )
    with acting_as(asker.username):
        return asker if case_access(case_id) == READ else None


def _turns(replies: list[dict], question: dict, own: set[str]) -> list[tuple]:
    """The thread before ``question`` as turns: the bot's replies are its own,
    earlier questions to it from bound people are the user's. The most recent."""
    mention = re.compile(rf"<@{re.escape(slack_thread.bot_user or '')}(\|[^>]*)?>")
    before = sorted(
        (
            r
            for r in replies
            if slack_thread._ts(r.get("ts")) < slack_thread._ts(question["ts"])
        ),
        key=lambda r: slack_thread._ts(r.get("ts")),
    )
    people = {r.get("user") for r in before if slack_thread.mentions_bot(r.get("text"))}
    with unit_of_work() as session:
        bound = {u for u in people if slack_thread.bound_user(session, u) is not None}
    said = []
    for r in before:
        text = (r.get("text") or "").strip()
        if r.get("user") in own or r.get("bot_id") in own:
            said.append(("assistant", text))
        elif r.get("user") in bound and slack_thread.mentions_bot(text):
            said.append(("user", mention.sub("", text)))
    said = [s for s in said if s[1].strip()][-HISTORY:]
    while said and said[0][0] == "assistant":  # a conversation opens on a question
        said.pop(0)
    return [*said, ("user", mention.sub("", question.get("text") or ""))]


async def _answer(case_id: str, ref: str, thread_ts: str) -> str:
    """The text to publish for the question at ``ref``: an answer, or a fixed line."""
    channel, _, question_ts = ref.partition(":")
    own = await slack_thread.bot_ids()
    data = await slack_thread._call(
        slack_thread.SLACK,
        "slack_thread_replies",
        {"channel": channel, "thread_ts": thread_ts},
    )
    if own is None or data.get("error"):
        logger.warning("Slack question %s: thread not read: %s", ref, data.get("error"))
        return RETRY
    replies = data.get("replies") or []
    question = next((r for r in replies if str(r.get("ts")) == question_ts), None)
    if question is None:  # deleted since it was asked
        return REFUSED
    asker = await asyncio.to_thread(_asker, question.get("user"), case_id)
    if asker is None:
        return REFUSED
    from core.llm.chat_layers import run_id_for

    turns = await asyncio.to_thread(_turns, replies, question, own)
    if not turns[-1][1].strip():  # the mention alone asks nothing
        return RETRY
    # One ledger run per thread, never the person's console conversation.
    ledger = f"slack:{channel}:{thread_ts}"
    answer = await _turn(asker, case_id, ledger, turns)
    if answer in (REFUSED, RETRY):
        return answer
    # Again, after the model's time: the case or the person may have changed.
    later = await asyncio.to_thread(_asker, question.get("user"), case_id)
    if later is None or later.user_id != asker.user_id:
        return REFUSED
    if later.hidden and not asker.hidden:
        try:
            answer = await _hidden(answer, asker, case_id, run_id_for(ledger))
        except Exception:  # noqa: BLE001 - never the raw answer
            return RETRY
    # Slack's control characters, so the model's text pings nobody (<!channel>, <@U…>).
    answer = answer.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    link = slack_thread.case_link(case_id)
    return f"{answer}\n\nOpen in Vigil: {link}" if link else answer


def _services_once() -> tuple[Any, Any]:
    global _services
    if _services is None:
        from core.integrations.mcp.registry import MCPRegistry
        from core.workflows.custom_workflow_service import CustomWorkflowService
        from core.workflows.workflows_service import WorkflowsService

        _services = (
            MCPRegistry(),
            WorkflowsService(custom_workflows=CustomWorkflowService()),
        )
    return _services


async def _turn(asker, case_id: str, ledger: str, said: list[tuple]) -> str:
    """One read-only Ask Vigil turn by ``asker``, collected whole and hidden once
    for a person without entities.clear, or while identities are hidden in shared
    channels."""
    from core.agents.projections import agent_route
    from core.chat.turn import TurnRefused, agent_headers, build_turn, merge_turns
    from core.integrations.mcp.surface import acting_as

    registry, workflows = _services_once()
    try:
        with acting_as(asker.username):
            turn = await build_turn(
                asker,
                merge_turns(said),
                registry=registry,
                workflows=workflows,
                ledger=ledger,
                case_id=case_id,
                read_only=True,
            )
        headers = agent_headers()
    except TurnRefused as exc:
        logger.warning("Slack question on %s refused: %s", case_id, exc.status)
        return REFUSED if exc.status in (400, 403, 409) else RETRY

    async def collect() -> Optional[str]:
        said: list[str] = []
        async with httpx.AsyncClient(timeout=None) as client:
            async with client.stream(
                "POST", agent_route("/chat/stream"), json=turn.payload, headers=headers
            ) as upstream:
                if upstream.status_code != 200:
                    return None
                async for line in upstream.aiter_lines():
                    if not line.startswith("data: "):
                        continue
                    try:
                        event = json.loads(line[6:])
                    except ValueError:
                        continue
                    if not isinstance(event, dict) or event.get("error"):
                        return None
                    if event.get("type") == "text":
                        said.append(str(event.get("content") or ""))
        return "".join(said).strip() or None

    try:
        answer = await asyncio.wait_for(collect(), TURN_SECONDS)
    except Exception as exc:  # noqa: BLE001 - a timeout or a lost agent layer
        logger.warning(
            "Slack question on %s: turn failed: %s", case_id, type(exc).__name__
        )
        return RETRY
    if answer is None:
        return RETRY
    try:
        # An asker who sees identities still posts into a shared thread: hidden
        # as well while the install setting is on (#7122).
        if turn.hidden_known is None and not await asyncio.to_thread(
            hide_in_shared_channels
        ):
            return answer
        return await _hidden(
            answer, asker, case_id, turn.payload["run_id"], turn.hidden_known
        )
    except Exception:  # noqa: BLE001 - never the raw answer
        logger.exception("Slack answer on %s not hidden", case_id)
        return RETRY


async def _hidden(
    answer: str, asker, case_id: str, run_id: str, known: Optional[list] = None
) -> str:
    """``answer`` with identities hidden, once and whole, over the case (``known``
    when the turn read it) and the run's tool results."""
    from core.agents.projections import read_events
    from core.auth.hidden_identities import call_results, hide
    from core.cases.case_brief import case_values
    from core.integrations.mcp.surface import acting_as

    if known is None:
        run_content = all(
            missing_permission(asker.user_id, p) is None for p in RUN_CONTENT_READ
        )
        with acting_as(asker.username):
            known = await case_values(case_id, run_content)
    known = [*known, *call_results(await read_events(run_id))]
    return await asyncio.to_thread(hide, answer, known)
