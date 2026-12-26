"""A case's notices in Slack and Teams, and its Slack thread read back (#6224).

The daemon's notices (approval required, run paused, agent stuck) go through
the integrations' MCP tools. On Slack the first notice of a case opens a thread
in ``default_channel`` and is kept as the case's ``slack`` row in
``case_external_links`` (``<channel_id>:<thread_ts>``); later notices reply in
it. Teams gets one card per notice. Every two minutes :func:`poll` reads the
thread of each open, unrestricted case and turns new replies, other than the
bot's own, into case comments marked ``source='slack'``; ``cursor`` is the ts
of the last reply read. A reply that mentions the bot is a question
(core/cases/slack_ask.py): from a person whose Slack user ID is bound to an
active account it is kept as a ``slack_ask`` row in the same transaction;
anyone else gets one fixed reply.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, NamedTuple, Optional
from urllib.parse import quote

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError

from core.auth.hidden_identities import UNCHECKED, hide_shared
from core.auth.permissions import builtin_reader, case_restricted
from core.config import get_settings, is_integration_enabled
from core.storage.models import Case, CaseExternalLink, SystemConfig
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

SYSTEM = "slack"
SLACK = "slack"
TEAMS = "microsoft-teams"
CHATS = {SLACK: "Slack", TEAMS: "Microsoft Teams"}
INTEGRATIONS_SCREEN = "/settings?section=integrations"
# A reason never carries a webhook address or a bot token.
_SECRET = re.compile(r"https?://\S+|xox[a-z]-[\w-]+", re.I)
# A comment's author is String(100).
_NAME_MAX = 100
# Slack errors that wait for the next tick, logged once per process.
_WAIT = ("ratelimited", "missing_scope")
_logged: set[str] = set()
# The bot's own user and bot IDs, from auth.test: its posts are not replies.
_self_ids: Optional[set[str]] = None
# The bot's user ID alone: a reply holding <@it> asks Vigil a question.
bot_user: Optional[str] = None
# The link a rate limit stopped at: the next tick starts there, so later
# threads are not starved by the ones before them.
_resume_at = 0
# One thread per case: a second notice waits for the first to keep its thread.
_posting = asyncio.Lock()


def _once(key: str, message: str, *args) -> None:
    if key not in _logged:
        _logged.add(key)
        logger.warning(message, *args)


def tool_json(result: Any) -> dict:
    """A tool call's JSON payload; a failed call's text as ``error``."""
    text = next(
        (c.get("text") for c in (result or {}).get("content") or [] if c.get("text")),
        "",
    )
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        data = {"error": text or "no result"} if (result or {}).get("error") else {}
    elif (result or {}).get("error") and not data.get("error"):
        data["error"] = text
    return data


async def _call(server: str, tool: str, args: dict) -> dict:
    from core.integrations.mcp.client import process_mcp_client

    client = process_mcp_client()
    if client is None:
        return {
            "error": "Vigil has no tool client in this process",
            "observed": "unavailable",
        }
    # Short: the scheduler waits for the poll before any other task.
    result = await client.call_tool(server, tool, args, timeout=20)
    data = tool_json(result)
    if (result or {}).get("observed"):
        data["observed"] = result["observed"]
    return data


# --- Delivery record ---------------------------------------------------------
# One ``system_config`` row per chat type holds the outcome of its latest case
# message while that was not a delivery; the console's bell reads it.


def _key(chat: str) -> str:
    return f"chat.delivery.{chat}"


def _outcome(server: str, data: dict) -> tuple[str, Optional[str]]:
    """``(delivered | failed | unknown, reason)`` of a send tool's answer."""
    if data.get("success") is True:
        return "delivered", None
    error = data.get("error")
    reason = error if isinstance(error, str) and error else None
    if data.get("observed") == "unavailable":
        try:
            from core.integrations.mcp.client import process_mcp_client

            off = not process_mcp_client().mcp_service.is_server_enabled(server)
        except Exception:  # noqa: BLE001
            off = False
        return "failed", (
            "the tool server is switched off"
            if off
            else f"the tool server could not be reached or started ({reason or 'no reason given'})"
        )
    if data.get("observed") == "timeout":
        return "unknown", "no answer came back in time"
    # A tool that did not say, an unreadable answer or a call cut off midway:
    # the message may have gone out.
    delivery = data.get("delivery")
    if delivery == "failed":
        return "failed", reason or "no reason given"
    return "unknown", reason or "no readable answer came back"


async def _note(chat: str, data: dict, destination: Optional[str] = None) -> str:
    """Keep the latest outcome, or end the warning on a delivery. Never raises.
    Returns the outcome."""
    outcome, reason = _outcome(chat, data)
    try:
        await asyncio.to_thread(record, chat, outcome, reason, destination)
    except Exception:  # noqa: BLE001 - the investigation carries on
        logger.warning("Could not record the %s delivery", chat, exc_info=True)
    return outcome


def record(
    chat: str, outcome: str, reason: Optional[str], destination: Optional[str]
) -> None:
    with unit_of_work() as session:
        if outcome == "delivered":
            session.execute(delete(SystemConfig).where(SystemConfig.key == _key(chat)))
            return
        value = {
            "outcome": outcome,
            "reason": _SECRET.sub("[removed]", reason or "")[:200],
            "at": utcnow().isoformat(),
            "destination": destination,
        }
        session.execute(
            insert(SystemConfig)
            .values(
                key=_key(chat),
                value=value,
                description=f"{CHATS[chat]}: latest case message not delivered",
                config_type="chat",
            )
            .on_conflict_do_update(index_elements=["key"], set_={"value": value})
        )


def forget(chat: str) -> None:
    """End a chat type's warning: it was switched off or its settings changed."""
    with unit_of_work() as session:
        session.execute(delete(SystemConfig).where(SystemConfig.key == _key(chat)))


def not_delivered(user) -> list[dict[str, str]]:
    """The bell's warnings, one per chat type whose latest case message was not
    delivered, for whoever may change integrations."""
    from core.auth.permissions import missing_permission

    if missing_permission(user.user_id, "integrations.write") is not None:
        return []
    out = []
    with unit_of_work() as session:
        for chat, name in CHATS.items():
            row = session.get(SystemConfig, _key(chat))
            if row is None or not is_integration_enabled(chat):
                continue
            v = row.value or {}
            when = (
                f"{v['at'][:16].replace('T', ' ')} UTC"
                if v.get("at")
                else "an unknown time"
            )
            where = f" Destination: {v['destination']}." if v.get("destination") else ""
            if v.get("outcome") == "failed":
                what = f"The latest case message to {name} failed at {when}: {v.get('reason')}."
            else:
                what = (
                    f"Delivery of the latest case message to {name} could not be confirmed "
                    f"at {when}: {v.get('reason')}. It may have arrived."
                )
            out.append(
                {
                    "message": f"{what}{where} Vigil does not send it again. This warning "
                    f"ends when the next case message to {name} is delivered, so it can "
                    "stay for a while after the problem is fixed.",
                    "link": INTEGRATIONS_SCREEN,
                }
            )
    return out


def register() -> None:
    from core.platform import notices

    notices.CONDITIONS.append(not_delivered)


# --- Notices ---------------------------------------------------------------


class Notice(NamedTuple):
    case_id: Optional[str]
    text: str
    link: Optional[str]
    thread: Optional[str]  # the case's ``<channel_id>:<thread_ts>``


def read_notice(
    inv_id: Optional[str],
    message: str,
    case_id: Optional[str] = None,
    run_id: Optional[str] = None,
    with_title: bool = True,
) -> Notice:
    """The case of ``inv_id`` (or of ``case_id`` when there is no investigation),
    its thread, and the text every chat gets. ``with_title=False`` names the
    case by id alone (#7018)."""
    from core.agents.projections import run_id_for
    from core.response.approval_service import ActionStatus
    from core.storage.models import ApprovalAction, Investigation

    with builtin_reader(), unit_of_work() as session:
        if inv_id:
            inv = (
                session.query(Investigation).filter_by(investigation_id=inv_id).first()
            )
            held = inv.case_id if inv and inv.case_id else None
            run_key = run_id_for(inv_id)
        else:
            held = case_id
            run_key = run_id
        case = session.get(Case, held) if held else None
        act = (
            session.execute(
                select(ApprovalAction.title)
                .where(
                    ApprovalAction.workflow_run_id == run_key,
                    ApprovalAction.status == ActionStatus.PENDING.value,
                )
                .order_by(ApprovalAction.created_at)
                .limit(1)
            ).scalar_one_or_none()
            if run_key
            else None
        )
        thread = (
            session.execute(
                select(CaseExternalLink.external_ref)
                .where(
                    CaseExternalLink.case_id == case.case_id,
                    CaseExternalLink.system == SYSTEM,
                )
                .order_by(CaseExternalLink.link_id)
                .limit(1)
            ).scalar_one_or_none()
            if case
            else None
        )
        if case:
            named = f"{case.title} ({case.case_id})" if with_title else case.case_id
            lines = [f"Case: {named}", f"Status: {case.status}"]
        elif inv_id:
            lines = [f"Investigation {inv_id} has no case."]
        elif run_id:
            lines = [f"Run {run_id} has no case."]
        else:
            lines = ["This run has no case."]
        case_id = case.case_id if case else None
    if act:
        lines.append(f"Waiting for approval: {act}")
    lines.append(message)
    link = case_link(case_id)
    if link:
        lines.append(f"Open in Vigil: {link}")
    elif case_id:
        lines.append("No link: VIGIL_FRONTEND_URL is not set.")
    return Notice(case_id, "\n".join(lines), link, thread)


def case_link(case_id: Optional[str]) -> Optional[str]:
    """The case's page in the console, or None without VIGIL_FRONTEND_URL."""
    base = get_settings().vigil_frontend_url.strip().rstrip("/")
    return f"{base}/cases?case={quote(case_id, safe='')}" if base and case_id else None


def _add_thread(case_id: str, ref: str) -> None:
    try:
        with unit_of_work() as session:
            session.add(
                CaseExternalLink(case_id=case_id, system=SYSTEM, external_ref=ref)
            )
    except IntegrityError:  # already kept
        pass


def move_threads(session, source_id: str, target_id: str) -> list[str]:
    """In a merge's transaction: the source's Slack threads follow the target.
    Returns the refs the source had."""
    return move_links(session, source_id, target_id, SYSTEM)


def move_links(
    session,
    source_id: str,
    target_id: str,
    system: str,
    cursor_of: Optional[Callable[[Optional[str]], Optional[str]]] = None,
) -> list[str]:
    """In a merge's transaction: the source's ``system`` links follow the target.
    Returns the refs the source had. A ref the target already holds is dropped;
    the others are re-inserted in order, with ``cursor_of(cursor)`` as the cursor
    when given, so they sort after the target's own and ``read_notice`` still
    picks the target's own thread first."""
    rows = (
        session.query(CaseExternalLink)
        .filter_by(case_id=source_id, system=system)
        .order_by(CaseExternalLink.link_id)
        .all()
    )
    held = set(
        session.execute(
            select(CaseExternalLink.external_ref).where(
                CaseExternalLink.case_id == target_id, CaseExternalLink.system == system
            )
        ).scalars()
    )
    for row in rows:
        session.delete(row)
    session.flush()
    for row in rows:
        if row.external_ref not in held:
            held.add(row.external_ref)
            session.add(
                CaseExternalLink(
                    case_id=target_id,
                    system=system,
                    external_ref=row.external_ref,
                    cursor=cursor_of(row.cursor) if cursor_of else row.cursor,
                )
            )
            session.flush()  # one id at a time: the order is kept
    return [row.external_ref for row in rows]


def _restricted(case_id: str) -> bool:
    with builtin_reader(), unit_of_work() as session:
        case = session.get(Case, case_id)
        return case is None or case_restricted(case)


async def announce_merge(refs: list[str], target_id: str) -> None:
    """After a merge commits: one message in each thread the merged-away case
    had, saying it was merged and where. Nothing for a restricted target. A
    failed post is only kept for the bell; it never reaches the merge."""
    try:
        if (
            not refs
            or get_settings().daemon_slack_enabled is not True
            or not is_integration_enabled("slack")
            or await asyncio.to_thread(_restricted, target_id)
        ):
            return
        link = case_link(target_id)
        text = f"This case was merged into {target_id}." + (
            f" Open in Vigil: {link}" if link else ""
        )
        async with _posting:
            for ref in refs:
                channel, _, thread_ts = ref.partition(":")
                data = await _call(
                    SLACK,
                    "slack_send_alert",
                    {
                        "channel": channel,
                        "thread_ts": thread_ts,
                        "message": text,
                        "title": "Case merged",
                        "severity": "low",
                    },
                )
                if data.get("error"):
                    logger.warning("Slack merge notice not sent: %s", data["error"])
                await _note(SLACK, data, "a reply in the merged case's thread")
    except Exception:  # noqa: BLE001 - the merge stands
        logger.warning("Slack merge notice for %s failed", target_id, exc_info=True)


async def send(
    inv_id: Optional[str],
    title: str,
    message: str,
    *,
    slack: bool,
    teams: bool,
    case_id: Optional[str] = None,
    run_id: Optional[str] = None,
    with_title: bool = True,
) -> list[str]:
    """Post one notice to each chat asked for. The caller has checked the
    switches and that the case is not restricted. Returns each chat's outcome."""
    sends = []
    if slack:
        sends.append(_send_slack(inv_id, title, message, case_id, run_id, with_title))
    if teams:
        sends.append(_send_teams(inv_id, title, message, case_id, run_id, with_title))
    return list(await asyncio.gather(*sends))


async def _shared(chat: str, title: str, notice: Notice) -> Optional[tuple[str, str]]:
    """``(title, text)`` as the chat gets them, identities hidden while the setting
    is on; None when that can't be checked. The link stays out of the hiding: a
    private-IP frontend URL would be rewritten."""
    tail = f"\nOpen in Vigil: {notice.link}" if notice.link else ""
    body = notice.text.removesuffix(tail)
    try:
        out = await asyncio.to_thread(
            hide_shared, {"title": title, "message": body}, notice.case_id
        )
    except Exception:  # noqa: BLE001 - no values in the log
        logger.warning("%s notice not sent: hiding failed", CHATS[chat])
        return None
    return out["title"], out["message"] + tail


# What a notice that can't be checked reads as: `_note` records it for the bell.
UNSENT = {"error": UNCHECKED, "delivery": "failed"}


async def _send_slack(
    inv_id: Optional[str],
    title: str,
    message: str,
    case_id: Optional[str] = None,
    run_id: Optional[str] = None,
    with_title: bool = True,
) -> str:
    async with _posting:
        notice = await asyncio.to_thread(
            read_notice, inv_id, message, case_id, run_id, with_title
        )
        shared = await _shared(SLACK, title, notice)
        if shared is None:
            return await _note(SLACK, UNSENT)
        title, text = shared
        args: dict[str, Any] = {"message": text, "title": title}
        if notice.thread:
            args["channel"], args["thread_ts"] = notice.thread.split(":", 1)
        destination = (
            f"a reply in the case thread in channel {args['channel']}"
            if notice.thread
            else "the default channel"
        )
        data = await _call(SLACK, "slack_send_alert", {**args, "severity": "high"})
        who = inv_id or run_id or case_id
        if data.get("error"):
            logger.warning("Slack notice for %s not sent: %s", who, data["error"])
        outcome = await _note(SLACK, data, destination)
        if notice.case_id and not notice.thread and data.get("ts"):
            ref = f"{data.get('channel')}:{data['ts']}"
            await asyncio.to_thread(_add_thread, notice.case_id, ref)
        return outcome


async def _send_teams(
    inv_id: Optional[str],
    title: str,
    message: str,
    case_id: Optional[str] = None,
    run_id: Optional[str] = None,
    with_title: bool = True,
) -> str:
    notice = await asyncio.to_thread(
        read_notice, inv_id, message, case_id, run_id, with_title
    )
    shared = await _shared(TEAMS, title, notice)
    if shared is None:
        return await _note(TEAMS, UNSENT)
    args = {"title": shared[0], "message": shared[1], "severity": "high"}
    if notice.link:
        args["link"] = notice.link
    data = await _call(TEAMS, "teams_send_alert", args)
    if data.get("error"):
        logger.warning(
            "Teams notice for %s not sent: %s",
            inv_id or run_id or case_id,
            data["error"],
        )
    return await _note(TEAMS, data)


# --- Read-back -------------------------------------------------------------


def _ts(value: Any) -> Decimal:
    try:
        return Decimal(str(value))
    except (InvalidOperation, ValueError):
        return Decimal(-1)


def _open_links() -> list[tuple[int, str, Optional[str]]]:
    """(link_id, external_ref, cursor) of each Slack thread whose case is open
    and not restricted."""
    with builtin_reader(), unit_of_work() as session:
        rows = session.execute(
            select(CaseExternalLink, Case)
            .join(Case, Case.case_id == CaseExternalLink.case_id)
            .where(CaseExternalLink.system == SYSTEM, Case.status != "closed")
            .order_by(CaseExternalLink.link_id)
        ).all()
        return [
            (link.link_id, link.external_ref, link.cursor)
            for link, case in rows
            if not case_restricted(case)
        ]


async def bot_ids() -> Optional[set[str]]:
    global _self_ids, bot_user
    if _self_ids is None:
        data = await _call(SLACK, "slack_auth_test", {})
        if data.get("error"):
            _once("auth", "Slack read-back waits: auth.test failed: %s", data["error"])
            return None
        bot_user = data.get("user_id") or None
        _self_ids = {i for i in (data.get("user_id"), data.get("bot_id")) if i}
    return _self_ids


def mentions_bot(text: Optional[str]) -> bool:
    return bool(bot_user) and f"<@{bot_user}" in (text or "")


async def poll() -> int:
    """Read each open case's thread once; returns how many comments were written."""
    if not is_integration_enabled("slack"):
        return 0
    links = await asyncio.to_thread(_open_links)
    if not links:
        return 0
    own = await bot_ids()
    if own is None:
        return 0
    global _resume_at
    links.sort(key=lambda link: link[0] < _resume_at)  # stable: from the stop on
    _resume_at = 0
    written = 0
    for link_id, ref, cursor in links:
        channel, _, thread_ts = ref.partition(":")
        args = {"channel": channel, "thread_ts": thread_ts}
        if cursor:
            args["oldest"] = cursor
        # Outside any transaction: a slow Slack holds no row.
        data = await _call(SLACK, "slack_thread_replies", args)
        error = data.get("error")
        if error in _WAIT:
            _once(error, "Slack read-back skips to the next tick: %s", error)
            _resume_at = link_id
            return written
        if error:
            logger.warning(
                "Slack read-back of link %s failed; retried next tick: %s",
                link_id,
                error,
            )
            continue
        replies = [
            r
            for r in data.get("replies") or []
            # Not the bot's own posts, nor another integration's (no user).
            if r.get("user") and r.get("user") not in own and r.get("bot_id") not in own
        ]
        try:
            done, unbound = await asyncio.to_thread(
                _apply, link_id, replies, data.get("replies") or []
            )
            written += done
        # One thread's failure is not the tick's.
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Slack read-back of link %s failed; retried next tick: %s",
                link_id,
                exc,
            )
            continue
        # After the commit, so a retried tick does not answer twice.
        from core.cases.slack_ask import UNBOUND, post

        for _ in unbound:
            await post(channel, thread_ts, UNBOUND)
    return written


def bound_user(session, slack_user: Optional[str]):
    """The active account an admin bound to this Slack user (#7102), or None."""
    from core.storage.models import User

    if not slack_user:
        return None
    return session.execute(
        select(User).where(User.slack_user_id == slack_user, User.is_active.is_(True))
    ).scalar()


def _author(session, reply: dict) -> str:
    from core.storage.models import User

    # An account an admin bound to this Slack user wins (#7102).
    user = bound_user(session, reply.get("user"))
    if user is not None:
        return user.username[:_NAME_MAX]
    email = (reply.get("email") or "").strip()
    if email:
        username = session.execute(
            select(User.username).where(
                func.lower(User.email) == email.lower(), User.is_active.is_(True)
            )
        ).scalar()
        if username:
            return username[:_NAME_MAX]
    name = reply.get("name") or "unknown"
    return f"{name} ({reply.get('user')})"[:_NAME_MAX]


def _apply(
    link_id: int, replies: list[dict], seen: list[dict]
) -> tuple[int, list[str]]:
    """Write the new replies, their questions and the cursor in one transaction.
    Returns how many comments were written and the ts of each question from
    someone with no bound account, to be answered after the commit."""
    from core.cases.case_collaboration_service import CaseCollaborationService
    from core.cases.slack_ask import ASK
    from core.platform.notices import send_notices

    notices: list[int] = []
    unbound: list[str] = []
    written = 0
    with builtin_reader(), unit_of_work() as session:
        # Another replica reading the same thread skips it this tick.
        link = (
            session.query(CaseExternalLink)
            .filter(CaseExternalLink.link_id == link_id)
            .with_for_update(skip_locked=True)
            .one_or_none()
        )
        if link is None:
            return 0, []
        case = session.get(Case, link.case_id)
        if case is None or case.status == "closed" or case_restricted(case):
            return 0, []
        from core.storage.service import OPEN, in_database

        # The comment's gate takes the Postgres case whatever the demo toggle.
        in_database(session)
        last = _ts(link.cursor)
        # A case with several threads (after a merge) names the one a reply is in.
        many = (
            session.scalar(
                select(func.count()).where(
                    CaseExternalLink.case_id == link.case_id,
                    CaseExternalLink.system == SYSTEM,
                )
            )
            > 1
        )
        for reply in sorted(replies, key=lambda r: _ts(r.get("ts"))):
            if _ts(reply.get("ts")) <= last or not (reply.get("text") or "").strip():
                continue
            comment = CaseCollaborationService().add_comment(
                case_id=link.case_id,
                author=_author(session, reply),
                content=(
                    f"[Slack thread {link.external_ref}] {reply['text']}"
                    if many
                    else reply["text"]
                ),
                session=session,
                notice_ids=notices,
                source=SYSTEM,
                write=OPEN,  # a readback: lands marked on a closed case (#6967)
            )
            if comment is None:
                raise RuntimeError(
                    f"reply {reply.get('ts')} on {link.case_id} not written"
                )
            written += 1
            if mentions_bot(reply["text"]):
                if bound_user(session, reply.get("user")) is None:
                    unbound.append(str(reply["ts"]))
                    continue
                channel = link.external_ref.partition(":")[0]
                # The unique key: a question is kept once, whoever reads it.
                session.execute(
                    insert(CaseExternalLink)
                    .values(
                        case_id=link.case_id,
                        system=ASK,
                        external_ref=f"{channel}:{reply['ts']}",
                    )
                    .on_conflict_do_nothing()
                )
        # Past the bot's own posts too, so they are not read again.
        newest = max((_ts(r.get("ts")) for r in seen), default=last)
        if newest > last:
            link.cursor = str(max(seen, key=lambda r: _ts(r.get("ts")))["ts"])
    send_notices(notices)  # the comments have committed
    return written, unbound
