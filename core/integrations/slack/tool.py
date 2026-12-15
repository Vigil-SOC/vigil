import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/<vendor>/tool.py`` with a narrowed env,
# so the repo root is not on sys.path and PYTHONPATH is not forwarded. Add it
# here so the ``core.*`` imports below resolve; otherwise they fail at spawn.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import json
import logging

import httpx
import mcp.server.stdio
import mcp.types as types
from mcp.server import NotificationOptions, Server
from mcp.server.models import InitializationOptions

from core.integrations._base.config import resolve
from core.integrations._base.tool_result import run_tool
from core.integrations.slack.descriptor import SLACK

logger = logging.getLogger(__name__)


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


def get_config():
    return resolve(SLACK)


async def handle_list_tools():
    return [
        types.Tool(
            name="slack_auth_test",
            description="Check the saved bot token with Slack auth.test. Read-only.",
            inputSchema={"type": "object", "properties": {}, "required": []},
        ),
        types.Tool(
            name="slack_send_alert",
            description=(
                "Send security alert to Slack channel (the saved default_channel "
                "when none is given), or as a reply in a thread with thread_ts. "
                "Returns the channel ID and the message ts."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "channel": {"type": "string"},
                    "message": {"type": "string"},
                    "title": {"type": "string"},
                    "thread_ts": {"type": "string"},
                    "severity": {
                        "type": "string",
                        "enum": ["low", "medium", "high", "critical"],
                    },
                },
                "required": ["message"],
            },
        ),
        types.Tool(
            name="slack_thread_replies",
            description=(
                "Read the replies in a Slack thread (conversations.replies), newer "
                "than oldest when given, with each author's display name and email. "
                "Read-only."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "channel": {"type": "string", "description": "Channel ID"},
                    "thread_ts": {"type": "string"},
                    "oldest": {"type": "string"},
                },
                "required": ["channel", "thread_ts"],
            },
        ),
    ]


def _slack(token: str, method: str, **params) -> dict:
    """A Slack Web API read; its JSON as given, ``error`` included."""
    resp = httpx.get(
        f"https://slack.com/api/{method}",
        headers={"Authorization": f"Bearer {token}"},
        params=params,
        timeout=15,
    )
    if resp.status_code == 429:
        return {"ok": False, "error": "ratelimited"}
    return resp.json()


def _thread_replies(token: str, channel: str, thread_ts: str, oldest) -> dict:
    replies, people, cursor = [], {}, None
    while True:
        params = {"channel": channel, "ts": thread_ts, "limit": 200}
        if oldest:
            params["oldest"] = oldest
        if cursor:
            params["cursor"] = cursor
        data = _slack(token, "conversations.replies", **params)
        if not data.get("ok"):
            return {"error": data.get("error") or "conversations.replies failed"}
        for msg in data.get("messages") or []:
            # The parent comes back on every page; oldest is exclusive.
            if msg.get("ts") == thread_ts or (oldest and msg.get("ts") == oldest):
                continue
            user = msg.get("user")
            if user and user not in people:
                info = _slack(token, "users.info", user=user)
                if info.get("error") in ("ratelimited", "missing_scope"):
                    return {"error": info["error"]}
                profile = (info.get("user") or {}).get("profile") or {}
                people[user] = {
                    "name": profile.get("display_name")
                    or profile.get("real_name")
                    or (info.get("user") or {}).get("name"),
                    "email": profile.get("email"),
                }
            replies.append(
                {
                    "ts": msg.get("ts"),
                    "user": user,
                    "bot_id": msg.get("bot_id"),
                    "text": msg.get("text") or "",
                    **people.get(user, {"name": None, "email": None}),
                }
            )
        cursor = (data.get("response_metadata") or {}).get("next_cursor")
        if not cursor:
            return {"channel": channel, "thread_ts": thread_ts, "replies": replies}


async def handle_call_tool(name: str, arguments: dict | None):
    config = get_config()
    token = config.get("bot_token")
    if not token:
        return result({"error": "Slack not configured"})

    args = arguments or {}

    if name == "slack_auth_test":
        try:
            resp = httpx.post(
                "https://slack.com/api/auth.test",
                headers={"Authorization": f"Bearer {token}"},
                timeout=30,
            )
            data = resp.json()
        except Exception as e:
            return result({"error": str(e)})
        if data.get("ok"):
            return result(
                {
                    "ok": True,
                    "team": data.get("team"),
                    "user": data.get("user"),
                    "user_id": data.get("user_id"),
                    "bot_id": data.get("bot_id"),
                }
            )
        return result({"error": data.get("error") or "auth.test failed"})

    if name == "slack_send_alert":
        channel = args.get("channel") or config.get("default_channel") or "#soc-alerts"
        msg = args.get("message")
        if not msg:
            return result({"error": "message required"})

        sev = args.get("severity", "medium")
        colors = {
            "low": "#36a64f",
            "medium": "#ffcc00",
            "high": "#ff9900",
            "critical": "#ff0000",
        }

        try:
            resp = httpx.post(
                "https://slack.com/api/chat.postMessage",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                json={
                    "channel": channel,
                    **(
                        {"thread_ts": args["thread_ts"]}
                        if args.get("thread_ts")
                        else {}
                    ),
                    "attachments": [
                        {
                            "color": colors.get(sev, "#808080"),
                            "title": args.get("title")
                            or f"Security Alert - {sev.upper()}",
                            "text": msg,
                        }
                    ],
                },
                timeout=30,
            )
            data = resp.json()
            if data.get("ok"):
                # Slack's channel ID, not the name given: a thread is addressed by it.
                return result(
                    {
                        "success": True,
                        "channel": data.get("channel") or channel,
                        "ts": data.get("ts"),
                    }
                )
            return result({"error": data.get("error", "Unknown error")})
        except Exception as e:
            return result({"error": str(e)})

    if name == "slack_thread_replies":
        if not args.get("channel") or not args.get("thread_ts"):
            return result({"error": "channel and thread_ts required"})
        try:
            return result(
                _thread_replies(
                    token, args["channel"], args["thread_ts"], args.get("oldest")
                )
            )
        except Exception as e:
            return result({"error": str(e)})

    return result({"error": f"Unknown tool: {name}"})


async def _on_list_tools(_ctx, _params):
    return types.ListToolsResult(tools=await handle_list_tools())


async def _on_call_tool(_ctx, params):
    return await run_tool(handle_call_tool, params)


server = Server(
    "slack",
    on_list_tools=_on_list_tools,
    on_call_tool=_on_call_tool,
)


async def main():
    async with mcp.server.stdio.stdio_server() as (read, write):
        await server.run(
            read,
            write,
            InitializationOptions(
                server_name="slack",
                server_version="0.1.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                ),
            ),
        )


if __name__ == "__main__":
    asyncio.run(main())
