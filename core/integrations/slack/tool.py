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
import mcp.types as types

from core.integrations._base.config import resolve
from core.integrations._base.stdio import serve_stdio, tool_server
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
            description="Send security alert to Slack channel",
            inputSchema={
                "type": "object",
                "properties": {
                    "channel": {"type": "string"},
                    "message": {"type": "string"},
                    "severity": {
                        "type": "string",
                        "enum": ["low", "medium", "high", "critical"],
                    },
                },
                "required": ["channel", "message"],
            },
        ),
    ]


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
                {"ok": True, "team": data.get("team"), "user": data.get("user")}
            )
        return result({"error": data.get("error") or "auth.test failed"})

    if name == "slack_send_alert":
        channel = args.get("channel")
        msg = args.get("message")
        if not channel or not msg:
            return result({"error": "channel and message required"})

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
                    "attachments": [
                        {
                            "color": colors.get(sev, "#808080"),
                            "title": f"Security Alert - {sev.upper()}",
                            "text": msg,
                        }
                    ],
                },
                timeout=30,
            )
            data = resp.json()
            if data.get("ok"):
                return result(
                    {"success": True, "channel": channel, "ts": data.get("ts")}
                )
            return result({"error": data.get("error", "Unknown error")})
        except Exception as e:
            return result({"error": str(e)})

    return result({"error": f"Unknown tool: {name}"})


server = tool_server("slack", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
