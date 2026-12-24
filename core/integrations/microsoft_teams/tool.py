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
import re

import httpx
import mcp.types as types

from core.integrations._base.config import resolve
from core.integrations._base.delivery import unsent
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.microsoft_teams.descriptor import MICROSOFT_TEAMS

logger = logging.getLogger(__name__)

# A 2xx whose body says it failed, as an older connector does.
_FAILED_BODY = re.compile(r"fail|error|denied|invalid|rejected|exception", re.I)


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


async def handle_list_tools():
    return [
        types.Tool(
            name="teams_send_alert",
            description="Send alert to Teams channel via webhook",
            inputSchema={
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "message": {"type": "string"},
                    "link": {
                        "type": "string",
                        "description": "URL shown as an Open in Vigil button",
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["low", "medium", "high", "critical"],
                    },
                },
                "required": ["title", "message"],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: dict | None):
    config = resolve(MICROSOFT_TEAMS)
    webhook = config.get("webhook_url")
    if not webhook:
        return result({"error": "Microsoft Teams not configured", "delivery": "failed"})

    args = arguments or {}

    if name == "teams_send_alert":
        title = args.get("title")
        msg = args.get("message")
        if not title or not msg:
            return result({"error": "title and message required", "delivery": "failed"})

        sev = args.get("severity", "medium")
        colors = {
            "low": "00FF00",
            "medium": "FFFF00",
            "high": "FFA500",
            "critical": "FF0000",
        }

        try:
            resp = httpx.post(
                webhook,
                json={
                    "@type": "MessageCard",
                    "@context": "http://schema.org/extensions",
                    "themeColor": colors.get(sev, "808080"),
                    "summary": title,
                    "sections": [
                        {
                            "activityTitle": f"Security Alert: {title}",
                            "facts": [
                                {"name": "Severity", "value": sev.upper()},
                                {"name": "Details", "value": msg},
                            ],
                        }
                    ],
                    **(
                        {
                            "potentialAction": [
                                {
                                    "@type": "OpenUri",
                                    "name": "Open in Vigil",
                                    "targets": [{"os": "default", "uri": args["link"]}],
                                }
                            ]
                        }
                        if args.get("link")
                        else {}
                    ),
                },
                timeout=30,
            )
        except Exception as e:
            return result(unsent(e, "Microsoft Teams"))
        # Any 2xx is accepted (a Workflows webhook answers 202), unless the body
        # describes a failure. "delivery": failed, it was not sent; unknown, it may have been.
        if not 200 <= resp.status_code < 300:
            return result(
                {
                    "error": f"Teams refused the message: HTTP {resp.status_code}",
                    "delivery": "failed",
                }
            )
        if _FAILED_BODY.search(resp.text[:2000]):
            return result(
                {
                    "error": f"Teams answered HTTP {resp.status_code} but said it failed",
                    "delivery": "failed",
                }
            )
        return result({"success": True, "title": title})

    return result({"error": f"Unknown tool: {name}"})


server = tool_server("microsoft-teams", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
