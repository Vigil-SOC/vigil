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
from core.integrations.anyrun.descriptor import ANYRUN

logger = logging.getLogger(__name__)


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


async def handle_list_tools():
    return [
        types.Tool(
            name="anyrun_get_report",
            description="Get Any.Run sandbox analysis report",
            inputSchema={
                "type": "object",
                "properties": {"task_id": {"type": "string"}},
                "required": ["task_id"],
            },
        ),
        types.Tool(
            name="anyrun_search_hash",
            description="Search Any.Run by file hash",
            inputSchema={
                "type": "object",
                "properties": {"hash": {"type": "string"}},
                "required": ["hash"],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: dict | None):
    config = resolve(ANYRUN)
    api_key = config.get("api_key")
    if not api_key:
        return result({"error": "Any.Run not configured"})

    args = arguments or {}
    headers = {"Authorization": f"API-Key {api_key}"}

    try:
        if name == "anyrun_get_report":
            tid = args.get("task_id")
            if not tid:
                return result({"error": "task_id required"})
            resp = httpx.get(
                f"https://api.any.run/v1/analysis/{tid}", headers=headers, timeout=60
            )
            resp.raise_for_status()
            data = resp.json()
            return result(
                {
                    "task_id": tid,
                    "status": data.get("status"),
                    "analysis": data.get("data", {}),
                }
            )

        elif name == "anyrun_search_hash":
            h = args.get("hash")
            if not h:
                return result({"error": "hash required"})
            resp = httpx.get(
                "https://api.any.run/v1/tasks",
                headers=headers,
                params={"hash": h},
                timeout=30,
            )
            resp.raise_for_status()
            data = resp.json()
            tasks = data.get("data", {}).get("tasks", [])
            return result({"hash": h, "found": len(tasks) > 0, "tasks": tasks[:5]})

        return result({"error": f"Unknown tool: {name}"})
    except Exception as e:
        return result({"error": str(e)})


server = tool_server("anyrun", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
