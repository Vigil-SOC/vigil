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
from core.integrations.hybrid_analysis import API
from core.integrations.hybrid_analysis.descriptor import HYBRID_ANALYSIS

logger = logging.getLogger(__name__)


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


async def handle_list_tools():
    return [
        types.Tool(
            name="ha_search_hash",
            description="Search Hybrid Analysis by file hash",
            inputSchema={
                "type": "object",
                "properties": {"hash": {"type": "string"}},
                "required": ["hash"],
            },
        ),
        types.Tool(
            name="ha_get_report",
            description="Get a sandbox report by the id ha_search_hash returns",
            inputSchema={
                "type": "object",
                "properties": {"job_id": {"type": "string"}},
                "required": ["job_id"],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: dict | None):
    config = resolve(HYBRID_ANALYSIS)
    api_key = config.get("api_key")
    if not api_key:
        return result({"error": "Hybrid Analysis not configured"})

    args = arguments or {}
    headers = {"api-key": api_key, "User-Agent": "Falcon Sandbox"}

    try:
        if name == "ha_search_hash":
            h = args.get("hash")
            if not h:
                return result({"error": "hash required"})
            # GET: keys issued since API v2.35.0 get 410 from the old POST.
            resp = httpx.get(
                f"{API}/search/hash",
                headers=headers,
                params={"hash": h},
                timeout=30,
            )
            resp.raise_for_status()
            reports = resp.json().get("reports") or []
            return result({"hash": h, "found": bool(reports), "results": reports[:5]})

        elif name == "ha_get_report":
            jid = args.get("job_id")
            if not jid:
                return result({"error": "job_id required"})
            resp = httpx.get(
                f"{API}/report/{jid}/summary",
                headers=headers,
                timeout=30,
            )
            resp.raise_for_status()
            return result({"job_id": jid, "report": resp.json()})

        return result({"error": f"Unknown tool: {name}"})
    except Exception as e:
        return result({"error": str(e)})


server = tool_server("hybrid-analysis", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
