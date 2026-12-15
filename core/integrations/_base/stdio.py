"""Shared MCP stdio entry point for Vigil's integration tools."""

from typing import Awaitable, Callable, Optional

import mcp.server.stdio
import mcp.types as types
from mcp.server import NotificationOptions, Server
from mcp.server.models import InitializationOptions

from core.integrations._base.tool_result import run_tool


def tool_server(
    name: str,
    list_tools: Callable[[], Awaitable[list]],
    call_tool: Callable[[str, Optional[dict]], Awaitable[list]],
) -> Server:
    async def on_list_tools(_ctx, _params):
        return types.ListToolsResult(tools=await list_tools())

    async def on_call_tool(_ctx, params):
        return await run_tool(call_tool, params)

    return Server(name, on_list_tools=on_list_tools, on_call_tool=on_call_tool)


async def serve_stdio(server: Server) -> None:
    async with mcp.server.stdio.stdio_server() as (read, write):
        await server.run(
            read,
            write,
            InitializationOptions(
                server_name=server.name,
                server_version="0.1.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                ),
            ),
        )
