"""Shared ``CallToolResult`` builder for the in-repo MCP tool servers.

Handlers report a handled failure as a JSON payload with a truthy top-level
``error`` key (``core/agents/mcp_tools.py`` reads the same contract). Mapping
that to ``is_error`` here keeps the flag honest for every caller of the server.
A handler that knows what kind of failure it is raises ``MCPFailure``, or returns
``{"error", "kind"}``: that rides the result's structured content as
``{kind, owner?, detail}``, which ``execute_mcp_tool`` reads for these servers.
An untyped failure carries no kind, and is undetermined there (#6340).
"""

import json
from typing import Any, Awaitable, Callable, Dict, Optional

import mcp.types as types

from core.agents.mcp_tools import MCPFailure, failure_content
from core.shared_facts import is_failure_kind, is_failure_owner


def _payloads(content):
    for block in content or []:
        text = getattr(block, "text", None)
        if not isinstance(text, str):
            continue
        try:
            payload = json.loads(text)
        except ValueError:
            continue
        if isinstance(payload, dict):
            yield payload


def payload_is_error(content) -> bool:
    """True when any text block is a JSON object with a truthy ``error`` key."""
    return any(payload.get("error") for payload in _payloads(content))


def _typed(content) -> Optional[Dict[str, Any]]:
    """The {kind, owner?, detail} of a returned {"error", "kind"} with a known kind."""
    for payload in _payloads(content):
        if payload.get("error") and is_failure_kind(payload.get("kind")):
            owner = payload.get("owner")
            return failure_content(
                payload["kind"],
                str(payload["error"]),
                owner if is_failure_owner(owner) else None,
            )
    return None


def failure_result(failure: MCPFailure) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=failure.detail)],
        structured_content=failure_content(failure.kind, failure.detail, failure.owner),
        is_error=True,
    )


async def run_tool(
    handler: Callable[[str, Optional[dict]], Awaitable[list]], params
) -> types.CallToolResult:
    """Run ``handler`` for an ``on_call_tool`` request and shape its answer."""
    try:
        content = await handler(params.name, params.arguments)
    except MCPFailure as exc:
        return failure_result(exc)
    except Exception as exc:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=str(exc))],
            is_error=True,
        )
    typed = _typed(content)
    return types.CallToolResult(
        content=content,
        structured_content=typed,
        is_error=typed is not None or payload_is_error(content),
    )
