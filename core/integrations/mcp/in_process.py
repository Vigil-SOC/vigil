"""Vigil's own tools, called directly instead of through a pipe.

Every other server in the registry is a program Vigil talks to: a vendor's, a
community one, something an operator installed. Vigil's own server was treated
the same way, which meant Vigil started a second copy of itself, held a pipe to
it, and serialised a call down that pipe to read its own database.

That cost more than the round trip. The child loads its own configuration, so
it can disagree with its parent; a crash in it arrives as a connection error
rather than a traceback; it needs connecting, enabling, reconnecting and a
status; and the caller's identity cannot cross a pipe, so work a person drove
was recorded as an agent's.

The tools are ordinary functions in this process. This calls them, and shapes
the answer the way the registry and the tool bridge already expect, so nothing
downstream has to know which side of the line a tool came from.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Optional

from opentelemetry import trace

from core.integrations.mcp.surface import VIGIL_SERVER
from core.llm.agent_schema import closed

logger = logging.getLogger(__name__)


def _server():
    """Vigil's MCP server object, imported late.

    ``tools.mcp.vigil`` pulls in the case and approval services; importing it
    when this module loads would drag them into anything that merely mentions
    the registry.
    """
    from tools.mcp.vigil import mcp

    return mcp


_cached_tools: Optional[List[Dict[str, Any]]] = None

# Tools /mcp still serves that are not offered to Vigil's own agents (#4239):
# agents read rules and coverage through search_detections and analyze_coverage,
# gaps through identify_gaps and what to emulate next through emulate_next.
# The Production Start and Proof Reports, the use case check and the
# model comparison read, the model record, the tool record and the Supervisory
# model page are for outside callers (#5046, #6038, #6050, #6059, #6060, #6061,
# #6225), and so is importing
# rule libraries (#5116). Approving a held repo rule is a person's statement about
# data Vigil cannot see (#5118), and switching an off rule back on is a person's
# call (#6778). The Day 1 Report read is offered: the setup guide reads it
# (#7213); starting a run stays outside.
_MCP_ONLY = frozenset(
    {
        "read_rule_repo",
        "import_rules",
        "remove_rule_library",
        "get_case",
        "list_detection_rules",
        "get_detection_rule",
        "get_detection_coverage",
        "start_gaps_run",
        "get_gaps_report",
        "get_emulate_next",
        "get_production_report",
        "get_proof_report",
        "compare_model_results",
        "get_model_record",
        "get_tool_record",
        "get_supervisory",
        "start_day1_report",
        "get_use_case_check",
        "start_use_case_check",
        "approve_detection_rule",
        "switch_on_detection_rule",
        "record_engagement",
        "change_engagement",
        "end_engagement",
        "import_engagement_steps",
        "get_engagement",
        # Read through the failing_controls binding, inside its limits (#6709).
        "read_failing_controls",
        # Taking a CVE off This site's list is a person's act (#7368).
        "remove_kev_site_cve",
    }
)


def list_tools() -> List[Dict[str, Any]]:
    """Vigil's tools, shaped the way ``MCPRegistry`` stores a connected server's.

    Read synchronously off the tool manager. The set is decided by decorators
    at import and does not change while the process runs, so there is nothing
    to await and no reason to make every caller of the registry async.
    """
    global _cached_tools
    if _cached_tools is None:
        # The manager's Tool carries the JSON schema as ``parameters``; the
        # protocol Tool that a connected server would have sent calls the same
        # thing ``input_schema``, which is the name the registry stores. Closed
        # for the agent's check only, on a copy: outside /mcp callers keep the
        # frozen schemas (tools/mcp/frozen_tools.snapshot.json) as declared.
        _cached_tools = [
            {
                "name": tool.name,
                "description": tool.description or "",
                "input_schema": closed(tool.parameters or {}),
            }
            for tool in _server()._tool_manager.list_tools()
        ]
    return _cached_tools


def required_permission(name: str) -> Optional[str]:
    """The permission ``@requires`` put on one of Vigil's tools, or None."""
    try:
        tool = _server()._tool_manager.get_tool(name)
    except Exception:  # noqa: BLE001 - a server that cannot be read names none
        logger.exception("Vigil's tool %s was not read", name)
        return None
    return None if tool is None else getattr(tool.fn, "permission", None)


def changes(name: str) -> Optional[bool]:
    """Whether one of Vigil's tools changes something, by its read-only hint.

    None for any other name.
    """
    try:
        tool = _server()._tool_manager.get_tool(name)
    except Exception:  # noqa: BLE001 - a server that cannot be read names none
        logger.exception("Vigil's tool %s was not read", name)
        return None
    if tool is None or tool.annotations is None:
        return None
    return not tool.annotations.read_only_hint


async def call_tool(
    name: str, args: Dict[str, Any], timeout: float = 30.0
) -> Dict[str, Any]:
    """Run one tool here, answering exactly as a call down the pipe answered.

    That contract, from ``MCPClient.call_tool``: never raise, always a dict,
    ``error`` says whether this failed and ``content`` carries the answer. The
    layer above reads ``result["error"]`` to decide whether to raise
    ``MCPFailure`` and ``result["content"]`` to read rows, so a direct call
    that raised, or that spelled the key differently, would turn a tool's own
    failure into a crash or into a silent success.

    The timeout is kept for the same reason. A call down a pipe was bounded;
    a call to a function is not bounded by anything unless it is made so, and
    a tool that never returns would otherwise hold its caller forever.
    """
    try:
        result = await asyncio.wait_for(
            _server().call_tool(name, args or {}), timeout=timeout
        )
    except asyncio.TimeoutError:
        logger.error("%s.%s timed out after %ss", VIGIL_SERVER, name, timeout)
        return {
            "error": True,
            "content": [
                {
                    "type": "text",
                    "text": (
                        f"Tool call timed out after {timeout} seconds. "
                        "The MCP server may not be responding."
                    ),
                }
            ],
            "observed": "timeout",
        }
    except Exception as e:  # noqa: BLE001 - the pipe turned these into results
        logger.error("Error calling %s.%s: %s", VIGIL_SERVER, name, e)
        return {"error": True, "content": [{"type": "text", "text": f"Error: {e}"}]}

    content = []
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None)
        if text is not None:
            content.append({"type": "text", "text": text})
        elif hasattr(block, "type"):
            content.append({"type": str(block.type), "text": str(block)})
        else:
            content.append({"type": "text", "text": str(block)})

    is_error = bool(getattr(result, "is_error", False))
    # A typed failure (tools/mcp/vigil.py _call) carries {kind, owner?, detail}.
    structured = getattr(result, "structured_content", None)
    if is_error:
        detail = next((c["text"] for c in content if c.get("text")), "")[:200]
        logger.warning("%s.%s returned an error: %s", VIGIL_SERVER, name, detail)
        span = trace.get_current_span()
        if span.is_recording():
            span.set_status(trace.StatusCode.ERROR, detail)
    return {
        "error": is_error,
        "content": content,
        **({"structuredContent": structured} if is_error and structured else {}),
    }


def register(registry) -> int:
    """Put Vigil's own tools in the registry, without connecting to anything.

    The registry is how the rest of Vigil discovers which tools exist.
    """
    try:
        tools = list_tools()
    except Exception:  # noqa: BLE001 - a registry short of tools beats no boot
        logger.exception("Could not list Vigil's own tools")
        return 0

    # External /mcp callers keep these; agents read a case through
    # read_case_shell, so the registry (what agents are offered) leaves them out.
    tools = [t for t in tools if t["name"] not in _MCP_ONLY]
    registry.register_server(VIGIL_SERVER, tools=tools)
    return len(tools)
