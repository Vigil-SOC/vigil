"""OpenCTI MCP tool server.

Lookups over the OpenCTI GraphQL API: observables and their indicators, one
indicator's detail, named entities (actors, malware, reports, ...) and an
entity's relationships, or the objects a report names.

It also lists ``opencti_share_case`` (#6960), so the tool is offered, classed
(irreversible) and gated as an outside tool. Vigil's backend answers it, after
the gate, through the console's own send (``core.cases.opencti_send.share``):
the send reads the case and the database, which this server, run in the MCP
runner, never reaches.
"""

import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/opencti/tool.py`` with a narrowed env,
# so the repo root is not on sys.path; add it so the ``core.*`` imports resolve.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import json
import logging

import mcp.types as types

from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.opencti.client import (
    DEFAULT_MARKING,
    ENTITY_QUERIES,
    MARKINGS,
    SHARE_TOOL,
    OpenCTIError,
    configured_service,
)

logger = logging.getLogger(__name__)
_service = None


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


def get_service():
    """The service, or the names of the fields still missing."""
    global _service
    if _service is not None:
        return _service, ()
    _service, absent = configured_service()
    return _service, absent


def _limit_schema(default):
    return {"type": "integer", "default": default, "minimum": 1, "maximum": 50}


async def handle_list_tools():
    return [
        types.Tool(
            name="opencti_search_observable",
            description=(
                "Look up an observable (IP, domain, URL, file hash) in OpenCTI. Returns "
                "matching observables with score, labels, linked indicators, the analyst's "
                "x_opencti_description and the newest notes (content, author, created, "
                "confidence; note_count is how many exist), which often say why it was "
                "scored benign or malicious; exact_match marks results equal to the value "
                "asked for. *_truncated flags mark text or notes that were cut."
            ),
            inputSchema={
                "type": "object",
                "properties": {"value": {"type": "string"}, "limit": _limit_schema(10)},
                "required": ["value"],
            },
        ),
        types.Tool(
            name="opencti_get_indicator",
            description=(
                "Get one OpenCTI indicator: STIX pattern, validity window, score, labels, "
                "kill-chain phases, description and the newest notes (content, author, "
                "created, confidence; note_count is how many exist), which often explain "
                "the verdict. *_truncated flags mark text or notes that were cut."
            ),
            inputSchema={
                "type": "object",
                "properties": {"indicator_id": {"type": "string"}},
                "required": ["indicator_id"],
            },
        ),
        types.Tool(
            name="opencti_search_entities",
            description=(
                "Search OpenCTI by name or alias for threat actors, intrusion sets, malware, "
                "attack patterns, tools, campaigns or reports; an empty query lists the most "
                "recently updated first. Attack patterns carry "
                "x_mitre_id, the ATT&CK technique id (e.g. T1003.001). To read what a report "
                "names, pass its id to opencti_get_related."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "entity_type": {"type": "string", "enum": sorted(ENTITY_QUERIES)},
                    "limit": _limit_schema(10),
                },
                "required": ["query", "entity_type"],
            },
        ),
        types.Tool(
            name=SHARE_TOOL,
            description=(
                "Send a case closed as resolved to OpenCTI as one report holding the "
                "named indicators (the case's indicator ids: addresses, domains, URLs, "
                "hashes), created by the configured organization. Irreversible, so it "
                "may wait for approval. A later call adds to the same report, whose "
                "title stays as first sent (default: the case title). A refusal "
                "comes back as error with its reason."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "case_id": {"type": "string"},
                    "ioc_ids": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "minItems": 1,
                    },
                    "title": {"type": "string"},
                    "summary": {"type": "string"},
                    "marking": {
                        "type": "string",
                        "enum": list(MARKINGS),
                        "default": DEFAULT_MARKING,
                    },
                },
                "required": ["case_id", "ioc_ids"],
            },
        ),
        types.Tool(
            name="opencti_get_related",
            description=(
                "List an OpenCTI entity's relationships in both directions, each capped: "
                "relationships are the ones going out of it (what it uses, targets, is "
                "attributed-to, ...), each with its target as `to`; incoming are the ones "
                "pointing at it (who uses this malware, which indicator indicates it or is "
                "based-on this observable), each with its source as `from`. entity_id is "
                "the id another OpenCTI tool returned (a STIX id matches nothing); each "
                "`to` and `from` carries its own id, its entity_type, its name (an "
                "intrusion set's or malware's name, an observable's value such as the IP), "
                "and an attack pattern its ATT&CK technique id as x_mitre_id. For a "
                "report (or grouping, case) it also lists objects: the attack patterns, "
                "intrusion sets, indicators, ... the report names, capped; object_count is "
                "how many the report holds in all."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "entity_id": {"type": "string"},
                    "limit": _limit_schema(20),
                },
                "required": ["entity_id"],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: dict | None):
    if name == SHARE_TOOL:
        # Never sent here: Vigil's backend answers it (see the module docstring).
        return result({"error": f"{SHARE_TOOL} runs only through Vigil"})
    service, absent = get_service()
    if service is None:
        return result({"error": f"OpenCTI not configured: missing {', '.join(absent)}"})
    args = arguments or {}
    try:
        if name == "opencti_search_observable":
            if not args.get("value"):
                return result({"error": "value required"})
            return result(
                await service.search_observable(args["value"], args.get("limit", 10))
            )
        if name == "opencti_get_indicator":
            if not args.get("indicator_id"):
                return result({"error": "indicator_id required"})
            return result(await service.get_indicator(args["indicator_id"]))
        if name == "opencti_search_entities":
            if args.get("query") is None or not args.get("entity_type"):
                return result({"error": "query and entity_type required"})
            return result(
                await service.search_entities(
                    args["query"] or None, args["entity_type"], args.get("limit", 10)
                )
            )
        if name == "opencti_get_related":
            if not args.get("entity_id"):
                return result({"error": "entity_id required"})
            return result(
                await service.get_related(args["entity_id"], args.get("limit", 20))
            )
    except OpenCTIError as exc:
        return result({"error": str(exc)})
    return result({"error": f"Unknown tool: {name}"})


server = tool_server("opencti", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
