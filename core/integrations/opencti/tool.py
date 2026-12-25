"""OpenCTI MCP tool server.

Lookups over the OpenCTI GraphQL API: observables and their indicators, one
indicator's detail, named entities (actors, malware, reports, ...) and an
entity's relationships, or the objects a report names. One write,
``opencti_share_case``, sends a resolved case as one report through
``core.cases.opencti_send.send`` (#6960), which makes every check; it is classed
irreversible, so the approval and ceiling rules decide whether it waits.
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

from core.cases import opencti_send
from core.cases.opencti_send import DEFAULT_MARKING, MARKINGS
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.opencti.client import (
    ENTITY_QUERIES,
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
        types.Tool(
            name="opencti_share_case",
            description=(
                "Send a case closed as resolved to OpenCTI as one report, created by the "
                "Write As organization, holding the named indicators (ioc_ids from the "
                "case's recorded indicators: addresses, domains, URLs, hashes, not false "
                "positives). A later send adds to the same report, whose title is fixed "
                "at the first send (default: the case title). The do-not-share list "
                "applies. Irreversible: it may wait for a person's approval."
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
    ]


async def share_case(args: dict) -> dict:
    """opencti_share_case: send() makes every check; its refusals and failures
    come back as plain reasons."""
    from core.storage.models import Case
    from core.storage.unit_of_work import unit_of_work

    case_id = args.get("case_id")
    if not case_id:
        return {"error": "case_id required"}
    try:
        ioc_ids = [int(i) for i in args.get("ioc_ids") or []]
    except (TypeError, ValueError):
        return {"error": "ioc_ids must be indicator ids (integers)"}
    try:
        with unit_of_work() as session:
            case = session.get(Case, case_id)
            if case is None:
                return {"error": f"case {case_id} not found"}
            return await opencti_send.send(
                session,
                case_id,
                title=args.get("title") or case.title or "",
                summary=args.get("summary") or "",
                marking=args.get("marking") or DEFAULT_MARKING,
                ioc_ids=ioc_ids,
                username=None,  # the backend gate's entries name the run's principal
            )
    except (opencti_send.Refused, opencti_send.Failed) as exc:
        return {"error": str(exc)}


async def handle_call_tool(name: str, arguments: dict | None):
    service, absent = get_service()
    if service is None:
        return result({"error": f"OpenCTI not configured: missing {', '.join(absent)}"})
    args = arguments or {}
    try:
        if name == "opencti_share_case":
            return result(await share_case(args))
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
