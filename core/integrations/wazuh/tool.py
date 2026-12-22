"""Wazuh MCP tool server.

Read-only tools over the Wazuh manager's server API: loaded rules, agents, their
groups and log collection, and logtest of a sample event against the ruleset.

Wazuh 5's manager API has no rules, logtest or agent configuration: there,
``wazuh_list_rules`` reads the indexer's rule documents with the integration's
indexer credential, and the other two say the API no longer has them.
"""

import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/wazuh/tool.py`` with a narrowed env,
# so the repo root is not on sys.path; add it so the ``core.*`` imports resolve.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import json
import logging

import mcp.types as types

from core.integrations._base.config import missing, resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.wazuh.client import WazuhError, WazuhService, major_version
from core.integrations.wazuh.descriptor import WAZUH, WAZUH_REQUIRED

logger = logging.getLogger(__name__)
_wazuh_service = None
_major = None  # the manager's major version, asked once per server

# What each 4.x-only tool read, as Wazuh 5's manager API no longer has it.
V5_GONE = {
    "wazuh_test_event": "logtest (PUT /logtest)",
    "wazuh_agent_log_collection": (
        "an agent's log collection (GET /agents/{id}/config/logcollector/localfile)"
    ),
}


# A full page of agents (long names, OS strings, groups) measured ~360 chars each
# as compact JSON, so 40 stays well under the agent layer's 20 000-char result cap.
AGENTS_PAGE_MAX = 40


def result(data, compact=False):
    text = (
        json.dumps(data, separators=(",", ":"))
        if compact
        else json.dumps(data, indent=2)
    )
    return [types.TextContent(type="text", text=text)]


def _int_arg(value, default):
    """A non-negative int from a model's argument (an int or digit string)."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise ValueError
    n = int(value)
    if n < 0:
        raise ValueError
    return n


def get_wazuh_service():
    """The service, or the names of the fields still missing."""
    global _wazuh_service
    if _wazuh_service is not None:
        return _wazuh_service, ()
    config = resolve(WAZUH)
    absent = missing(config, *WAZUH_REQUIRED)
    if absent:
        return None, absent
    # resolve() returns every declared field; an unset verify_ssl means verify.
    verify = True if config.get("verify_ssl") is None else config["verify_ssl"]
    _wazuh_service = WazuhService(
        api_url=config["api_url"],
        username=config["username"],
        password=config["password"],
        verify_ssl=verify,
        ca_cert_path=config.get("ca_cert_path"),
    )
    return _wazuh_service, ()


def _sids(value):
    """``if_sid`` / ``if_matched_sid`` as a list; the manager sends a comma string."""
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value]
    return [s.strip() for s in str(value).replace(" ", ",").split(",") if s.strip()]


async def _manager_major(svc) -> int:
    global _major
    if _major is None:
        parsed = major_version(await svc.api_version())
        _major = parsed[0] if parsed else 0
    return _major


def _rules_v5(args: dict) -> dict:
    """``wazuh_list_rules`` on Wazuh 5: the rules its engine runs, from the indexer,
    filtered here as the manager filters them on 4.x."""
    from core.detections.inventory.wazuh import NotRead, mitre_ids, read_rules_v5

    try:
        docs = read_rules_v5(resolve(WAZUH))
    except (NotRead, ValueError) as exc:
        return {"error": str(exc)}
    except Exception as exc:  # noqa: BLE001 -- an answer the read couldn't take apart
        return {"error": f"Wazuh 5 rules could not be read ({type(exc).__name__})"}
    # Wazuh 5 rule ids are UUIDs: a list, one id, or a comma-separated string.
    raw = args.get("rule_ids")
    raw = raw if isinstance(raw, list) else str(raw or "").split(",")
    ids = {str(r).strip() for r in raw if str(r).strip()}
    search = str(args.get("search") or "").casefold()
    status = args.get("status") or "enabled"
    rules = []
    for doc in docs:
        rule = doc.get("document") or {}
        mitre = rule.get("mitre") or rule.get("threat") or {}
        enabled = rule.get("enabled") is not False
        title = (rule.get("metadata") or {}).get("title")
        if ids and str(rule.get("id")) not in ids:
            continue
        if args.get("level") and rule.get("level") != args["level"]:
            continue
        if search and search not in str(title or "").casefold():
            continue
        if status != "all" and enabled != (status == "enabled"):
            continue
        rules.append(
            {
                "id": rule.get("id"),
                "level": rule.get("level"),
                "description": title,
                "mitre": mitre_ids((mitre.get("technique") or {}).get("id"))
                + mitre_ids((mitre.get("subtechnique") or {}).get("id")),
                "logsource": rule.get("logsource"),
                "space": (doc.get("space") or {}).get("name"),
                "status": "enabled" if enabled else "disabled",
            }
        )
    out = {"wazuh_version": 5, "total": len(rules), "rules": rules}
    if args.get("group"):
        out["note"] = "Wazuh 5 rules have no groups: group was not applied"
    return out


def _rule(r: dict) -> dict:
    details = r.get("details") or {}
    return {
        "id": r.get("id"),
        "level": r.get("level"),
        "description": r.get("description"),
        "groups": r.get("groups", []),
        "if_sid": _sids(details.get("if_sid")),
        "if_matched_sid": _sids(details.get("if_matched_sid")),
        "mitre": r.get("mitre", []),
        "filename": r.get("filename"),
        "relative_dirname": r.get("relative_dirname"),
        "status": r.get("status"),
    }


# ------------------------------------------------------------------
# Tool listing
# ------------------------------------------------------------------


async def handle_list_tools():
    return [
        types.Tool(
            name="wazuh_list_rules",
            description=(
                "List the rules loaded on the Wazuh manager: id, level, description, "
                "groups, if_sid / if_matched_sid parents, MITRE technique ids, file "
                "and status. Returns every matching rule, not a page. On Wazuh 5 the "
                "rules come from the indexer: ids are UUIDs, the level a word "
                "('medium'), and there are no groups or parents."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "rule_ids": {
                        "type": ["array", "integer", "string"],
                        "items": {"type": ["integer", "string"]},
                        "description": "Only these rule ids: a list, one id, or '5716,5712'",
                    },
                    "level": {
                        "type": "string",
                        "description": "A level ('10') or range ('7-15'); on Wazuh 5 a word ('high')",
                    },
                    "group": {
                        "type": "string",
                        "description": "Rule group, e.g. 'sshd'",
                    },
                    "search": {"type": "string", "description": "Free-text search"},
                    "status": {
                        "type": "string",
                        "enum": ["enabled", "disabled", "all"],
                    },
                },
            },
        ),
        types.Tool(
            name="wazuh_list_agents",
            description=(
                "List Wazuh agents (id, name, status, groups, OS, IP, version), one page "
                "at a time, with `total` matching agents. Filter by group, exact name or "
                "Wazuh's free-text search; page with offset/limit and read on from "
                "`next_offset`. Agent 000 is the manager. For group sizes, use "
                "wazuh_list_groups instead of paging through everything."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "group": {
                        "type": "string",
                        "description": "Only agents in this group, e.g. 'default'",
                    },
                    "name": {
                        "type": "string",
                        "description": "Only the agent with exactly this name",
                    },
                    "search": {
                        "type": "string",
                        "description": "Wazuh's substring search across agent fields (name, IP, OS, ...)",
                    },
                    "offset": {"type": "integer", "minimum": 0, "default": 0},
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": AGENTS_PAGE_MAX,
                        "default": AGENTS_PAGE_MAX,
                    },
                },
            },
        ),
        types.Tool(
            name="wazuh_list_groups",
            description=(
                "Wazuh agent groups with how many agents each holds, plus the count of "
                "agents in no group. An agent in two groups counts in both. Agent 000 "
                "is named as the manager and not counted. Built from the agents this "
                "API user can read (agent:read), not the group list (group:read), so a "
                "group with no agents does not appear."
            ),
            inputSchema={"type": "object", "properties": {}},
        ),
        types.Tool(
            name="wazuh_agent_log_collection",
            description=(
                "Read one Wazuh agent's active log collection: its logcollector "
                "localfile entries (files, commands, event channels and formats)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "agent_id": {
                        "type": "string",
                        "description": "Agent id, e.g. '000' for the manager",
                    },
                },
                "required": ["agent_id"],
            },
        ),
        types.Tool(
            name="wazuh_test_event",
            description=(
                "Run a sample log line through the manager's ruleset (logtest) and "
                "report which rule matched, its level, the decoder, and the full output. "
                "Nothing is stored; the logtest session is closed afterwards."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "event": {"type": "string", "description": "The raw log line"},
                    "log_format": {"type": "string", "default": "syslog"},
                    "location": {
                        "type": "string",
                        "description": "Source location the event claims, e.g. '/var/log/auth.log'",
                        "default": "vigil",
                    },
                },
                "required": ["event"],
            },
        ),
    ]


# ------------------------------------------------------------------
# Tool dispatch
# ------------------------------------------------------------------


async def handle_call_tool(name: str, arguments: dict | None):
    svc, absent = get_wazuh_service()
    if svc is None:
        return result(
            {"error": f"Wazuh is not configured: missing {', '.join(absent)}"}
        )
    args = arguments or {}
    try:
        if name in V5_GONE or name == "wazuh_list_rules":
            if await _manager_major(svc) >= 5:
                if name == "wazuh_list_rules":
                    return result(await asyncio.to_thread(_rules_v5, args))
                return result(
                    {"error": f"Wazuh 5's manager API no longer has {V5_GONE[name]}"}
                )
        if name == "wazuh_list_rules":
            rules, total = await svc.list_rules(
                rule_ids=args.get("rule_ids"),
                level=args.get("level"),
                group=args.get("group"),
                search=args.get("search"),
                status=args.get("status"),
            )
            return result({"total": total, "rules": [_rule(r) for r in rules]})
        if name == "wazuh_list_agents":
            try:
                offset = _int_arg(args.get("offset"), 0)
                limit = _int_arg(args.get("limit"), AGENTS_PAGE_MAX)
            except (TypeError, ValueError):
                return result(
                    {"error": "offset and limit must be non-negative integers"}
                )
            # Clamped here too: the schema maximum is advice to the model.
            limit = min(max(limit, 1), AGENTS_PAGE_MAX)
            agents, total = await svc.list_agents(
                group=args.get("group"),
                name=args.get("name"),
                search=args.get("search"),
                offset=offset,
                limit=limit,
            )
            page = {"total": total, "offset": offset, "limit": limit, "agents": agents}
            if agents and offset + len(agents) < total:
                page["next_offset"] = offset + len(agents)
            return result(page, compact=True)
        if name == "wazuh_list_groups":
            return result(await svc.group_counts())
        if name == "wazuh_agent_log_collection":
            agent_id = str(args.get("agent_id") or "").strip()
            if not agent_id:
                return result({"error": "agent_id is required"})
            return result(
                {
                    "agent_id": agent_id,
                    "localfile": await svc.agent_log_collection(agent_id),
                }
            )
        if name == "wazuh_test_event":
            if not args.get("event"):
                return result({"error": "event is required"})
            data = await svc.test_event(
                args["event"],
                log_format=args.get("log_format") or "syslog",
                location=args.get("location") or "vigil",
            )
            output = data.get("output") or {}
            rule = output.get("rule") or {}
            return result(
                {
                    "matched": bool(rule),
                    "rule_id": rule.get("id"),
                    "rule_level": rule.get("level"),
                    "rule_description": rule.get("description"),
                    "decoder": (output.get("decoder") or {}).get("name"),
                    "alert": data.get("alert"),
                    "messages": data.get("messages", []),
                    "output": output,
                }
            )
    except WazuhError as exc:
        return result({"error": str(exc)})
    return result({"error": f"Unknown tool: {name}"})


# ------------------------------------------------------------------
# Main
# ------------------------------------------------------------------


server = tool_server("wazuh", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
