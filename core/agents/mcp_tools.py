# The other half of the tool bridge. execute_backend_tool answers for the tools
# this process implements; this answers for the forty MCP servers, which nothing
# in the agent layer could reach before.

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# One health write per integration per process. A lookup a minute is enough
# to keep last success current; the calls in between are the same source.
_LOOKUP_GAP = 60.0
_lookup_noted: Dict[str, float] = {}
_lookup_tasks: set = set()

if TYPE_CHECKING:
    from core.integrations.mcp.registry import MCPRegistry

UNAVAILABLE = "unavailable"
TIMEOUT = "timeout"
BACKEND_ERROR = "backend_error"
UNDETERMINED = "undetermined"


class MCPFailure(Exception):
    # owner: whose failure it is, only where the kind's default in facts.json is wrong.
    # timeout_ms: a timeout's own limit, where it is not the tool's bound.
    def __init__(
        self,
        kind: str,
        detail: str,
        owner: Optional[str] = None,
        timeout_ms: Optional[int] = None,
    ) -> None:
        super().__init__(detail)
        self.kind = kind
        self.detail = detail
        self.owner = owner
        self.timeout_ms = timeout_ms


# Tool names arrive flattened as {server}_{tool}, which registry.get_all_tools
# builds. Server names carry both hyphens and underscores -- splunk-selfhosted,
# gcp-secops -- so the prefix is matched against the registered names, longest
# first, rather than split on the separator.
def split_tool_name(flat: str, servers: List[str]) -> Optional[Tuple[str, str]]:
    from core.integrations.mcp.surface import VIGIL_SERVER

    for server in sorted(servers, key=len, reverse=True):
        prefix = f"{server}_"
        if flat.startswith(prefix) and len(flat) > len(prefix):
            return server, flat[len(prefix) :]

    # Vigil's own tools carry no prefix, so a name that matches no server is
    # one of them -- checked after the prefixes, so a vendor tool whose name
    # happens to look bare is still routed to the vendor.
    if VIGIL_SERVER in servers:
        return VIGIL_SERVER, flat
    return None


# The MCP content block, as rows. A server answers with text parts; each becomes
# one row, and JSON text is parsed so a caller reads records rather than a string.
def rows_from(result: Dict[str, Any]) -> List[Any]:
    import json

    content = result.get("content")
    if not isinstance(content, list):
        return [result]

    rows: List[Any] = []
    for part in content:
        if not isinstance(part, dict):
            rows.append(part)
            continue
        text = part.get("text")
        if text is None:
            rows.append(part)
            continue
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            rows.append({"text": text})
            continue
        rows.extend(parsed) if isinstance(parsed, list) else rows.append(parsed)
    return rows


def _returned_error(result: Dict[str, Any]) -> Optional[str]:
    """The text of a lone ``{"error": "..."}`` object the tool returned, if any."""
    import json

    content = result.get("content")
    if not isinstance(content, list) or len(content) != 1:
        return None
    part = content[0]
    text = part.get("text") if isinstance(part, dict) else None
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return None
    error = parsed.get("error") if isinstance(parsed, dict) else None
    return error if isinstance(error, str) and error else None


def row_error(rows: Optional[List[Any]]) -> Optional[str]:
    """The failure a tool's rows are carrying, or None when they are data.

    An ``error`` key, or a text-only reply that is an error message. Okta's
    server reports a failed call that way (``### Error executing tool``)
    rather than an ``error`` field, and that text is not a successful read.
    """
    rows = rows or []
    for row in rows:
        if isinstance(row, dict) and row.get("error"):
            error = row["error"]
            detail = str(error)
            if isinstance(error, str) and error.isidentifier():
                message = next(
                    (
                        r.get("message")
                        for r in rows
                        if isinstance(r, dict) and r.get("message")
                    ),
                    "",
                )
                detail = str(message or error)
            return detail
    texts: List[str] = []
    for row in rows:
        if not isinstance(row, dict) or set(row) - {"text"}:
            return None
        if row.get("text"):
            texts.append(str(row["text"]))
    if not texts:
        return None
    blob = " ".join(texts)
    lowered = blob.lower()
    if "error executing tool" in lowered or lowered.startswith("error"):
        return blob
    return None


def failure_content(
    kind: str, detail: str, owner: Optional[str] = None
) -> Dict[str, Any]:
    """The structured content of a typed failure: {kind, owner?, detail} (#6340)."""
    return {"kind": kind, **({"owner": owner} if owner else {}), "detail": detail}


def _typed(server: str, result: Dict[str, Any]) -> MCPFailure:
    """The failure an error result carries, by who can say what it was.

    The transport's own observation (``observed``: a timeout, or a server that was
    unknown, disabled or could not be connected) holds for any server. A kind in
    the structured content is read only from Vigil's own server and the in-repo
    integration servers, and only when it is one of the shared kinds. Anything
    else is undetermined: a third-party server's words are its data, not a kind.
    """
    from core.integrations.mcp.surface import VIGIL_SERVER
    from core.shared_facts import is_failure_kind, is_failure_owner

    detail = _text_of(result)
    observed = result.get("observed")
    if observed in (TIMEOUT, UNAVAILABLE):
        return MCPFailure(observed, detail)
    typed = result.get("structuredContent")
    trusted = server == VIGIL_SERVER or _integration_for(server) is not None
    if trusted and isinstance(typed, dict) and is_failure_kind(typed.get("kind")):
        owner = typed.get("owner")
        return MCPFailure(
            typed["kind"],
            str(typed.get("detail") or detail),
            owner if is_failure_owner(owner) else None,
        )
    return MCPFailure(UNDETERMINED, detail)


# A vendor's "no record" reply, per server: a complete negative answer, not a
# failure. Tied to the server because execute_mcp_tool also carries response
# actions, where a generic "not found" must stay a failure.
_NO_RECORD = {
    # fastmcp wraps the thrown Error: ...VirusTotal API error: File "<id>" not found
    "virustotal": re.compile(r'VirusTotal API error: \w+ "[^"]+" not found\s*$'),
    "shodan": re.compile(r"Shodan API error: No information available for that IP\.?$"),
}


def _no_record(server: str, detail: str) -> bool:
    pattern = _NO_RECORD.get(server)
    return bool(pattern and pattern.search(detail.strip()))


def _text_of(result: Dict[str, Any]) -> str:
    content = result.get("content")
    if isinstance(content, list):
        parts = [
            str(part.get("text", ""))
            for part in content
            if isinstance(part, dict) and part.get("text")
        ]
        if parts:
            return " ".join(parts)
    error = result.get("error")
    return error if isinstance(error, str) else "the server reported an error"


def _error_row(rows: Any) -> bool:
    if isinstance(rows, dict):
        return bool(rows.get("error"))
    if not isinstance(rows, list):
        return False
    return any(isinstance(row, dict) and row.get("error") for row in rows)


def _integration_for(server: str) -> Optional[str]:
    """The one integration that owns ``server``, or None."""
    from core.integrations._base.descriptor import iter_descriptors
    from core.integrations.mcp.surface import VIGIL_SERVER

    if server == VIGIL_SERVER:
        return None
    found = [
        descriptor.id
        for descriptor in iter_descriptors()
        if server in descriptor.mcp_server_names
    ]
    if len(found) != 1:
        return None
    return found[0]


def _note_lookup(server: str, rows: Any) -> None:
    """A successful read notes that integration, at most once a minute.

    A source scheduled collection polls ignores the note. Every other
    integration records the read as a success. A bad indicator is not a health
    signal, so an error row writes nothing. Nothing here raises into the tool
    call, and nothing from the row is logged.
    """
    try:
        if _error_row(rows):
            return
        source_id = _integration_for(server)
        if source_id is None:
            return
        now = time.monotonic()
        last = _lookup_noted.get(source_id)
        if last is not None and now - last < _LOOKUP_GAP:
            return
        _lookup_noted[source_id] = now
        task = asyncio.ensure_future(_write_lookup(source_id))
        _lookup_tasks.add(task)
        task.add_done_callback(_lookup_tasks.discard)
    except Exception:  # noqa: BLE001 - the tool result stands without its note
        logger.debug("Lookup health note skipped for %s", server)


async def _write_lookup(source_id: str) -> None:
    from core.integrations.health import polled_federation_id
    from core.storage.source_health import record_lookup

    try:
        await asyncio.to_thread(
            record_lookup, source_id, polled_federation_id(source_id) is not None
        )
    except Exception:  # noqa: BLE001
        logger.debug("Lookup health write skipped for %s", source_id)


def _opencti_share(server: str, tool: str) -> bool:
    """OpenCTI's ``opencti_share_case``, on its own server or an instance's."""
    from core.integrations.integration_bridge_service import base_of
    from core.integrations.opencti.client import SHARE_TOOL

    return tool == SHARE_TOOL and "opencti" in (server, base_of(server))


async def _share(server: str, args: Dict[str, Any]) -> Dict[str, Any]:
    # send() writes as the OpenCTI integration itself, so an instance's copy
    # (still classed and gated) refuses rather than send through another platform.
    if server != "opencti":
        return {"error": "only the OpenCTI integration itself sends a case"}
    from core.cases.opencti_send import share

    return await share(args)


# Returns (rows, handled). handled is False only when no active server carries
# the name, which is the caller's cue to report it as the defect it is -- a tool
# nothing implements is not a gap in visibility.
async def execute_mcp_tool(
    tool_name: str, args: Dict[str, Any], timeout_s: float, registry: "MCPRegistry"
) -> Tuple[Any, bool]:
    servers = registry.get_active_servers()
    if not servers:
        return None, False

    split = split_tool_name(tool_name, servers)
    if split is None:
        return None, False
    server, tool = split

    # Checked against what the server actually reports, so a name that merely
    # looks right does not open a call the far side will refuse.
    if tool_name not in registry.get_tool_names():
        return None, False

    from core.integrations.mcp.surface import VIGIL_SERVER

    if server == VIGIL_SERVER:
        # Vigil's own tools are functions in this process. Reaching them by
        # starting a second copy of Vigil and speaking down a pipe to it bought
        # isolation that was already spent: the HTTP surface is served by this
        # same app, so a Vigil that is down takes its tools with it either way.
        from core.integrations.mcp import in_process

        result = await in_process.call_tool(tool, args, timeout=timeout_s)
        # A handler not yet typed still returns a lone {"error": "..."} object,
        # which the error flag misses. Only a lone object counts: a list of
        # records, or a run's own error field inside one, is data. No kind says
        # whose it is, so it is undetermined.
        if not result.get("error"):
            detail = _returned_error(result)
            if detail:
                raise MCPFailure(UNDETERMINED, detail)
    elif _opencti_share(server, tool):
        # The send reads the case and the database, so the backend makes it; the
        # gate has already held it as the outside tool it is (#6960).
        result = await _share(server, args)
    else:
        from core.integrations.mcp.client import process_mcp_client

        client = process_mcp_client()
        if client is None:
            raise MCPFailure(
                UNAVAILABLE, f"{server} is configured but no client is running"
            )

        result = await client.call_tool(server, tool, args, timeout=timeout_s)
    if not isinstance(result, dict):
        rows: Any = [result]
    elif result.get("error"):
        failure = _typed(server, result)
        detail = _text_of(result)
        if failure.kind != UNDETERMINED or not _no_record(server, detail):
            raise failure
        # No "error" key, so the lookup is still noted as a healthy read. Its
        # status is no_record, never the not_found kind (an ID Vigil issued).
        rows = [
            {
                "status": "no_record",
                "found": False,
                "source": server,
                "tool": tool,
                "detail": detail,
            }
        ]
    else:
        rows = rows_from(result)
    _note_lookup(server, rows)
    return rows, True
