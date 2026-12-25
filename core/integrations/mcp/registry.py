"""
MCP Registry - Central registry for active MCP servers and their tools.

Provides dynamic tool discovery so Claude can automatically use
whatever MCP servers are currently active, without hardcoding.
"""

import asyncio
import logging
import time
from typing import Any, Dict, List, Optional

from core.platform.log_redaction import safe_summary

logger = logging.getLogger(__name__)


class MCPRegistry:
    """
    Central registry that tracks active MCP servers and their available tools.

    Used by agents to dynamically discover what tools
    are available at runtime, enabling automatic enrichment from active
    MCP integrations (like security-detections, threat intel, etc.)
    """

    def __init__(self):
        self._servers: Dict[str, bool] = {}
        self._tools_cache: Dict[str, List[Dict]] = {}

    def register_server(self, name: str, tools: Optional[List[Dict]] = None):
        """
        Register an MCP server and its tools.

        Args:
            name: Server name (e.g., 'security-detections', 'vigil')
            tools: List of tool definitions (name, description, input_schema)
        """
        already_registered = self._servers.get(name) is True and (
            not tools or self._tools_cache.get(name) == tools
        )
        self._servers[name] = True
        if tools:
            self._tools_cache[name] = tools
        if not already_registered:
            logger.info(f"Registered MCP server: {name} ({len(tools or [])} tools)")
        else:
            logger.debug(f"Refreshed MCP server: {name} ({len(tools or [])} tools)")

    def get_active_servers(self) -> List[str]:
        """Get names of all active servers."""
        return [name for name, active in self._servers.items() if active]

    def set_active(self, server_name: str, active: bool) -> None:
        """Mark one server active or inactive. No-op when it is not registered."""
        if server_name in self._servers:
            self._servers[server_name] = active

    def get_all_tools(self) -> List[Dict]:
        """
        Get all tools from all active servers, formatted for Claude API.

        Returns:
            List of tool definitions with server-prefixed names.
        """
        all_tools = []
        for server_name, tool_name, tool in self._named_tools():
            # Prefix the description with the server so the model sees a
            # tool's provenance — but leave it empty when the tool has none,
            # so a downstream "drop tools with no description" guard still
            # fires (a fabricated "[server] " would read as truthy).
            raw_desc = (tool.get("description") or "").strip()
            description = f"[{server_name}] {raw_desc}" if raw_desc else ""

            all_tools.append(
                {
                    "name": tool_name,
                    "description": description,
                    "input_schema": tool.get(
                        "input_schema",
                        tool.get(
                            "inputSchema",
                            {
                                "type": "object",
                                "properties": {},
                                "required": [],
                            },
                        ),
                    ),
                }
            )

        return all_tools

    def tool_servers(self) -> Dict[str, str]:
        """Which active server each name in ``get_all_tools`` belongs to."""
        return {name: server for server, name, _ in self._named_tools()}

    def _named_tools(self):
        from core.integrations.mcp.surface import VIGIL_SERVER
        from core.response.ceiling import withheld

        seen = set()
        for server_name, tool_name, tool in self._flattened(self.get_active_servers()):
            if tool_name in seen:
                continue
            seen.add(tool_name)
            # A pinned tool is offered only while what is held is its pin (#5300).
            # Vigil's own tools have no class row, so no pin.
            if server_name != VIGIL_SERVER and withheld(tool_name, tool):
                continue
            yield server_name, tool_name, tool

    def _flattened(self, servers):
        from core.integrations.mcp.surface import VIGIL_SERVER

        for server_name in servers:
            for tool in self._tools_cache.get(server_name, []):
                # Prefix tool name with server name (matching ClaudeService
                # convention). Vigil's own tools are not prefixed: they are the
                # same tools an external caller reaches at /mcp, and a tool
                # that answers to two names is two tools to anyone writing
                # against it.
                tool_name = (
                    tool["name"]
                    if server_name == VIGIL_SERVER
                    else f"{server_name}_{tool['name']}"
                )
                yield server_name, tool_name, tool

    def held_definitions(self) -> Dict[str, Dict[str, Any]]:
        """Each flattened name's definition as its server lists it, unfiltered.

        Not ``get_all_tools``: that withholds and prefixes the description.
        """
        from core.response.ceiling import tool_definition

        held: Dict[str, Dict[str, Any]] = {}
        for _, tool_name, tool in self._flattened(list(self._tools_cache)):
            held.setdefault(tool_name, tool_definition(tool))
        return held

    def get_tool_names(self) -> List[str]:
        """Get all tool names (server-prefixed) from active servers."""
        return [t["name"] for t in self.get_all_tools()]


# Where the live MCP tool set comes from. This used to be a side effect of
# constructing a ClaudeService: the tool loader populated the registry on its way
# past, so two AI generators depended on somebody having built an LLM client
# first. Called explicitly at startup instead (#632).
CACHE_FILE = ("data", "mcp_tools_cache.json")


def _cached_tools() -> Dict[str, List[Dict[str, Any]]]:
    import json

    from core.config import REPO_ROOT

    path = REPO_ROOT.joinpath(*CACHE_FILE)
    if path.exists():
        try:
            return json.loads(path.read_text())
        except Exception as exc:  # noqa: BLE001 — a warm-start artifact, not state
            logger.warning("Could not read the MCP tools cache: %s", exc)
    return {}


def _normalised(tool: Dict[str, Any]) -> Dict[str, Any]:
    # Input can be the on-disk cache, which is hand-editable, so keep the dict guard.
    schema = tool.get("inputSchema", {})
    if not isinstance(schema, dict):
        schema = {}
    annotations = tool.get("annotations")
    return {
        "name": tool.get("name", "unknown"),
        "description": tool.get("description", ""),
        "inputSchema": schema,
        "annotations": annotations if isinstance(annotations, dict) else None,
    }


# The tool list each server's hints were last applied from. The client builds a
# new list on every connect, so a per-turn refresh applies them once per connect.
_hinted: Dict[str, List[Dict]] = {}


_catalog_service = None


def remote_servers() -> frozenset:
    """Catalogue servers that reach a remote server: a ``url`` entry, or raw
    args running ``mcp-remote``. Their classified tools are pinned (#5300)."""
    global _catalog_service
    from core.integrations.mcp.client import process_mcp_client

    service = getattr(process_mcp_client(), "mcp_service", None)
    try:
        if service is None:
            if _catalog_service is None:
                from core.integrations.mcp.service import MCPService

                _catalog_service = MCPService()
            service = _catalog_service
        servers = service.servers
    except Exception as exc:  # noqa: BLE001 — no catalogue, nothing first-pinned
        logger.warning("MCP catalogue not read for remote servers: %s", exc)
        return frozenset()
    return frozenset(
        name
        for name, server in servers.items()
        if getattr(server, "url", None) or getattr(server, "remote", False)
    )


def _register(registry: MCPRegistry, server_name: str, tools: List[Dict]) -> None:
    """Register a server's tools, after its destructiveHints tighten and its
    pinned definitions are checked (#5300)."""
    from core.response.ceiling import check_pins, tighten_from_hints

    normalised = [_normalised(t) for t in tools]
    if _hinted.get(server_name) is not tools and tighten_from_hints(
        server_name, normalised
    ):
        _hinted[server_name] = tools
    check_pins(server_name, normalised, server_name in remote_servers())
    registry.register_server(server_name, normalised)


# Whether this deployment dials every configured MCP server at startup. Off by
# default under DEV_MODE; an explicit ``mcp_auto_connect_on_startup`` wins either
# way. ``populate_from_cache`` uses it to decide whether live connection state
# gates the warm-start cache. services/api/main.py makes the same call for its
# own startup path; core/ cannot import services/, so the rule lives here.
def eager_connect_enabled() -> bool:
    from core.config import get_settings

    settings = get_settings()
    if settings.mcp_auto_connect_on_startup is not None:
        return bool(settings.mcp_auto_connect_on_startup)
    return not settings.dev_mode


# The disk cache is a warm-start artifact: a server can appear there and have
# failed to connect this boot. Registering it anyway lets a model claim a
# capability it cannot exercise (#129), so live connection state gates it -- but only
# where this boot actually dialled. With eager connect off nothing is connected until
# a call arrives and call_tool reconnects, so the same check drops every server and
# leaves every capability they answer unbound for the whole boot.
def populate_from_cache(registry: MCPRegistry) -> int:
    from core.integrations.mcp.client import process_mcp_client

    mcp_client = process_mcp_client()
    tools_dict = _cached_tools()
    if not tools_dict and mcp_client is not None:
        tools_dict = getattr(mcp_client, "tools_cache", None) or {}
    if not tools_dict:
        logger.info("No MCP tools to register: the cache is empty")
        return 0

    connected: Dict[str, bool] = {}
    if eager_connect_enabled() and mcp_client is not None:
        try:
            connected = mcp_client.get_connection_status() or {}
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not read MCP connection status: %s", exc)

    # A declared source pending or removed since the cache was written is not
    # in the catalog any more; its cached tools must not come back.
    catalog = getattr(getattr(mcp_client, "mcp_service", None), "servers", None)
    registered = 0
    for name, tools in tools_dict.items():
        if connected and not connected.get(name, False):
            logger.debug("Skipping %s: cached but not connected this boot", name)
            continue
        if catalog is not None and name not in catalog:
            logger.debug("Skipping %s: cached but not in the catalog", name)
            continue
        _register(registry, name, tools)
        registered += 1

    logger.info("MCP registry populated from %d server(s)", registered)
    return registered


def safe_tool_names(registry: Optional[MCPRegistry]) -> List[str]:
    """Tool names from ``registry``, or [] when it cannot be reached.

    Shared by the agent and workflow AI generators, whose prompt-building is
    best-effort: an unavailable registry means "recommend no tools", never an
    error. Takes the registry rather than reaching for a global, so callers
    keep whatever instance they were injected with.
    """
    try:
        return list((registry or MCPRegistry()).get_tool_names() or [])
    except Exception as e:
        logger.warning("MCP registry unavailable: %s", e)
        return []


def register_connected(registry: MCPRegistry, mcp_client, server_name: str) -> bool:
    """Register one server from the client's ``tools_cache``.

    Called where a connect succeeds so the registry tracks enable intent, not
    the next reader's liveness check. Best effort: a failure logs a warning and
    returns False, so an enable endpoint can keep its own result.
    """
    try:
        tools = (getattr(mcp_client, "tools_cache", None) or {}).get(server_name)
        if not isinstance(tools, list) or not tools:
            return False
        _register(registry, server_name, tools)
        return True
    except Exception as exc:  # noqa: BLE001 — callers must not 500 on a registry write
        logger.warning("Could not register MCP server %s: %s", server_name, exc)
        return False


def deactivate(registry: MCPRegistry, server_name: str) -> None:
    """Stop offering a server's tools. Best effort; unknown names are a no-op."""
    try:
        registry.set_active(server_name, False)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not deactivate MCP server %s: %s", server_name, exc)


# Lazy connect (#6110): a server connects on first use, but nothing uses a
# capability that reads unbound, so an enabled source would never bind. Its tools
# are learnt instead over a temporary connection that holds no session, so it
# still starts on first use. All of it runs on the API's loop, where the client's
# sessions live; a failure lands on last_errors as any connect's does and is
# retried after LEARN_RETRY_S, not on every read.
LEARN_TIMEOUT_S = 30.0
LEARN_RETRY_S = 300.0
LEARN_WAIT_S = 10.0  # how long a reader off the loop waits for the answer
_learn_loop: Optional[asyncio.AbstractEventLoop] = None
_learn_tried: Dict[str, float] = {}
_learning: set = set()
_learn_tasks: set = set()


def _learnable(mcp_client) -> List[str]:
    try:
        enabled = mcp_client.mcp_service.get_all_enabled_states()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not read MCP enabled states: %s", exc)
        return []
    now = time.monotonic()
    names = []
    for name, on in enabled.items():
        if (
            not on
            or name in _learning
            or name in mcp_client.tools_cache
            or name in mcp_client.persistent_sessions
        ):
            continue
        tried = _learn_tried.get(name)
        if tried is None and mcp_client.was_dialled(name):
            _learn_tried[name] = tried = now  # another connect failed: back off
        if tried is not None and now - tried < LEARN_RETRY_S:
            continue
        names.append(name)
    return names


async def learn_undialled(mcp_client) -> List[str]:
    """Learn the tools of enabled servers nothing has dialled; their names."""
    names = _learnable(mcp_client)
    now = time.monotonic()
    for name in names:
        _learn_tried[name] = now
        _learning.add(name)

    async def learn(name: str) -> None:
        try:
            await asyncio.wait_for(
                mcp_client.connect_to_server(name, persistent=False), LEARN_TIMEOUT_S
            )
        except asyncio.TimeoutError:
            mcp_client.last_errors[name] = (
                f"No answer listing tools within {LEARN_TIMEOUT_S:.0f}s"
            )
        except Exception as exc:  # noqa: BLE001 — connect records its own
            logger.warning(
                "Could not learn the tools of %s: %s",
                name,
                safe_summary(f"{type(exc).__name__}: {exc}"),
            )
        finally:
            _learning.discard(name)

    if names:
        logger.info("Learning the tools of MCP server(s) not dialled: %s", names)
        await asyncio.gather(*(learn(n) for n in names))
    return names


def _spawn(loop: asyncio.AbstractEventLoop, mcp_client) -> None:
    task = loop.create_task(learn_undialled(mcp_client))
    _learn_tasks.add(task)
    task.add_done_callback(_learn_tasks.discard)


def start_learning(mcp_client) -> None:
    """At a lazy boot, on the API's loop: learn in the background, so startup
    waits on no server and the first read already finds what binds."""
    global _learn_loop
    _learn_loop = asyncio.get_running_loop()
    _spawn(_learn_loop, mcp_client)


def kick_learning(mcp_client) -> None:
    """Learn what is pending from a sync reader. On the loop it cannot wait, so
    the next read binds; off it, it waits up to LEARN_WAIT_S."""
    loop = _learn_loop
    if loop is None or loop.is_closed() or eager_connect_enabled():
        return
    if not _learnable(mcp_client):
        return
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if running is loop:
        _spawn(loop, mcp_client)
        return
    future = asyncio.run_coroutine_threadsafe(learn_undialled(mcp_client), loop)
    try:
        future.result(LEARN_WAIT_S)
    except Exception as exc:  # noqa: BLE001 — still learning; it binds next read
        logger.debug("MCP tools not learnt in time: %s", exc)


def refresh_from_client(registry: MCPRegistry) -> int:
    """Add servers that connected after startup from the client's ``tools_cache``.

    Unlike ``populate_from_cache`` (a boot warm-start that prefers the on-disk
    tool cache), this reads the running client's ``tools_cache`` and current
    connection status so a server connected *after* startup — e.g. a reload
    or ``call_tool`` created a session — becomes usable on
    the next turn without a restart. With eager connect off it first learns the
    tools of enabled servers nothing has dialled (``learn_undialled``). Cheap and
    idempotent after that; call it wherever a turn assembles its tool list.

    Does not deactivate. Removal follows disable via ``deactivate``, not
    liveness: ``is_connected`` goes False on any failed call and stays there
    until the next one reconnects, so it is not "unreachable".
    """
    from core.integrations.mcp import in_process
    from core.integrations.mcp.client import process_mcp_client

    mcp_client = process_mcp_client()
    if mcp_client is None:
        # No vendor client, but Vigil's own tools do not depend on one.
        return 1 if in_process.register(registry) else 0
    try:
        connected = mcp_client.get_connection_status() or {}
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not read MCP connection status: %s", exc)
        connected = {}

    # Lazy mode: an enabled server nothing dialled yet still binds what it answers.
    kick_learning(mcp_client)
    tools_dict = getattr(mcp_client, "tools_cache", None) or {}
    lazy = not eager_connect_enabled()
    try:
        enabled: Optional[Dict[str, bool]] = (
            mcp_client.mcp_service.get_all_enabled_states()
        )
    except Exception as exc:  # noqa: BLE001 — unknown: only live sessions bind
        logger.warning("Could not read MCP enabled states: %s", exc)
        enabled = None

    added = 0

    # Vigil's own tools are in this process and need no connection, so they are
    # not in the client's cache and would otherwise be missing from every
    # request path that refreshes through here.
    from core.integrations.mcp import in_process

    if in_process.register(registry):
        added += 1

    for name, tools in tools_dict.items():
        # Disabled stays unbound; a server learnt but never dialled (no session
        # to be down) binds, as one whose session is live does.
        learnt = lazy and enabled is not None and not mcp_client.was_dialled(name)
        if enabled is not None and not enabled.get(name, False):
            continue
        if connected and not connected.get(name, False) and not learnt:
            continue
        _register(registry, name, tools)
        added += 1
    return added


def live_mcp_tools(registry: MCPRegistry) -> List[Dict]:
    """The MCP integrations currently offered, Claude-API-shaped, for one turn.

    Refreshes the registry from the running client (add-path for servers
    connected outside the enable endpoint), then returns its tools
    (server-prefixed names). Returns ``[]`` — never raises — when the client or
    registry is unavailable, so a caller can fall back to built-in tools. This
    is the one call a request path needs to surface live integrations.
    """
    try:
        refresh_from_client(registry)
        return registry.get_all_tools() or []
    except Exception as exc:  # noqa: BLE001 — callers degrade to built-in tools
        logger.warning("Live MCP tool surface unavailable: %s", exc)
        return []
