"""The Agent Builder's helpers beside /api/v1/agents (#4024).

An operator agent is read, saved and deleted through /api/v1/agents. Here: the
tool catalogue the drawer's needs picker reads, drafting a manifest from plain
English, investigate's plugin file as a starting point, the check a save runs,
trying an unsaved manifest on a past case or alert, and the agent's alert route.
"""

import logging
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from core.agents.agent_ai_generator import AgentAIGenerator
from core.agents.custom_agent_service import (
    CustomAgentService,
    request_via,
    start_try,
)
from core.agents.operator_manifest import CheckUnavailable, ManifestRefused
from core.auth import tool_principal
from core.auth.permissions import deny_unless, permission_gate
from core.deps import provide_agent_ai, provide_mcp_registry, provide_workflows
from core.integrations.mcp.registry import MCPRegistry, refresh_from_client
from core.integrations.mcp.surface import VIGIL_SERVER
from core.llm.tool_schemas import ALL_TOOLS
from core.response.ceiling import asks_first, read_ceiling, tool_classes
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import User
from core.workflows import agent_routes, route_preview
from core.workflows.playbook_resolver import CAPABILITY_NAMES, candidates_for
from core.workflows.start_case import StartRefused
from core.workflows.workflows_service import WorkflowsService
from services.api.middleware.auth import get_current_active_user
from services.api.routers.autonomy import _loosen_gate

logger = logging.getLogger(__name__)

router = APIRouter()

# A stored effect class as the builder shows it; anything else is unknown.
_EFFECTS = {
    "read": "read",
    "read_unverified": "read",
    "reversible": "reversible",
    "irreversible": "irreversible",
}

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["custom-agents"],
    auth=Auth.REQUIRED,
)
service = CustomAgentService()

# The builder's helpers shape what runs load: automation.write, though most save nothing.
_SETTINGS_WRITE = [permission_gate("automation.write")]
router.dependencies.append(permission_gate("automation.read"))


class GenerateAgentRequest(BaseModel):
    """What should differ from ``base``, a whole manifest's text. Refining is the
    same call with the current text as ``base``."""

    description: str = Field(..., min_length=1)
    base: str = Field(..., min_length=1)


def _first_sentence(text: Optional[str]) -> str:
    text = " ".join((text or "").split())
    end = text.find(". ")
    return text if end == -1 else text[: end + 1]


@router.get("/agents/custom/_meta/tools")
def list_available_tools(
    registry: MCPRegistry = Depends(provide_mcp_registry),
) -> Dict[str, Any]:
    """Every tool an agent may be given, for the agent drawer's tool picker.

    ``catalog`` has one row per tool: its name, the server that serves it
    ("vigil" for Vigil's own) and the first sentence of its description.
    ``changes`` marks each of them read_only or asks_first from its stored
    effect class; a name missing there is not connected. ``effects`` maps each
    outside tool to ``read``, ``reversible``, ``irreversible`` or ``unknown``
    (unclassified); Vigil's own tools have no stored class and are left out of
    it rather than called unknown. ``tools`` lists the
    connected MCP tool names. ``capabilities`` are the other names a manifest's
    needs may hold, each with the tools that can answer it.

    Sources, in order of preference:
      1. Live MCP registry (populated when MCP servers connect at startup).
      2. Persistent tools cache file at ``data/mcp_tools_cache.json`` written
         on prior successful boots — covers the common dev case where not
         every MCP server happens to be reachable right now.
    """
    rows: Dict[str, Dict[str, str]] = {}
    try:
        # Boot only warms the registry from the on-disk cache, which a new install does
        # not have, so Vigil's own tools and any server connected since are added here.
        refresh_from_client(registry)
        servers = registry.tool_servers()
        for t in registry.get_all_tools():
            server = servers.get(t["name"], "other")
            # The registry prefixes each description with its server.
            description = (t.get("description") or "").removeprefix(f"[{server}] ")
            rows[t["name"]] = {
                "name": t["name"],
                "server": server,
                "description": _first_sentence(description),
            }
    except Exception as e:
        logger.warning(f"Could not load MCP tools from registry: {e}")

    # Fallback: read the persisted tools cache (same file ClaudeService loads).
    if not rows:
        try:
            import json
            from pathlib import Path

            cache_file = (
                Path(__file__).parent.parent.parent / "data" / "mcp_tools_cache.json"
            )
            if cache_file.exists():
                with open(cache_file, "r") as f:
                    tools_dict = json.load(f)
                for server_name, server_tools in (tools_dict or {}).items():
                    for t in server_tools or []:
                        name = t.get("name") if isinstance(t, dict) else None
                        if not name:
                            continue
                        name = f"{server_name}_{name}" if server_name else name
                        rows[name] = {
                            "name": name,
                            "server": server_name or "other",
                            "description": _first_sentence(t.get("description")),
                        }
                if rows:
                    logger.info(
                        f"Loaded {len(rows)} tool names from cache file (registry empty)"
                    )
        except Exception as e:
            logger.warning(f"Could not load MCP tool names from cache: {e}")
    tools = sorted(rows)

    # Vigil's built-in tools are always there, connected or not.
    for t in ALL_TOOLS:
        if t.get("name"):
            rows.setdefault(
                t["name"],
                {
                    "name": t["name"],
                    "server": VIGIL_SERVER,
                    "description": _first_sentence(t.get("description")),
                },
            )

    # What each tool does to the outside world, from its stored effect class.
    # A name missing here is not connected.
    asking = asks_first(rows)
    # Outside tools only: Vigil's own have no stored class, and unknown would read as can't undo.
    effects = {n: _EFFECTS.get(c, "unknown") for n, c in tool_classes(rows).items()}
    return {
        "capabilities": [
            {"name": name, "tools": [tool for _, tool in candidates_for(name)]}
            for name in CAPABILITY_NAMES
        ],
        "tools": tools,
        "changes": {
            n: "asks_first" if n in asking else "read_only" for n in sorted(rows)
        },
        "effects": dict(sorted(effects.items())),
        "catalog": sorted(
            rows.values(),
            key=lambda r: (r["server"] != VIGIL_SERVER, r["server"], r["name"]),
        ),
    }


class CheckAgentRequest(BaseModel):
    manifest: str = Field(..., min_length=1)


@router.get("/agents/custom/_starter", dependencies=_SETTINGS_WRITE)
def starter_agent() -> Dict[str, str]:
    """investigate's plugin file under the first free ``custom-investigate[-n]``,
    its roles block cut and comments kept: ``{id, manifest}``. Saves nothing."""
    try:
        return service.starter_manifest()
    except (OSError, RuntimeError) as exc:
        logger.warning("could not read the starter agent: %s", exc)
        raise HTTPException(
            status_code=503, detail="The investigation agent's file could not be read"
        ) from exc


@router.post("/agents/custom/check", dependencies=_SETTINGS_WRITE)
def check_agent(
    payload: CheckAgentRequest,
    registry: MCPRegistry = Depends(provide_mcp_registry),
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """The check a PUT /api/v1/agents/{id} runs: ``{ok, refusals, notes}``, each
    a sentence the console shows as it is. Saves nothing."""
    try:
        check = service.check_manifest(
            payload.manifest, registry, str(current_user.user_id)
        )
    except CheckUnavailable as exc:
        logger.warning("could not check a manifest: %s", exc)
        raise HTTPException(
            status_code=503, detail="The agent service could not check the manifest"
        ) from exc
    return {"ok": check.ok, "refusals": check.refusals, "notes": check.notes}


@router.post("/agents/custom/generate", dependencies=_SETTINGS_WRITE)
async def generate_custom_agent(
    payload: GenerateAgentRequest,
    generator: AgentAIGenerator = Depends(provide_agent_ai),
) -> Dict[str, Any]:
    """Draft changes to ``base``. Does not save.

    ``{"manifest", "changed"}``: ``base`` with only the top-level fields the
    model changed spliced in, every other line kept byte for byte, and the names
    of those fields. Checked as a PUT /api/v1/agents/{id} would be. A draft that
    removes a field, changes nothing or that the check refuses is a 422 carrying
    the reason; a model that can't answer (none set up, reply cut short) a 502.
    """
    result = await generator.generate(payload.description, payload.base)
    if not result.get("success"):
        raise HTTPException(
            status_code=422 if result.get("refused") else 502,
            detail=result.get("error") or "Agent generation failed",
        )
    return {"manifest": result["manifest"], "changed": result["changed"]}


class TryAgentRequest(BaseModel):
    """An unsaved manifest and the one past case or alert to try it on."""

    manifest: str = Field(..., min_length=1)
    case_id: Optional[str] = None
    finding_id: Optional[str] = None


@router.post(
    "/agents/custom/try",
    dependencies=[*_SETTINGS_WRITE, permission_gate("ai_chat.use")],
)
async def try_custom_agent(
    payload: TryAgentRequest,
    http_request: Request,
    registry: MCPRegistry = Depends(provide_mcp_registry),
    workflows: WorkflowsService = Depends(provide_workflows),
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, str]:
    """Run an unsaved manifest on one past case or alert. Returns ``{run_id}``.

    The try is an ordinary investigate run, ``agent-try-<run_id>``, bound to no
    case: it files nothing on the case, and every call that would change
    something is refused as "not taken in a try". Read it as any run, with
    GET /api/v1/agent-runs/{id} or MCP get_run. A try that can't start answers
    with why.
    """
    try:
        run_id = await start_try(
            payload.manifest,
            payload.case_id,
            payload.finding_id,
            registry,
            workflows,
            current_user.username,
            tool_principal.mint(
                current_user.username,
                person_id=getattr(current_user, "principal_id", None)
                or getattr(current_user, "user_id", None),
                origin="person",
                ttl=tool_principal.RUN_TTL,
                sid=tool_principal.sid_of(http_request),
            ),
        )
    except StartRefused as refused:
        raise HTTPException(refused.status, refused.detail) from None
    except ManifestRefused as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except CheckUnavailable as exc:
        logger.warning("could not check a manifest to try: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="The agent service could not check the agent; try again",
        ) from exc
    return {"run_id": run_id}


# ---------------------------------------------------------------- alert routes
# A route says which new alerts a custom agent takes (#5773). Saving one that is
# off is automation.write. Turning it on, widening it, taking critical alerts or
# moving a route that is on is a person's ai_autonomy.write, refused for a machine
# and while stopped; turning it off or narrowing it is ai_autonomy.stop.


class RouteBody(BaseModel):
    on: bool = False
    sources: List[str] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    severities: List[str] = Field(default_factory=list)
    title_words: List[str] = Field(default_factory=list)
    take_critical: bool = False
    command: Optional[str] = None


class RouteRules(BaseModel):
    sources: List[str] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    severities: List[str] = Field(default_factory=list)
    title_words: List[str] = Field(default_factory=list)
    take_critical: bool = False
    # Checked as a save would check it; it matches nothing.
    command: Optional[str] = None


class RoutePreviewBody(BaseModel):
    """``rules`` to try, or none for the saved route; ``days`` back from now."""

    rules: Optional[RouteRules] = None
    days: int = Field(route_preview.DEFAULT_DAYS, ge=1, le=route_preview.MAX_DAYS)


class RouteSwitch(BaseModel):
    on: bool


class RouteCritical(BaseModel):
    take_critical: bool


class RouteOrder(BaseModel):
    agent_ids: List[str]


def _stopped() -> bool:
    try:
        return read_ceiling().stopped
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Could not read the autonomy ceiling"
        ) from exc


def _save_route(
    agent_id: str,
    change: Callable[[Optional[Dict[str, Any]]], Optional[Dict[str, Any]]],
    session,
    current_user: User,
    http_request: Request,
) -> Optional[Dict[str, Any]]:
    """``agent_routes.save_route`` as the API's caller: a widening is a person's
    ``ai_autonomy.write`` through ``_loosen_gate``; a refusal is its status."""

    def gate(permission: str, what: Optional[str]) -> None:
        if permission == "ai_autonomy.write":
            _loosen_gate(current_user, session, what or "widen a route", _stopped())
        else:
            deny_unless(current_user.user_id, permission, session)

    try:
        return agent_routes.save_route(
            agent_id,
            change,
            session,
            str(current_user.user_id),
            request_via(http_request),
            gate,
        )
    except agent_routes.RouteRefused as refused:
        raise HTTPException(status_code=refused.status, detail=refused.reason) from (
            refused.__cause__
        )


def _route_or_404(route: Optional[Dict[str, Any]], agent_id: str) -> Dict[str, Any]:
    if route is None:
        raise HTTPException(status_code=404, detail=f"{agent_id} has no route")
    return route


@router.get("/agents/custom/routes")
def list_routes() -> Dict[str, Any]:
    """Every custom agent's route, in the order they are tried."""
    return {"routes": agent_routes.read_routes()}


@router.put("/agents/custom/routes/order")
def put_route_order(
    body: RouteOrder,
    http_request: Request,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Set the order routes are tried in: every routed agent's id, once each.
    Moving a route that is on, up or down, is a widening."""
    routes = agent_routes.read_routes(session, lock=True)
    by_id = {r["agent_id"]: r for r in routes}
    if sorted(body.agent_ids) != sorted(by_id):
        raise HTTPException(
            status_code=422,
            detail="Name every routed agent once: " + ", ".join(sorted(by_id)),
        )
    ordered = [by_id[i] for i in body.agent_ids]
    if agent_routes.reorder_widens(routes, ordered):
        _loosen_gate(current_user, session, "reorder routes that are on", _stopped())
    else:
        deny_unless(current_user.user_id, "automation.write", session)
    if ordered != routes and not agent_routes.write_routes(
        ordered,
        str(current_user.user_id),
        "Routes reordered",
        request_via(http_request),
        session,
    ):
        raise HTTPException(status_code=500, detail="Failed to save the order")
    return {"routes": ordered}


@router.get("/agents/custom/{agent_id}/route")
def get_route(agent_id: str) -> Dict[str, Any]:
    return _route_or_404(
        agent_routes.route_of(agent_routes.read_routes(), agent_id), agent_id
    )


@router.put("/agents/custom/{agent_id}/route")
def put_route(
    agent_id: str,
    body: RouteBody,
    http_request: Request,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Save the agent's whole route. A new route is tried after the others."""
    return _save_route(
        agent_id, lambda _old: body.model_dump(), session, current_user, http_request
    )


@router.post(
    "/agents/custom/{agent_id}/route/preview",
    dependencies=[*_SETTINGS_WRITE, permission_gate("findings.read")],
)
def preview_route(
    agent_id: str,
    body: Optional[RoutePreviewBody] = None,
    current_user: User = Depends(get_current_active_user),
    registry: MCPRegistry = Depends(provide_mcp_registry),
) -> Dict[str, Any]:
    """What the route would have taken over the last ``days`` (7 by default,
    1 to 90), tried as on at its place in the order (last when unsaved): the
    matching findings, where each went and which route wins it, critical and
    containment alerts, findings with no severity, the other routes that match,
    and the agent's check notes. Stores nothing; never required before a save.

    Reading matching findings requires ``findings.read``. Case destinations
    require ``cases.read`` and obey restricted-case reader ACLs.

    A ``custom-`` agent not saved yet is previewed when ``rules`` are sent, as
    if saved (``as_if_saved``): last, able to run, with no check notes. Sent
    rules (and ``command``) a save would refuse are a 422 with the save's
    reason, for a saved agent too."""
    body = body or RoutePreviewBody()
    try:
        return route_preview.preview_route(
            agent_id,
            body.rules.model_dump(exclude_none=True) if body.rules else None,
            body.days,
            registry,
            str(current_user.user_id),
        )
    except (agent_routes.RouteRefused, route_preview.PreviewRefused) as refused:
        raise HTTPException(status_code=refused.status, detail=refused.reason) from None


@router.put("/agents/custom/{agent_id}/route/on")
def switch_route(
    agent_id: str,
    body: RouteSwitch,
    http_request: Request,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Turn the agent's route on or off."""
    return _save_route(
        agent_id,
        lambda old: {**_route_or_404(old, agent_id), "on": body.on},
        session,
        current_user,
        http_request,
    )


@router.put("/agents/custom/{agent_id}/route/take-critical")
def set_take_critical(
    agent_id: str,
    body: RouteCritical,
    http_request: Request,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Let the route take critical and isolate/block alerts, or stop it."""
    return _save_route(
        agent_id,
        lambda old: {
            **_route_or_404(old, agent_id),
            "take_critical": body.take_critical,
        },
        session,
        current_user,
        http_request,
    )


@router.delete("/agents/custom/{agent_id}/route", status_code=204)
def delete_route(
    agent_id: str,
    http_request: Request,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
) -> Response:
    def remove(old):
        _route_or_404(old, agent_id)
        return None

    _save_route(agent_id, remove, session, current_user, http_request)
    return Response(status_code=204)
