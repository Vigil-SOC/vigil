"""The Agent Builder's helpers beside /api/v1/agents (#4024).

An operator agent is read, saved and deleted through /api/v1/agents. Here: the
tool catalogue the drawer's needs picker reads, drafting a manifest from plain
English, investigate's plugin file as a starting point, the check a save runs,
forking a built-in's manifest into one of its own, and trying an unsaved
manifest on a past case or alert.
"""

import asyncio
import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from core.agents.agent_ai_generator import AgentAIGenerator
from core.agents.builtins import builtin_manifests
from core.agents.custom_agent_service import CustomAgentService
from core.agents.operator_manifest import (
    CheckUnavailable,
    ManifestRefused,
    vet_manifest,
)
from core.auth import tool_principal
from core.auth.permissions import permission_gate
from core.deps import provide_agent_ai, provide_mcp_registry, provide_workflows
from core.integrations.mcp.registry import MCPRegistry, refresh_from_client
from core.integrations.mcp.surface import VIGIL_SERVER
from core.llm.tool_schemas import ALL_TOOLS
from core.response.ceiling import asks_first
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.workflows.playbook_resolver import CAPABILITY_NAMES, candidates_for
from core.workflows.start_case import StartRefused, check_finding_open, check_named
from core.workflows.workflows_service import AGENT_TRY_PREFIX, WorkflowsService
from services.api.middleware.auth import get_current_active_user

logger = logging.getLogger(__name__)

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["custom-agents"],
    auth=Auth.REQUIRED,
)
service = CustomAgentService()

# A fork stores a manifest that runs load. Drafting does not save; both are automation.
_SETTINGS_WRITE = [permission_gate("automation.write")]
router.dependencies.append(permission_gate("automation.read"))


class GenerateAgentRequest(BaseModel):
    """First call: ``description`` only. Refinement: also the ``current_draft``
    manifest and ``feedback``."""

    description: str = Field(..., min_length=1)
    current_draft: Optional[str] = None
    feedback: Optional[str] = None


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
    effect class; a name missing there is not connected. ``tools`` lists the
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
    return {
        "capabilities": [
            {"name": name, "tools": [tool for _, tool in candidates_for(name)]}
            for name in CAPABILITY_NAMES
        ],
        "tools": tools,
        "changes": {
            n: "asks_first" if n in asking else "read_only" for n in sorted(rows)
        },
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
    """Draft (or refine) an operator manifest. Does not save.

    ``{"manifest": <yaml>}``, checked as a PUT /api/v1/agents/{id} would be. A
    draft the check refuses is a 422 carrying the reason; it is not returned.
    """
    result = await generator.generate(
        description=payload.description,
        current_draft=payload.current_draft,
        feedback=payload.feedback,
    )
    if not result.get("success"):
        raise HTTPException(
            status_code=422 if result.get("refused") else 502,
            detail=result.get("error") or "Agent generation failed",
        )
    return {"manifest": result["manifest"]}


@router.post(
    "/agents/{source_agent_id}/fork", status_code=201, dependencies=_SETTINGS_WRITE
)
def fork_agent(
    source_agent_id: str,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Fork a built-in into an operator manifest under ``custom-<id>``.

    The built-in's manifest text, with only its id rewritten: placeholders and
    comments survive. The built-in itself never changes.
    """
    text = builtin_manifests().get(source_agent_id)
    if text is None:
        raise HTTPException(
            status_code=404, detail=f"Built-in agent not found: {source_agent_id}"
        )
    return service.fork_builtin(
        source_agent_id, text, changed_by=str(current_user.user_id)
    )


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
    if bool(payload.case_id) == bool(payload.finding_id):
        raise HTTPException(
            status_code=400, detail="Name one case_id or one finding_id to try it on"
        )
    if payload.case_id:
        try:
            check_named(payload.case_id, False, open_only=True)
        except StartRefused as refused:
            raise HTTPException(refused.status, refused.detail) from None
    else:
        from core.storage.database_data_service import DatabaseDataService

        if not DatabaseDataService().get_finding(payload.finding_id):
            raise HTTPException(
                status_code=404, detail=f"Finding {payload.finding_id} not found"
            )
        try:
            check_finding_open(payload.finding_id)
        except StartRefused as refused:
            raise HTTPException(refused.status, refused.detail) from None
    try:
        await asyncio.to_thread(vet_manifest, payload.manifest, registry)
    except ManifestRefused as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except CheckUnavailable as exc:
        logger.warning("could not check a manifest to try: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="The agent service could not check the agent; try again",
        ) from exc

    target = (
        {"case_id": payload.case_id}
        if payload.case_id
        else {"finding_id": payload.finding_id}
    )
    result = await workflows.execute_workflow(
        AGENT_TRY_PREFIX,
        target,
        triggered_by=current_user.username,
        principal=tool_principal.mint(
            current_user.username,
            person_id=getattr(current_user, "principal_id", None)
            or getattr(current_user, "user_id", None),
            origin="person",
            ttl=tool_principal.RUN_TTL,
            sid=tool_principal.sid_of(http_request),
        ),
        trial_manifest=payload.manifest,
    )
    if not result.get("success"):
        raise HTTPException(
            status_code=422 if result.get("refused") else 503,
            detail=result.get("error") or "The try could not start",
        )
    return {"run_id": result["run_id"]}
