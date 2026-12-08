"""Operator agents — versioned contract surface (``/api/v1/agents``, #4023).

An operator agent is a plugin manifest stored on ``custom_agents``. A PUT runs
the one check every save path runs (``CustomAgentService.save_manifest``): a
refusal comes back as a 422 with its reason, its notes on the response.
``agent-run-<id>`` then runs it as an investigate run, starting at assist.

Not legacy-mounted: ``/api/agents`` is the console's agent catalogue, with
routes of its own under the same prefix.
"""

import logging
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError

from core.agents.custom_agent_service import (
    CustomAgentService,
    StaleEdit,
    request_via,
)
from core.agents.enablement import set_agent_enabled
from core.agents.operator_manifest import CheckUnavailable, ManifestRefused
from core.auth.current_user import get_current_user
from core.auth.permissions import permission_gate
from core.deps import provide_mcp_registry
from core.integrations.mcp.registry import MCPRegistry
from core.response.ceiling import CeilingRefusal, CeilingWriteError
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.workflows.agent_routes import remove_route

logger = logging.getLogger(__name__)

router = APIRouter()
router.dependencies.append(permission_gate("automation.read"))

ROUTER_META = RouterMeta(
    prefix="/api/v1/agents",
    tags=["agents"],
    auth=Auth.REQUIRED,
)

# A saved manifest's prompt and grants are loaded into runs.
_SETTINGS_WRITE = [permission_gate("automation.write")]
# Versioned, not frozen: the contract snapshot skips x-vigil-beta.
_BETA = {"openapi_extra": {"x-vigil-beta": True}}

service = CustomAgentService()


class AgentManifestBody(BaseModel):
    # The plugin manifest, as YAML text.
    manifest: str = Field(..., min_length=1)
    # The agent this one was started from: investigate or a saved custom- id.
    # Recorded as forked_from on create; ignored on replace.
    base: Optional[str] = None
    # The updated_at the caller opened. A replace of an agent saved since is a
    # 409 naming who saved it and when; without it the last save wins.
    updated_at: Optional[datetime] = None


class AgentManifestResponse(BaseModel):
    id: str
    description: str = ""
    needs: List[str] = Field(default_factory=list)
    skills: List[str] = Field(default_factory=list)
    # The stored manifest, byte for byte as it was PUT.
    manifest: str
    # The agent it was started from, recorded on its first save; null when none was.
    forked_from: Optional[str] = None
    # Who saved it last and from where (console, api, mcp); null for a save
    # recorded before the source was.
    saved_by: Optional[str] = None
    saved_via: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    # The current version's number; GET /{agent_id}/versions lists them all.
    version: Optional[int] = None


class AgentVersionResponse(BaseModel):
    agent_id: str
    version: int
    # The agent's updated_at when this version was saved.
    saved_at: datetime
    # Who saved it and from where (console, api, mcp); null when not recorded.
    saved_by: Optional[str] = None
    saved_via: Optional[str] = None


class AgentVersionListResponse(BaseModel):
    # Newest first, without files.
    versions: List[AgentVersionResponse] = Field(default_factory=list)
    count: int


class AgentVersionFileResponse(AgentVersionResponse):
    # The file as it was saved, byte for byte.
    manifest: str


class AgentManifestSaveResponse(AgentManifestResponse):
    # What the check noted and did not refuse, worded for a person.
    notes: List[str] = Field(default_factory=list)


class AgentManifestListResponse(BaseModel):
    agents: List[AgentManifestResponse] = Field(default_factory=list)
    count: int


def _refused(reason: str) -> HTTPException:
    return HTTPException(status_code=422, detail=reason)


@router.get("", response_model=AgentManifestListResponse)
def list_agents():
    agents = service.list_manifests()
    return {"agents": agents, "count": len(agents)}


@router.get("/{agent_id}", response_model=AgentManifestResponse)
def get_agent(agent_id: str):
    row = service.get_manifest(agent_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Agent not found: {agent_id}")
    return row


@router.get(
    "/{agent_id}/versions",
    response_model=AgentVersionListResponse,
    openapi_extra=_BETA["openapi_extra"],
)
def list_agent_versions(agent_id: str):
    """Every saved version of the agent, newest first, without files; a deleted
    agent's too. 404 only when it has none. Beta."""
    versions = service.list_versions(agent_id)
    if not versions:
        raise HTTPException(status_code=404, detail=f"No versions of {agent_id}")
    return {"versions": versions, "count": len(versions)}


@router.get(
    "/{agent_id}/versions/{version}",
    response_model=AgentVersionFileResponse,
    openapi_extra=_BETA["openapi_extra"],
)
def get_agent_version(agent_id: str, version: int):
    """One saved version with its exact file; a deleted agent's too. Beta.

    Rollback is saving this file again: it becomes the next version."""
    row = service.get_version(agent_id, version)
    if row is None:
        raise HTTPException(
            status_code=404, detail=f"No version {version} of {agent_id}"
        )
    return row


@router.put(
    "/{agent_id}",
    response_model=AgentManifestSaveResponse,
    dependencies=_SETTINGS_WRITE,
    responses={201: {"model": AgentManifestSaveResponse}},
)
def put_agent(
    agent_id: str,
    body: AgentManifestBody,
    request: Request,
    response: Response,
    registry: MCPRegistry = Depends(provide_mcp_registry),
    current_user: User = Depends(get_current_user),
):
    """Create or replace the operator agent ``agent_id`` with ``manifest``.

    201 on create, 200 on replace. 422 carries the check's first refusal, or a
    ``base`` that is neither investigate nor a saved custom agent; ``notes``
    what it noted and did not refuse. 409 when ``updated_at`` is sent and the
    agent was saved, or deleted, since.
    """
    try:
        row, created = service.save_manifest(
            agent_id,
            body.manifest,
            current_user,
            request_via(request),
            registry,
            base=body.base,
            opened=body.updated_at,
        )
    except ManifestRefused as exc:
        raise _refused(str(exc)) from exc
    except StaleEdit as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except CheckUnavailable as exc:
        logger.warning("could not check the manifest for %s: %s", agent_id, exc)
        raise HTTPException(
            status_code=503, detail="The agent service could not check the manifest"
        ) from exc
    except IntegrityError as exc:
        # Another PUT created the same id first.
        raise HTTPException(
            status_code=409, detail=f"{agent_id} was created meanwhile; PUT again"
        ) from exc
    except (CeilingRefusal, CeilingWriteError) as exc:
        # The new agent's assist tier was not written, so neither was the agent.
        logger.warning("could not start %s at assist: %s", agent_id, exc)
        raise HTTPException(
            status_code=503,
            detail="Its assist tier could not be written; nothing was saved",
        ) from exc
    response.status_code = 201 if created else 200
    return row


@router.delete("/{agent_id}", status_code=204, dependencies=_SETTINGS_WRITE)
def delete_agent(
    agent_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
):
    if not service.delete_agent(agent_id, changed_by=str(current_user.user_id)):
        raise HTTPException(status_code=404, detail=f"Agent not found: {agent_id}")
    # An id can be PUT again; a stale off entry would switch the new one off.
    if not set_agent_enabled(agent_id, True, str(current_user.user_id)):
        logger.warning("Could not clear disabled state for deleted agent %s", agent_id)
    # Its route goes too: left behind, it would send alerts to a new agent of this id.
    try:
        removed = remove_route(
            agent_id, str(current_user.user_id), request_via(request)
        )
    except Exception:
        removed = False
    if not removed:
        logger.error("Could not remove the route of deleted agent %s", agent_id)
    return Response(status_code=204)
