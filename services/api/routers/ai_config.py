"""Per-component AI model assignment API (GH #89).

Endpoints (registered under /api/ai):
  GET    /config                 — all component → model assignments
  PUT    /config/{component}     — upsert one assignment
  DELETE /config/{component}     — clear one assignment (falls back to chat_default)
  GET    /models                 — aggregated model list across active providers
  GET    /models/{model_id}/info — capability + pricing detail for one model
  POST   /model-comparisons                — replay person-determined cases on candidates
  GET    /model-comparisons                — kept candidate results, newest first
  GET    /model-comparisons/{id}           — one comparison and its candidates
  POST   /model-comparisons/{id}/stop      — end a running comparison
  GET    /model-record           — each model's evidence per function (#6060)
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from core.auth.permissions import permission_gate
from core.deps import provide_agent_http
from core.llm.providers.registry import (
    COMPONENTS,
    ModelInfo,
    get_registry,
    is_valid_component,
)
from core.model_assignment import (
    AssignmentRefused,
    ComponentAssignmentUpdate,
    audit,
    audited,
    judge_on_commit,
    write_assignment,
)
from core.reporting.investigation_replay import (
    Candidate,
    begin,
    drive,
    read_comparison,
    read_results,
    stop,
)
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import AIModelConfig, User
from core.supervisory import model_record
from core.supervisory.model_record import ModelRecord
from services.api.middleware.auth import get_current_active_user

logger = logging.getLogger(__name__)
router = APIRouter()

# Which model a component calls is a platform setting, same as the Claude key.
_SETTINGS_WRITE = [permission_gate("platform.write")]
router.dependencies.append(permission_gate("platform.read"))

ROUTER_META = RouterMeta(
    prefix="/api/ai",
    tags=["ai-config"],
    auth=Auth.REQUIRED,
)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class ComponentAssignmentResponse(BaseModel):
    component: str
    provider_id: str
    model_id: str
    settings: Dict[str, Any] = Field(default_factory=dict)
    updated_by: Optional[str] = None
    updated_at: Optional[str] = None


class AIConfigResponse(BaseModel):
    components: List[str]
    assignments: Dict[str, ComponentAssignmentResponse]


class ModelInfoResponse(BaseModel):
    model_id: str
    provider_id: str
    provider_type: str
    display_name: str
    context_window: int
    input_cost_per_1k: float
    output_cost_per_1k: float
    supports_tools: bool
    supports_thinking: bool
    supports_vision: bool


class ModelsListResponse(BaseModel):
    models: List[ModelInfoResponse]


# ---------------------------------------------------------------------------
# Endpoints — config CRUD
# ---------------------------------------------------------------------------


@router.get("/config", response_model=AIConfigResponse)
def get_ai_config(db: UnitOfWorkSession):
    rows = db.query(AIModelConfig).all()
    assignments = {
        r.component: ComponentAssignmentResponse(
            component=r.component,
            provider_id=r.provider_id,
            model_id=r.model_id,
            settings=r.settings or {},
            updated_by=r.updated_by,
            updated_at=r.updated_at.isoformat() if r.updated_at else None,
        )
        for r in rows
    }
    return AIConfigResponse(components=list(COMPONENTS), assignments=assignments)


@router.put(
    "/config/{component}",
    response_model=ComponentAssignmentResponse,
    dependencies=_SETTINGS_WRITE,
)
def set_component_assignment(
    component: str,
    payload: ComponentAssignmentUpdate,
    db: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
):
    try:
        row = write_assignment(db, component, payload, str(current_user.user_id))
    except AssignmentRefused as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return ComponentAssignmentResponse(
        component=row.component,
        provider_id=row.provider_id,
        model_id=row.model_id,
        settings=row.settings or {},
        updated_by=row.updated_by,
        updated_at=row.updated_at.isoformat() if row.updated_at else None,
    )


@router.delete("/config/{component}", dependencies=_SETTINGS_WRITE)
def clear_component_assignment(
    component: str,
    db: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
):
    if not is_valid_component(component):
        raise HTTPException(status_code=400, detail=f"unknown component: {component}")
    row = db.get(AIModelConfig, component)
    if row is None:
        return {"component": component, "cleared": False}
    judge_on_commit(db, component)
    audit(db, component, "delete", audited(row), None, str(current_user.user_id))
    db.delete(row)
    return {"component": component, "cleared": True}


# ---------------------------------------------------------------------------
# Model comparison (#4389, #6058). Changes no assignment and no autonomy.
# ---------------------------------------------------------------------------


class ComparisonCandidate(BaseModel):
    provider_id: str
    model_id: str
    # Absent runs with no effort, never the recorded run's.
    effort: Optional[str] = None
    baseline: bool = False


class ComparisonStart(BaseModel):
    # Only investigation has person-determined ground truth to replay.
    component: str = Field(default="investigation", pattern="^investigation$")
    candidates: List[ComparisonCandidate] = Field(min_length=1)


class FalseCloseRow(BaseModel):
    case_id: str
    closure_category: str
    disposition: str
    evidence_opened: Optional[bool] = None


class ReplayCaseRow(BaseModel):
    case_id: str
    workflow_id: str
    # agreed, disagreed, abstained or skipped.
    outcome: Optional[str] = None
    disposition: Optional[str] = None
    skipped: Optional[str] = None
    summary: Optional[str] = None
    duration_ms: Optional[int] = None
    cost_usd: Optional[float] = None
    error: Optional[str] = None


class WorkflowReplayTally(BaseModel):
    total: int
    replayed: int
    skipped: int
    false_closes: int
    false_close_rate: Optional[float] = None
    false_close_wilson_low: Optional[float] = None
    false_close_wilson_high: Optional[float] = None
    agreed: int
    disagreed: int
    abstained: int
    agreement_rate: Optional[float] = None
    agreement_wilson_low: Optional[float] = None
    agreement_wilson_high: Optional[float] = None


class InvestigationReplayResponse(BaseModel):
    """One candidate's kept result."""

    id: int
    comparison_id: str
    status: str
    reason: Optional[str] = None
    provider_id: str
    provider_type: Optional[str] = None
    provider_class: Optional[str] = None
    model_id: str
    effort: Optional[str] = None
    model_digest: Optional[str] = None
    vigil_version: Optional[str] = None
    baseline: bool = False
    started_by: str
    started_at: str
    updated_at: str
    total: int
    replayed: int
    skipped: int
    false_closes: int
    false_close_rate: Optional[float] = None
    false_close_wilson_low: Optional[float] = None
    false_close_wilson_high: Optional[float] = None
    agreed: int
    disagreed: int
    abstained: int
    agreement_rate: Optional[float] = None
    agreement_wilson_low: Optional[float] = None
    agreement_wilson_high: Optional[float] = None
    cost_usd: float
    false_close: List[FalseCloseRow]
    by_workflow: Dict[str, WorkflowReplayTally] = {}
    cases: List[ReplayCaseRow] = []


class ModelComparisonResponse(BaseModel):
    comparison_id: str
    started_by: str
    started_at: str
    running: bool
    candidates: List[InvestigationReplayResponse]


class ModelComparisonResults(BaseModel):
    results: List[InvestigationReplayResponse]


@router.post(
    "/model-comparisons",
    response_model=ModelComparisonResponse,
    dependencies=_SETTINGS_WRITE,
)
def start_model_comparison(
    payload: ComparisonStart,
    background: BackgroundTasks,
    db: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
    agent_http: httpx.AsyncClient = Depends(provide_agent_http),
):
    candidates = [Candidate(**c.model_dump()) for c in payload.candidates]
    public, cases, planned = begin(db, candidates, str(current_user.user_id))
    background.add_task(drive, agent_http, public["comparison_id"], cases, planned)
    return public


@router.get("/model-comparisons", response_model=ModelComparisonResults)
def list_model_comparison_results(
    db: UnitOfWorkSession,
    model_id: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
):
    return {"results": read_results(db, model_id, status, limit)}


@router.get(
    "/model-comparisons/{comparison_id}", response_model=ModelComparisonResponse
)
def get_model_comparison(comparison_id: str, db: UnitOfWorkSession):
    return read_comparison(db, comparison_id)


@router.post(
    "/model-comparisons/{comparison_id}/stop",
    response_model=ModelComparisonResponse,
    dependencies=_SETTINGS_WRITE,
)
def stop_model_comparison(comparison_id: str, db: UnitOfWorkSession):
    return stop(db, comparison_id)


# ---------------------------------------------------------------------------
# Model record (#6060). Reads only; works with the supervisory model off.
# ---------------------------------------------------------------------------


@router.get("/model-record", response_model=ModelRecord)
async def get_model_record():
    """Each model's evidence for investigation and triage, from reads that exist."""
    return await model_record.public()


# ---------------------------------------------------------------------------
# Endpoints — model discovery
# ---------------------------------------------------------------------------


@router.get("/models", response_model=ModelsListResponse)
async def list_models():
    registry = get_registry()
    models: List[ModelInfo] = await registry.list_available_models()
    return ModelsListResponse(models=[ModelInfoResponse(**m.to_dict()) for m in models])


@router.get("/models/{model_id}/info", response_model=ModelInfoResponse)
async def get_model_info(model_id: str, provider_id: Optional[str] = None):
    registry = get_registry()
    # Find the provider for this model. If provider_id is given, trust it;
    # otherwise pick the first active provider that offers the model in its
    # live list (or matches a catalog entry).
    all_models = await registry.list_available_models()
    match: Optional[ModelInfo] = None
    for m in all_models:
        if m.model_id == model_id and (
            provider_id is None or m.provider_id == provider_id
        ):
            match = m
            break
    if match is None:
        raise HTTPException(status_code=404, detail=f"model not found: {model_id}")
    return ModelInfoResponse(**match.to_dict())
