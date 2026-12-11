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
    FALLBACK_KEY,
    ModelInfo,
    catalogue_of,
    get_registry,
    is_valid_component,
)
from core.llm.target import blank_model
from core.reporting.investigation_replay import (
    Candidate,
    begin,
    drive,
    read_comparison,
    read_results,
    stop,
)
from core.response.ceiling import investigation_model, judge_after_commit
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.config_service import write_config_audit
from core.storage.models import AIModelConfig, LLMProviderConfig, User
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


class ComponentAssignmentUpdate(BaseModel):
    provider_id: str
    model_id: str
    settings: Dict[str, Any] = Field(default_factory=dict)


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


def _pair(row: Optional[AIModelConfig]) -> Optional[Dict[str, str]]:
    """What the audit diffs: provider and model, plus the fallback when set."""
    if row is None:
        return None
    pair = {"provider_id": row.provider_id, "model_id": row.model_id}
    fallback = blank_model((row.settings or {}).get(FALLBACK_KEY))
    if fallback:
        pair[FALLBACK_KEY] = fallback
    return pair


def _settings_with_fallback(
    payload: ComponentAssignmentUpdate, row: Optional[AIModelConfig]
) -> Dict[str, Any]:
    """The settings to store. A payload that omits the fallback keeps the stored
    one (so a model-only PUT can't wipe it) unless the provider changed, which
    would make it cross-provider. An explicit null or blank clears it."""
    settings = dict(payload.settings)
    if FALLBACK_KEY in settings:
        fallback = blank_model(settings[FALLBACK_KEY])
    elif row is not None and row.provider_id == payload.provider_id:
        fallback = blank_model((row.settings or {}).get(FALLBACK_KEY))
    else:
        fallback = None
    # Never cross-provider, even when the payload carries one.
    if row is not None and row.provider_id != payload.provider_id:
        fallback = None
    # A model change can land on the stored fallback; that's no fallback at all.
    if fallback == payload.model_id and FALLBACK_KEY not in payload.settings:
        fallback = None
    settings.pop(FALLBACK_KEY, None)
    if fallback:
        if fallback == payload.model_id:
            raise HTTPException(
                status_code=400, detail="fallback must differ from the model"
            )
        known = catalogue_of(payload.provider_id)
        if known and fallback not in known:
            raise HTTPException(
                status_code=400,
                detail=f"provider {payload.provider_id} cannot serve {fallback}",
            )
        settings[FALLBACK_KEY] = fallback
    return settings


def _audit(
    db: Any,
    component: str,
    action: str,
    before: Optional[Dict[str, str]],
    after: Optional[Dict[str, str]],
    actor: str,
) -> None:
    """One audit entry on the request's session, so it commits or rolls back
    with the change (ConfigService.record_audit opens its own session)."""
    write_config_audit(
        db,
        config_type="ai_model",
        config_key=component,
        action=action,
        old_value=before,
        new_value=after,
        changed_by=actor,
    )


# The rows the investigation model resolves through (it inherits chat_default).
_INVESTIGATION_ROWS = ("investigation", "chat_default")


def _judge_on_commit(db: Any, component: str) -> None:
    """After the write commits, judge Act workflows if the investigation model
    moved. Captures the model in force now; never fails the write."""
    if component not in _INVESTIGATION_ROWS:
        return
    try:
        judge_after_commit(db, investigation_model())
    except Exception:  # noqa: BLE001
        logger.exception("model change judgement not scheduled for %s", component)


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


class AssignmentRefused(Exception):
    """A write the assignment refuses on its own terms: an unknown component, or
    a provider that is missing or inactive."""


def write_assignment(
    db: Any, component: str, payload: ComponentAssignmentUpdate, user: User
) -> AIModelConfig:
    """Save ``component`` as ``payload`` on ``db``: the one write AI models and
    the supervisory page share. Schedules the Act judgement for after the
    commit, writes the audit entry with the row, and leaves the commit to the
    caller. Raises ``AssignmentRefused``."""
    if not is_valid_component(component):
        raise AssignmentRefused(f"unknown component: {component}")
    provider = db.get(LLMProviderConfig, payload.provider_id)
    if provider is None:
        raise AssignmentRefused(f"provider not found: {payload.provider_id}")
    if not provider.is_active:
        raise AssignmentRefused(f"provider {payload.provider_id} is not active")

    _judge_on_commit(db, component)
    actor = str(user.user_id)
    row = db.get(AIModelConfig, component)
    before = _pair(row)
    settings = _settings_with_fallback(payload, row)
    if row is None:
        row = AIModelConfig(
            component=component,
            provider_id=payload.provider_id,
            model_id=payload.model_id,
            settings=settings,
            updated_by=actor,
        )
        db.add(row)
    else:
        row.provider_id = payload.provider_id
        row.model_id = payload.model_id
        row.settings = settings
        row.updated_by = actor
    after = _pair(row)
    if before != after:
        _audit(db, component, "update" if before else "create", before, after, actor)
    # Flush so server-side defaults (updated_at) land before we read them back;
    # the caller's unit of work owns the commit.
    db.flush()
    db.refresh(row)
    return row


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
        row = write_assignment(db, component, payload, current_user)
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
    _judge_on_commit(db, component)
    _audit(db, component, "delete", _pair(row), None, str(current_user.user_id))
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
