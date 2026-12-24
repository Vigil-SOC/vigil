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
  GET    /model-comparisons/schedule       — the scheduled window and its last outcome
  PUT    /model-comparisons/schedule       — set or clear the window (#6078)
  GET    /personal-data-masking  — whether model input is masked of personal data (#7002)
  PUT    /personal-data-masking  — switch it on or off
  GET    /model-record           — each model's evidence per function (#6060)
  GET    /route-profiles         — each served route's request shapes and what was learned (#6334)
  POST   /route-profiles/validate — check site-layer text against the profile format
  PUT    /route-profiles         — replace the site layer from text
  PUT    /route-profiles/entries — set one kind of one site entry
  DELETE /route-profiles/entries — discard a site entry, or one of its kinds
  POST   /route-profiles/learned/promote — write a learned step-down into the site layer
  DELETE /route-profiles/learned — clear a learned step-down
"""

from __future__ import annotations

import copy
import logging
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import text

from core.agents.custom_agent_service import request_via
from core.auth.permissions import permission_gate
from core.deps import provide_agent_http
from core.intent import COMPARE_STORE, window_text
from core.llm import target
from core.llm.security import PERSONAL_DATA_KEY, forget_personal_data_setting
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
from core.reporting import scheduled_comparison
from core.reporting.investigation_replay import (
    Candidate,
    InvestigationReplayResponse,
    SideBySideResponse,
    begin,
    compare_results,
    drive,
    read_comparison,
    read_results,
    stop,
)
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.config_service import get_config_service, write_config_audit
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
    settings: Dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Free-form per-assignment settings: effort, fallback_model_id, and "
            "fallback_provider_id (the fallback's provider row; absent is this "
            "row's own provider)."
        ),
    )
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


class LastWindow(BaseModel):
    opened: Optional[str] = None
    at: Optional[str] = None
    # started, nothing_old or running
    outcome: Optional[str] = None
    comparison_id: Optional[str] = None


class ComparisonSchedule(BaseModel):
    # "HH:MM-HH:MM" UTC; "" is no window (off).
    window: str = ""
    last_started_at: Optional[str] = None
    last_comparison_id: Optional[str] = None
    last_window: Optional[LastWindow] = None


class ComparisonScheduleUpdate(BaseModel):
    window: str = Field(default="", max_length=32)


# Declared before /{comparison_id} so "schedule" is not read as an id.
@router.get("/model-comparisons/schedule", response_model=ComparisonSchedule)
def get_comparison_schedule():
    return scheduled_comparison.status()


@router.put(
    "/model-comparisons/schedule",
    response_model=ComparisonSchedule,
    dependencies=_SETTINGS_WRITE,
)
def set_comparison_schedule(
    payload: ComparisonScheduleUpdate,
    request: Request,
    current_user: User = Depends(get_current_active_user),
):
    """Neither tighter nor looser: wider, narrower and none are the admin's choice."""
    try:
        window = window_text(payload.window)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if not get_config_service(str(current_user.user_id)).set_system_config(
        key=COMPARE_STORE,
        value={"window": window},
        description="Scheduled model comparisons' daily UTC window",
        config_type="model_comparison",
        change_reason=f"compare.window={window or 'none'}",
        via=request_via(request),
    ):
        raise HTTPException(status_code=500, detail="the window was not saved")
    return scheduled_comparison.status()


class PersonalDataMasking(BaseModel):
    enabled: bool


@router.get("/personal-data-masking", response_model=PersonalDataMasking)
def get_personal_data_masking():
    try:
        row = get_config_service().read_system_config(PERSONAL_DATA_KEY) or {}
    except Exception:
        logger.exception("personal-data masking setting could not be read")
        raise HTTPException(
            status_code=503, detail="the setting could not be read"
        ) from None
    return PersonalDataMasking(enabled=row.get("enabled") is True)


@router.put(
    "/personal-data-masking",
    response_model=PersonalDataMasking,
    dependencies=_SETTINGS_WRITE,
)
def set_personal_data_masking(
    payload: PersonalDataMasking,
    request: Request,
    current_user: User = Depends(get_current_active_user),
):
    """Install-wide: payment cards, IBANs and US SSNs out of model input (#7002)."""
    if not get_config_service(str(current_user.user_id)).set_system_config(
        key=PERSONAL_DATA_KEY,
        value={"enabled": payload.enabled},
        description="Mask payment cards, IBANs and US SSNs in model input",
        config_type="llm",
        change_reason=f"personal_data_masking={'on' if payload.enabled else 'off'}",
        via=request_via(request),
    ):
        raise HTTPException(status_code=500, detail="the setting was not saved")
    forget_personal_data_setting()
    return payload


# Declared before /{comparison_id} so "side-by-side" is not read as an id.
@router.get("/model-comparisons/side-by-side", response_model=SideBySideResponse)
def compare_model_results(
    db: UnitOfWorkSession,
    ids: List[int] = Query(..., description="Two or more kept result ids"),
):
    return compare_results(db, ids)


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
# Route profiles (#6334): the request shapes each served route takes, the site
# layer an admin writes over the shipped one, and what the agent learned.
# ---------------------------------------------------------------------------

# A step-down lapses this long after it was last seen (wire.ts DOWNGRADE_MS).
_LAPSE_S = 600


class ShippedBeside(BaseModel):
    value: Any
    claim: Optional[str] = None


class ProfileShape(BaseModel):
    kind: str
    value: Any
    layer: str  # site, shipped or default
    claim: Optional[str] = None
    # Set on a site entry: what the shipped layer says for this route, when it differs.
    shipped: Optional[ShippedBeside] = None


class LearnedStepDown(BaseModel):
    kind: str
    shape: str
    status: int
    worker: str
    first_seen: str
    last_seen: str
    count: int
    # A row that has not lapsed: the route is running on it.
    active: bool


class RouteView(BaseModel):
    route: str
    provider: str
    model: str
    components: List[str]
    profile: List[ProfileShape]
    learned: List[LearnedStepDown]
    on_step_down: bool


class SiteEntryView(BaseModel):
    provider: str
    model: str
    # Matches no route the site serves: shown, never applied.
    unmatched: bool
    shapes: List[ProfileShape]


class RouteProfilesView(BaseModel):
    # Each kind's allowed values, the default first.
    kinds: Dict[str, List[Any]]
    # Set when the site layer could not be used: routes run on shipped.
    site_error: Optional[str] = None
    site_text: str = ""
    site_entries: List[SiteEntryView]
    routes: List[RouteView]
    served_total: int
    # Set when the learned table could not be read.
    learned_error: Optional[str] = None


class SiteText(BaseModel):
    text: str = Field(max_length=100_000)


class SiteValidation(BaseModel):
    ok: bool
    error: Optional[str] = None


class SiteEntrySet(BaseModel):
    provider: str = Field(min_length=1, max_length=200)
    model: str = Field(min_length=1, max_length=300)
    kind: str
    value: Any
    claim: Optional[str] = Field(default=None, max_length=500)


class LearnedRef(BaseModel):
    wire_model: str
    kind: str


_SITE_CLAIM = "Set by an administrator in Settings."


def _shapes(profile: Dict[str, Any]) -> List[ProfileShape]:
    return [
        ProfileShape(kind=k, value=v["value"], layer=v["layer"], claim=v.get("claim"))
        for k, v in profile.items()
    ]


def _beside(
    shapes: List[ProfileShape], provider: str, model: str
) -> List[ProfileShape]:
    """Each site shape with the shipped value for the route, where it differs."""
    shipped = target.shipped_profile(provider, model)
    for s in shapes:
        there = shipped[s.kind]
        if (
            s.layer == "site"
            and there["layer"] == "shipped"
            and there["value"] != s.value
        ):
            s.shipped = ShippedBeside(value=there["value"], claim=there.get("claim"))
    return shapes


def _split(wire_model: str) -> tuple:
    """Bifrost's ``<provider>/<model>``: split on the first slash."""
    provider, _, model = wire_model.partition("/")
    return provider, model


def _read_site() -> target.SiteLayer:
    return target.site_layer(fresh=True)


def _write_site(
    entries: List[Dict[str, Any]], reason: str, request: Request, user: User
) -> None:
    """Validate and save the whole site layer through the config service, which
    records who changed it, then drop this process's cached read."""
    try:
        checked = target.check_site_entries(entries)
    except target.RouteProfileError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if not get_config_service(str(user.user_id)).set_system_config(
        key=target.SITE_KEY,
        value={"entries": checked},
        description="Route profiles the admin set over the shipped ones",
        config_type="route_profile",
        change_reason=reason,
        via=request_via(request),
    ):
        raise HTTPException(status_code=500, detail="the site layer was not saved")
    target.drop_site_cache()


def _editable_site() -> List[Dict[str, Any]]:
    site = _read_site()
    if site.error:
        raise HTTPException(
            status_code=409,
            detail=f"The site layer can't be read ({site.error}). Replace it as text.",
        )
    return copy.deepcopy([dict(e) for e in site.entries])


def _with_shape(
    entries: List[Dict[str, Any]],
    provider: str,
    model: str,
    kind: str,
    value: Any,
    claim: str,
) -> None:
    key = (provider.strip(), model.strip().lower())
    entry = next((e for e in entries if (e["provider"], e["model"]) == key), None)
    if entry is None:
        entry = {"provider": key[0], "model": key[1], "shapes": {}}
        entries.append(entry)
    entry["shapes"][kind] = {"value": value, "claim": claim}


async def _served_routes(db) -> Dict[str, Dict[str, Any]]:
    """Every ``<provider_type>/<model>`` the site serves: the component
    assignments and the active providers' models (the learned rows' wire models
    are added by the caller)."""
    routes: Dict[str, Dict[str, Any]] = {}

    def add(provider: str, model: str, component: Optional[str] = None) -> None:
        r = routes.setdefault(
            f"{provider}/{model}",
            {"provider": provider, "model": model, "components": []},
        )
        if component and component not in r["components"]:
            r["components"].append(component)

    try:
        for m in await get_registry().list_available_models():
            add(m.provider_type, m.model_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("route profiles: the model list is unavailable: %s", exc)
    types = dict(
        db.query(LLMProviderConfig.provider_id, LLMProviderConfig.provider_type)
    )
    for a in db.query(AIModelConfig).all():
        if a.provider_id in types:
            add(types[a.provider_id], a.model_id, a.component)
    return routes


def _learned_rows(db) -> List[Any]:
    return db.execute(
        text(
            "SELECT wire_model, kind, shape, status, worker, first_seen, last_seen, count, "
            "EXTRACT(EPOCH FROM now() - last_seen)::float8 AS age_s "
            "FROM agent_route_step_downs ORDER BY wire_model, kind"
        )
    ).fetchall()


@router.get("/route-profiles", response_model=RouteProfilesView)
async def get_route_profiles(
    db: UnitOfWorkSession,
    every_route: bool = Query(
        default=False,
        alias="all",
        description="Every served route, not only those in use or with an entry",
    ),
):
    """Each served route's effective profile and learned step-downs, the site layer
    and the entries of it that match no served route."""
    site = _read_site()
    routes = await _served_routes(db)
    learned_error: Optional[str] = None
    rows: List[Any] = []
    try:
        # A savepoint, so a table this role may not read leaves the rest of the page.
        with db.begin_nested():
            rows = _learned_rows(db)
    except Exception as exc:  # noqa: BLE001
        logger.warning("route profiles: the learned table is unreadable: %s", exc)
        learned_error = "The learned step-downs could not be read."
    learned: Dict[str, List[LearnedStepDown]] = {}
    for r in rows:
        provider, model = _split(r.wire_model)
        routes.setdefault(
            r.wire_model, {"provider": provider, "model": model, "components": []}
        )
        learned.setdefault(r.wire_model, []).append(
            LearnedStepDown(
                kind=r.kind,
                shape=r.shape,
                status=r.status,
                worker=r.worker,
                first_seen=r.first_seen.isoformat(),
                last_seen=r.last_seen.isoformat(),
                count=r.count,
                active=r.age_s < _LAPSE_S,
            )
        )

    views: List[RouteView] = []
    for wire, r in routes.items():
        profile = target.route_profile(r["provider"], r["model"], site)
        mine = learned.get(wire, [])
        declared = any(v["layer"] != "default" for v in profile.values())
        if not (every_route or r["components"] or mine or declared):
            continue
        views.append(
            RouteView(
                route=wire,
                provider=r["provider"],
                model=r["model"],
                components=sorted(r["components"]),
                profile=_beside(_shapes(profile), r["provider"], r["model"]),
                learned=mine,
                on_step_down=any(s.active for s in mine),
            )
        )
    # Routes in use first, then those that run on a step-down, then by name.
    views.sort(key=lambda v: (not v.components, not v.on_step_down, v.route))

    entries = [
        SiteEntryView(
            provider=e["provider"],
            model=e["model"],
            unmatched=not any(
                target.entry_matches(e, r["provider"], r["model"])
                for r in routes.values()
            ),
            shapes=_beside(
                _shapes({k: {**v, "layer": "site"} for k, v in e["shapes"].items()}),
                e["provider"],
                target.literal_name(e["model"]),
            ),
        )
        for e in site.entries
    ]
    return RouteProfilesView(
        kinds={k: list(v) for k, v in target.PROFILE_KINDS.items()},
        site_error=site.error,
        site_text=target.site_text(site.entries),
        site_entries=entries,
        routes=views,
        served_total=len(routes),
        learned_error=learned_error,
    )


@router.post("/route-profiles/validate", response_model=SiteValidation)
def validate_route_profiles(payload: SiteText):
    """The profile format's verdict on site-layer text, for the editor to show
    before it saves. Writes nothing."""
    try:
        target.parse_site_text(payload.text)
    except target.RouteProfileError as exc:
        return SiteValidation(ok=False, error=str(exc))
    return SiteValidation(ok=True)


@router.put(
    "/route-profiles", response_model=SiteValidation, dependencies=_SETTINGS_WRITE
)
def replace_route_profiles(
    payload: SiteText,
    request: Request,
    current_user: User = Depends(get_current_active_user),
):
    """Replace the whole site layer from text."""
    try:
        entries = target.parse_site_text(payload.text)
    except target.RouteProfileError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    _write_site(
        entries, f"site layer replaced ({len(entries)} entries)", request, current_user
    )
    return SiteValidation(ok=True)


@router.put(
    "/route-profiles/entries",
    response_model=SiteValidation,
    dependencies=_SETTINGS_WRITE,
)
def set_route_profile_entry(
    payload: SiteEntrySet,
    request: Request,
    current_user: User = Depends(get_current_active_user),
):
    """Declare one kind for one route (or pattern) in the site layer."""
    entries = _editable_site()
    _with_shape(
        entries,
        payload.provider,
        payload.model,
        payload.kind,
        payload.value,
        (payload.claim or "").strip() or _SITE_CLAIM,
    )
    _write_site(
        entries,
        f"set {payload.provider}/{payload.model} {payload.kind}={payload.value}",
        request,
        current_user,
    )
    return SiteValidation(ok=True)


@router.delete(
    "/route-profiles/entries",
    response_model=SiteValidation,
    dependencies=_SETTINGS_WRITE,
)
def discard_route_profile_entry(
    request: Request,
    provider: str,
    model: str,
    kind: Optional[str] = None,
    current_user: User = Depends(get_current_active_user),
):
    """Discard a site entry, or one kind of it: the shipped entry returns."""
    entries = _editable_site()
    key = (provider.strip(), model.strip().lower())
    entry = next((e for e in entries if (e["provider"], e["model"]) == key), None)
    if entry is None or (kind is not None and kind not in entry["shapes"]):
        raise HTTPException(status_code=404, detail="no such site entry")
    if kind is None:
        entries.remove(entry)
    else:
        del entry["shapes"][kind]
        if not entry["shapes"]:
            entries.remove(entry)
    _write_site(
        entries,
        f"discarded {provider}/{model} {kind or 'entry'}",
        request,
        current_user,
    )
    return SiteValidation(ok=True)


def _learned_row(db, wire_model: str, kind: str):
    return db.execute(
        text(
            "SELECT shape, status, count FROM agent_route_step_downs "
            "WHERE wire_model = :w AND kind = :k"
        ),
        {"w": wire_model, "k": kind},
    ).first()


def _drop_learned(
    db, wire_model: str, kind: str, action: str, user: User, old: Dict[str, Any]
) -> None:
    db.execute(
        text("DELETE FROM agent_route_step_downs WHERE wire_model = :w AND kind = :k"),
        {"w": wire_model, "k": kind},
    )
    write_config_audit(
        db,
        config_type="route_profile",
        config_key=f"learned:{wire_model}/{kind}",
        action=action,
        old_value=old,
        new_value=None,
        changed_by=str(user.user_id),
    )


@router.post(
    "/route-profiles/learned/promote",
    response_model=SiteValidation,
    dependencies=_SETTINGS_WRITE,
)
def promote_learned_step_down(
    payload: LearnedRef,
    request: Request,
    db: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
):
    """Write a learned shape into the site layer for that route's exact model,
    then delete the learned row (the next success on the declared rung would)."""
    row = _learned_row(db, payload.wire_model, payload.kind)
    if row is None:
        raise HTTPException(status_code=404, detail="no such learned step-down")
    provider, model = _split(payload.wire_model)
    entries = _editable_site()
    _with_shape(
        entries,
        provider,
        model,
        payload.kind,
        row.shape,
        f"Promoted from a learned step-down: the route refused the rung above with "
        f"status {row.status}, seen {row.count} time{'s' if row.count != 1 else ''}.",
    )
    _write_site(
        entries,
        f"promoted {payload.wire_model} {payload.kind}={row.shape}",
        request,
        current_user,
    )
    _drop_learned(
        db,
        payload.wire_model,
        payload.kind,
        "promote",
        current_user,
        {"shape": row.shape, "status": row.status, "count": row.count},
    )
    return SiteValidation(ok=True)


@router.delete(
    "/route-profiles/learned",
    response_model=SiteValidation,
    dependencies=_SETTINGS_WRITE,
)
def clear_learned_step_down(
    wire_model: str,
    kind: str,
    db: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
):
    """Delete a learned step-down; a worker re-reads the table within a minute."""
    row = _learned_row(db, wire_model, kind)
    if row is None:
        raise HTTPException(status_code=404, detail="no such learned step-down")
    _drop_learned(
        db,
        wire_model,
        kind,
        "delete",
        current_user,
        {"shape": row.shape, "status": row.status, "count": row.count},
    )
    return SiteValidation(ok=True)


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
