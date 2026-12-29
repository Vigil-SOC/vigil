"""Workflows API endpoints for SOC workflow management and execution."""

import asyncio
import functools
import logging
import re
from typing import Annotated, Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Path,
    Query,
    Request,
    UploadFile,
)
from pydantic import BaseModel, Field, field_validator

from core.agents.directives import may_stop_run
from core.agents.projections import (
    read_call,
    read_frame,
    read_projection,
    read_replay,
    read_verify,
)
from core.agents.run_limits import (
    MAX_COST_USD,
    MAX_ITERATIONS,
    OverrideRefused,
    check_wall_minutes,
)
from core.auth import tool_principal
from core.auth.current_user import get_current_user
from core.auth.permissions import (
    HIDE_SCOPE_KEY,
    RUN_CONTENT_GATES,
    covered,
    permission_gate,
)
from core.config import get_settings
from core.deps import (
    provide_custom_workflows,
    provide_mcp_registry,
    provide_workflow_ai,
    provide_workflow_runs,
    provide_workflows,
)
from core.documents.condense import condense
from core.documents.extract import MAX_DOCUMENT_CHARS, DocumentRefused, extract_upload
from core.llm.target import NO_PROVIDER_DETAIL
from core.memory.source_tier import (
    InvestigationKind,
    SourceTier,
    resolve_source_tier,
)
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import User
from core.workflows import catalog, hunt_preflight
from core.workflows.custom_workflow_service import CustomWorkflowService
from core.workflows.enablement import set_workflow_enabled
from core.workflows.handoff_cases import (
    filed_cases,
    handoff_keys,
    resolve_cases,
    resolve_narrative,
    resolve_projection,
)
from core.workflows.hidden_run import hide_run_reply, resolve_typed
from core.workflows.looks import LooksRefused, Start, add_look, check_looks
from core.workflows.looks import join as join_looks
from core.workflows.looks import start_looks
from core.workflows.looks import view as looks_view
from core.workflows.redecision_hold import LOOKS_OF
from core.workflows.run_resume import run_kind_of
from core.workflows.run_status import LIVE_RUN_STATUSES
from core.workflows.start_case import StartRefused, start_on_case
from core.workflows.workflow_ai_generator import WorkflowAIGenerator
from core.workflows.workflow_run_service import WorkflowRunService
from core.workflows.workflows_service import (
    AGENT_RUN_PREFIX,
    AGENT_TRY_PREFIX,
    WorkflowsService,
    is_hunt_like,
)

router = APIRouter()

_DECIDE = [permission_gate("ai_decisions.approve")]
# Enabling or saving a workflow changes what every run can do.
_SETTINGS_WRITE = [permission_gate("automation.write")]
_CHAT = [permission_gate("ai_chat.use")]
# A run shows what it read: alert records and case material.
_RUN_READ = RUN_CONTENT_GATES
router.dependencies.append(permission_gate("automation.read"))

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["workflows"],
    auth=Auth.REQUIRED,
)
logger = logging.getLogger(__name__)

# What gives a run something to work on. A turn count or a cost ceiling says how far
# to go and never where, so neither is a target.
TARGET_PARAMS = frozenset({"finding_id", "case_id", "context", "hypothesis"})

# Rewrites in flight. One press is a whole model call over a run's record, and the two
# an impatient operator makes race to append to the same ledger. Per process, which is
# what a second worker behind a load balancer would slip past -- it bounds the common
# case (one person, one console) without a lock nobody else here takes.
_narrating: set[str] = set()


# -----------------------------------------------------------------------------
# Pydantic schemas
# -----------------------------------------------------------------------------


class RunModelChoice(BaseModel):
    """A model for this one run, in place of the site's investigation assignment."""

    provider: str = Field(..., max_length=200, description="An active provider's id.")
    model: str = Field(..., max_length=300, description="A model that provider lists.")
    effort: Optional[str] = Field(
        default=None, description="Reasoning effort; absent leaves the model's own."
    )


class WorkflowExecuteRequest(BaseModel):
    """Request to execute a workflow."""

    finding_id: Optional[str] = None
    case_id: Optional[str] = None
    context: Optional[str] = None
    hypothesis: Optional[str] = None
    # What each stated claim is about, keyed by the claim itself. Nothing here is
    # inferred: `host`, `user` and `process` have no shape a reader could find in a
    # sentence, so a subject is declared or a Verdict is recalled by nobody.
    hypothesis_subjects: Optional[Dict[str, List[str]]] = None
    # Turns, not model calls. Bounded so a typo cannot enqueue an hour of spend.
    iterations: Optional[int] = Field(default=None, ge=1, le=MAX_ITERATIONS)
    # What the caller will spend on this question, which is not a property of the
    # definition. Bounded because a mistyped ceiling is money.
    max_cost_usd: Optional[float] = Field(default=None, gt=0, le=MAX_COST_USD)
    # Working time, in whole minutes. Waits on a person do not count. Bounded by
    # the same wall ceiling as overrides.budgets.max_wall_ms.
    max_wall_minutes: Optional[int] = None

    @field_validator("max_wall_minutes", mode="before")
    @classmethod
    def _wall_minutes(cls, value: Any) -> Optional[int]:
        if value is None:
            return None
        try:
            return check_wall_minutes(value)
        except OverrideRefused as exc:
            raise ValueError(str(exc)) from None

    # Whether the hunt stops and asks before it spends. The policy defaults to auto,
    # so a headless run advances with nobody at a terminal.
    approve_hypotheses: Optional[bool] = None
    # Text a person attached, read by the run as material and never as the brief.
    # Longer text is condensed by POST /workflows/threat-hunt/document first. It
    # is no target: a hunt still needs a hypothesis.
    document: Optional[str] = Field(default=None, max_length=MAX_DOCUMENT_CHARS)
    # Run on a restricted case: the named one, which must be restricted, or a new
    # one restricted to the starter -- never the open case holding the finding.
    restricted: Optional[bool] = None
    # A zone the applied site revision declares (#5212): the hunt's scope is its
    # selectors. Resolved by execute_workflow, which refuses one not declared.
    zone: Optional[str] = Field(default=None, max_length=200)
    # A hunt run on a model other than the site's assignment, for this run only.
    # Refused with its reason when the provider or model is not configured.
    model: Optional[RunModelChoice] = None
    # The hunt as this many independent looks on one Case (#7611), each blind to
    # the others' work; more than MAX_LOOKS, or more than one on a non-hunt, is
    # refused with why. A named model is look 1's; the rest pick their own.
    looks: Optional[int] = Field(default=None, description="Independent looks, 1-5.")
    # A wide hunt's scope and its parts at once (#7609), as /mcp start_run takes
    # them; execute_workflow checks each zone, and other kinds read neither.
    zones: Optional[List[str]] = Field(default=None, max_length=50)
    max_parts: Optional[int] = Field(default=None, ge=1)


class LooksSuggestionRequest(BaseModel):
    """What a hunt start would be: the suggestion reads its stakes before it runs."""

    case_id: Optional[str] = Field(default=None, max_length=50)
    zone: Optional[str] = Field(default=None, max_length=200)
    hypothesis_subjects: Optional[Dict[str, List[str]]] = None
    # A wide scope's zones and the cost limit a split must fit (#7635).
    zones: Optional[List[str]] = Field(default=None, max_length=200)
    max_cost_usd: Optional[float] = Field(default=None, gt=0)


class AddLookRequest(BaseModel):
    """One more look of a hunt: every field but the model is the first look's."""

    model: Optional[RunModelChoice] = None


class HuntCoverageRequest(BaseModel):
    """A threat report and/or what was already extracted from it (#903)."""

    report: Optional[str] = None
    entity_keys: List[str] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)


class WorkflowPhaseSchema(BaseModel):
    phase_id: Optional[str] = None
    order: Optional[int] = None
    agent_id: str
    name: str
    purpose: Optional[str] = ""
    steps: List[str] = Field(default_factory=list)
    expected_output: Optional[str] = ""
    approval_required: bool = False


class CustomWorkflowCreate(BaseModel):
    name: str
    description: str
    use_case: Optional[str] = ""
    trigger_examples: List[str] = Field(default_factory=list)
    phases: List[WorkflowPhaseSchema] = Field(default_factory=list)


class CustomWorkflowUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    use_case: Optional[str] = None
    trigger_examples: Optional[List[str]] = None
    phases: Optional[List[WorkflowPhaseSchema]] = None
    is_active: Optional[bool] = None


class WorkflowGenerateRequest(BaseModel):
    description: str


class WorkflowRunCancelRequest(BaseModel):
    """Payload when cancelling a paused / running run from the UI."""

    reason: str


# -----------------------------------------------------------------------------
# Read-only discovery endpoints (existing + extended)
# -----------------------------------------------------------------------------


@router.get("/workflows")
async def list_workflows(service: WorkflowsService = Depends(provide_workflows)):
    """List all available workflows."""
    return catalog.listing(service)


class WorkflowEnabledRequest(BaseModel):
    enabled: bool


@router.put("/workflows/{workflow_id}/enabled", dependencies=_SETTINGS_WRITE)
async def set_enabled(
    workflow_id: str,
    body: WorkflowEnabledRequest,
    service: WorkflowsService = Depends(provide_workflows),
    current_user: User = Depends(get_current_user),
):
    """Turn a workflow (built-in or custom) on or off. Setting the current state is a no-op."""
    # One agent alone is switched with the agent, not here
    if (
        workflow_id.startswith((AGENT_RUN_PREFIX, AGENT_TRY_PREFIX))
        or service.get_workflow(workflow_id) is None
    ):
        raise HTTPException(
            status_code=404, detail=f"Workflow not found: {workflow_id}"
        )
    try:
        saved = set_workflow_enabled(
            workflow_id, body.enabled, str(current_user.user_id)
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not saved:
        raise HTTPException(status_code=500, detail="Could not save workflow setting")
    return {"id": workflow_id, "enabled": body.enabled}


class LeadListBody(BaseModel):
    sources: List[str] = Field(default_factory=list, max_length=200)
    rule_names: List[str] = Field(default_factory=list, max_length=200)
    readers: List[str] = Field(default_factory=list, max_length=200)
    teams: List[str] = Field(default_factory=list, max_length=200)


class DecoyListBody(LeadListBody):
    # {place: {agent|account|host: watch|slow|stop}} (#6421); absent keeps the saved map.
    steps: Optional[Dict[str, Dict[str, str]]] = None


class InsiderLeadsBody(LeadListBody):
    # Absent: that list is left as saved, so an older client never wipes it.
    decoy: Optional[DecoyListBody] = None
    credential: Optional[LeadListBody] = None


@router.get("/workflows/threat-hunt/insider-leads")
async def get_insider_leads():
    """Which findings are leads and who reads the cases they open: the insider
    list's ``{sources, rule_names, readers, teams}`` and the same for the decoy
    list under ``decoy``, with its ``steps`` map, and the credential list under
    ``credential`` (#6588). With no source or rule name,
    that kind is off. ``lead_yield`` is, per kind and entry, what its leads came to, read as the
    caller: an entry they may not see all of is ``not_shown_to_you``."""
    from core.workflows.insider_lead import lead_yield, leads

    return {
        **leads(),
        "decoy": leads("decoy"),
        "credential": leads("credential"),
        "lead_yield": lead_yield(),
    }


@router.get("/workflows/threat-hunt/decoy-coverage")
async def get_decoy_coverage():
    """Where the declared decoys (``decoys/``) are against the declared site's
    crown jewel paths, zones and agents, with a suggestion per uncovered path.
    Read as the caller: a decoy lead list reader sees names and places, anyone
    else ``counts`` only. ``{site_declared: false}`` with no declared site."""
    from core.decoys import coverage

    return coverage()


class DecoyTestBody(BaseModel):
    decoy: str = Field(max_length=200)
    reader: str = Field(max_length=500)
    minutes: int = 60


@router.post("/workflows/threat-hunt/decoy-tests", status_code=201)
async def schedule_decoy_test(body: DecoyTestBody):
    """Schedule a test read of one declared decoy (#6350 decision 7): a read of
    it by ``reader`` (one ``agent:``, ``user:`` or ``ip:`` key) in the next
    ``minutes`` (60 by default, at most 1440) starts no hunt and confirms the
    decoy. Only a person who reads the decoy lead list may; a token with no
    person behind it is refused with the reason. Returns the test."""
    from core.decoys import TestRefused, schedule_test

    try:
        return schedule_test(body.decoy, body.reader, body.minutes)
    except TestRefused as refused:
        raise HTTPException(status_code=refused.status, detail=refused.detail) from None


@router.put("/workflows/threat-hunt/insider-leads", dependencies=_SETTINGS_WRITE)
async def set_insider_leads(
    body: InsiderLeadsBody, current_user: User = Depends(get_current_user)
):
    """Replace the insider list, and the decoy and credential lists when given.
    Adding anything is a person's own act, not a token's; a list left on needs a
    reader or team, each checked as for a restricted case; one matcher is on one
    kind only. The decoy ``steps`` map is kept when not given; ``slow`` for an
    account or host, and ``mark`` for an agent or account, is refused. Every
    row is checked before any is written."""
    from core.cases.case_readers import ReadersRefused, http_restricter
    from core.storage.unit_of_work import unit_of_work
    from core.workflows.insider_lead import LeadRefused, save_lists

    rows = {"insider": body.model_dump(exclude={"decoy", "credential"})}
    if body.decoy is not None:
        rows["decoy"] = body.decoy.model_dump()
    if body.credential is not None:
        rows["credential"] = body.credential.model_dump()
    try:
        with unit_of_work() as session:
            saved = save_lists(
                session,
                http_restricter(session, current_user),
                str(current_user.user_id),
                rows,
            )
    except ReadersRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from None
    except LeadRefused as refused:
        raise HTTPException(status_code=refused.status, detail=refused.detail) from None
    return {
        **saved["insider"],
        "decoy": saved["decoy"],
        "credential": saved["credential"],
    }


# -----------------------------------------------------------------------------
# Custom workflow CRUD (database-backed)
# -----------------------------------------------------------------------------


@router.post("/workflows/custom", status_code=201, dependencies=_SETTINGS_WRITE)
async def create_custom_workflow(
    payload: CustomWorkflowCreate,
    service: CustomWorkflowService = Depends(provide_custom_workflows),
    current_user: User = Depends(get_current_user),
):
    """Create a new custom workflow."""
    try:
        created = service.create(
            payload.model_dump(),
            created_by=current_user.username,
            changed_by=str(current_user.user_id),
        )
        return created
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.put("/workflows/custom/{workflow_id}", dependencies=_SETTINGS_WRITE)
async def update_custom_workflow(
    workflow_id: str,
    payload: CustomWorkflowUpdate,
    service: CustomWorkflowService = Depends(provide_custom_workflows),
    current_user: User = Depends(get_current_user),
):
    """Update an existing custom workflow. Increments version only when its definition changes."""
    try:
        updates = {k: v for k, v in payload.model_dump().items() if v is not None}
        updated = service.update(
            workflow_id, updates, changed_by=str(current_user.user_id)
        )
        if not updated:
            raise HTTPException(
                status_code=404,
                detail=f"Custom workflow not found: {workflow_id}",
            )
        return updated
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.delete("/workflows/custom/{workflow_id}", dependencies=_SETTINGS_WRITE)
async def delete_custom_workflow(
    workflow_id: str,
    service: CustomWorkflowService = Depends(provide_custom_workflows),
    current_user: User = Depends(get_current_user),
):
    """Soft-delete a custom workflow (sets is_active=False)."""
    ok = service.delete(workflow_id, changed_by=str(current_user.user_id))
    if not ok:
        raise HTTPException(
            status_code=404,
            detail=f"Custom workflow not found: {workflow_id}",
        )
    return {"success": True, "workflow_id": workflow_id}


# -----------------------------------------------------------------------------
# AI-assisted generation
# -----------------------------------------------------------------------------


@router.post(
    "/workflows/generate",
    dependencies=[permission_gate("automation.write")],
)
async def generate_workflow(
    payload: WorkflowGenerateRequest,
    generator: WorkflowAIGenerator = Depends(provide_workflow_ai),
):
    """
    Generate a draft custom workflow from a natural-language description.

    Does NOT save. Frontend can tweak the draft and POST to /workflows/custom.
    """
    result = await generator.generate(payload.description)
    if not result.get("success"):
        raise HTTPException(
            status_code=502,
            detail=result.get("error") or "Workflow generation failed",
        )
    return {"draft": result["draft"]}


# -----------------------------------------------------------------------------
# Hunt coverage (#903)
# -----------------------------------------------------------------------------


@router.post("/workflows/threat-hunt/coverage", dependencies=_CHAT)
async def check_hunt_coverage(payload: HuntCoverageRequest):
    """Say whether a threat report is already hunted: ``running``, ``concluded``
    or ``uncovered``. Read-only -- the caller decides whether to POST the
    returned ``proposal`` to ``/workflows/threat-hunt/execute``.

    The same function as the ``check_hunt_coverage`` agent tool, imported here
    so the router does not pull a database session factory in at import.
    """
    from core.memory.hunt_coverage import check_coverage, with_claim

    try:
        result = check_coverage(
            report=payload.report,
            entity_keys=payload.entity_keys,
            techniques=payload.techniques,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    # The proposal speaks the report's own claim; the agent tool keeps the template.
    return await with_claim(result, payload.report) if payload.report else result


@router.post(
    "/workflows/threat-hunt/document",
    dependencies=[permission_gate("ai_chat.use")],
)
async def read_hunt_document(file: UploadFile = File(...)):
    """Read an attached document for a hunt. Stateless: nothing is stored here, and
    the text is what the caller sends as ``document`` on execute.

    Over the document cap the text is condensed on the summarization model, and
    its first line says so.
    """
    try:
        extracted = await extract_upload(file)
        text = extracted.text.strip()
        condensed = len(text) > MAX_DOCUMENT_CHARS
        if condensed:
            text = await condense(
                text, extracted.pages, served=f"document:{file.filename or 'upload'}"
            )
    except DocumentRefused as refused:
        raise HTTPException(status_code=refused.status, detail=refused.reason) from None
    return {"text": text, "pages": extracted.pages, "condensed": condensed}


@router.get("/workflows/threat-hunt/feed-proposals")
async def propose_feed_hunts(limit: int = 200):
    """Recent feed indicators nobody has hunted, each with a ``proposal`` body
    for ``/workflows/threat-hunt/execute`` (#905). Read-only, like the
    coverage route above and the ``propose_feed_hunts`` agent tool.
    """
    from core.threat_intel.threat_feed_service import (
        propose_hunts_from_recent_indicators,
    )

    return propose_hunts_from_recent_indicators(limit=limit)


@router.get(
    "/workflows/threat-hunt/lead-proposal",
    dependencies=[*_CHAT, permission_gate("findings.read")],
)
async def propose_lead_hunt(finding_id: str):
    """An execute body on a restricted case, of the kind the lead list puts the
    finding on: a decoy finding hunts the agent, account or source address that
    read the decoy, a credential finding whether someone else holds the
    credential of each identity it names, any other the data movement of each
    account it names. Read-only; 404 for an
    unknown finding, 400 for one naming no key its kind can hunt."""
    from core.workflows.insider_lead import LeadRefused, lead_proposal

    try:
        return lead_proposal(finding_id)
    except LeadRefused as refused:
        raise HTTPException(status_code=refused.status, detail=refused.detail) from None


# -----------------------------------------------------------------------------
# Parameterized discovery/execution routes
# -----------------------------------------------------------------------------


@router.get("/workflows/{workflow_id}")
async def get_workflow(
    workflow_id: str,
    service: WorkflowsService = Depends(provide_workflows),
):
    """Get one workflow."""
    workflow = catalog.detail(service, workflow_id)
    if workflow is None:
        raise HTTPException(
            status_code=404,
            detail=f"Workflow not found: {workflow_id}",
        )
    return workflow


# Console wiring for the start-a-hunt modal, deliberately unversioned: it is a
# modal-only shape, and the frozen run surface is /api/v1/agent-runs.
@router.get("/workflows/{workflow_id}/preflight")
async def get_workflow_preflight(
    workflow_id: str,
    provider: Optional[str] = None,
    model: Optional[str] = None,
    service: WorkflowsService = Depends(provide_workflows),
    registry=Depends(provide_mcp_registry),
):
    """What a run of this workflow is before it runs, for every kind.

    ``{roles, model, skills, permissions, budgets, checkpoints}`` with a note
    beside any that is empty, plus ``{capabilities, pricing}`` for a hunt-kind
    workflow; 404 for an unknown id. ``provider`` and ``model`` name a model for
    the run: pricing then prices it, and a refused one answers 422 with why.
    """
    choice = None
    if provider or model:
        from core.llm.target import ModelChoiceRefused, check_model_choice

        try:
            choice = check_model_choice({"provider": provider, "model": model})
        except ModelChoiceRefused as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    result = hunt_preflight.preflight(service, registry, workflow_id, choice)
    if result is None:
        raise HTTPException(
            status_code=404,
            detail=f"Workflow not found: {workflow_id}",
        )
    return result


@router.post(
    "/workflows/{workflow_id}/execute",
    dependencies=[permission_gate("ai_chat.use")],
)
async def execute_workflow(
    workflow_id: str,
    request: WorkflowExecuteRequest,
    http_request: Request,
    service: WorkflowsService = Depends(provide_workflows),
    user: User = Depends(get_current_user),
):
    """
    Execute a workflow (custom or file-based).

    Builds a composite prompt from the workflow definition and agent
    methodologies, then executes it via ClaudeService.run_agent_task().
    """
    # A try is started only by POST /api/agents/custom/try.
    definition = (
        None
        if workflow_id.startswith(AGENT_TRY_PREFIX)
        else service.get_workflow(workflow_id)
    )
    if definition is None:
        raise HTTPException(
            status_code=404,
            detail=f"Workflow not found: {workflow_id}",
        )

    parameters = {k: v for k, v in request.model_dump().items() if v is not None}
    # Not a run parameter: execute_workflow resolves it and journals the zone itself.
    zone = parameters.pop("zone", None)
    # Nor is this: execute_workflow checks it and puts it on the start job.
    model = parameters.pop("model", None)
    # Nor this: each look is its own run of these parameters.
    try:
        looks = check_looks(parameters.pop("looks", None), definition.run_kind)
    except LooksRefused as refused:
        raise HTTPException(status_code=refused.status, detail=refused.detail) from None

    if not TARGET_PARAMS & parameters.keys():
        raise HTTPException(
            status_code=400,
            detail=(
                "At least one parameter required: finding_id, case_id, "
                "context, or hypothesis"
            ),
        )

    start = _person_start(service, user, http_request)

    # Every run starts on a case, so a run that stops at a limit has one to answer on.
    # Its looks, when more than one, all start on that case.
    async def execute(params: Dict[str, Any]) -> Dict[str, Any]:
        return await start_looks(
            workflow_id, params, looks, model, definition.run_kind, zone, start
        )

    def restricter(session: Any) -> Any:
        from core.cases.case_readers import http_restricter

        return http_restricter(session, user)

    try:
        result = await start_on_case(workflow_id, parameters, restricter, execute)
    except StartRefused as refused:
        raise HTTPException(status_code=refused.status, detail=refused.detail) from None
    if not result.get("success"):
        raise _start_error(result)

    return result


def _person_start(
    service: WorkflowsService, user: User, http_request: Request
) -> Start:
    """A start as the signed-in person, for one run or one look of a hunt."""

    async def start(
        workflow_id: str,
        params: Dict[str, Any],
        model: Optional[Dict[str, Any]],
        look: Optional[Dict[str, Any]],
        zone: Optional[str],
    ) -> Dict[str, Any]:
        # The row names the person. Daemon and handoff starts call the service
        # directly and pass their own marker; this door always has a session.
        return await service.execute_workflow(
            workflow_id,
            params,
            triggered_by=user.username,
            principal=tool_principal.mint(
                user.username,
                person_id=getattr(user, "principal_id", None)
                or getattr(user, "user_id", None),
                origin="person",
                ttl=tool_principal.RUN_TTL,
                sid=tool_principal.sid_of(http_request),
            ),
            zone=zone,
            model=model,
            look=look,
        )

    return start


def _start_error(result: Dict[str, Any]) -> HTTPException:
    error = result.get("error", "Unknown error during workflow execution")
    if result.get("no_provider"):
        return HTTPException(status_code=503, detail=NO_PROVIDER_DETAIL)
    if result.get("disabled"):
        status = 409
    elif result.get("refused"):
        status = 422
    else:
        status = 500
    return HTTPException(status_code=status, detail=error)


@router.post("/workflows/looks/suggestion", dependencies=_CHAT)
async def suggest_hunt_looks(request: LooksSuggestionRequest):
    """The shape a hunt start is suggested (#7635): ``queue`` (no hypothesis is
    shared across zones or keys), ``one_agent`` (the site's or the cost limit
    leaves no room to split, or too few parts) or ``wide_hunt`` (four or more
    parts), with ``reasons`` in plain words. For ``one_agent``, ``count`` is the
    looks (#7613): two when a subject or zone key is a crown jewel or on a path to
    one, or the Case is critical; else one. ``reason`` and ``text`` are the
    stakes', with the site's own rate once it has 20 groups of that reason. A
    rule, no model call; the person chooses."""
    from core.workflows import looks as hunt_looks

    if not await asyncio.to_thread(hunt_looks.case_readable, request.case_id):
        raise HTTPException(status_code=404, detail=f"Case {request.case_id} not found")
    return await asyncio.to_thread(
        functools.partial(
            hunt_looks.suggest,
            request.hypothesis_subjects,
            request.zone,
            request.case_id,
            zones=request.zones,
            max_cost_usd=request.max_cost_usd,
        )
    )


@router.get("/workflows/looks/record", dependencies=_RUN_READ)
async def hunt_looks_record():
    """The site's record of looks (#7613, D12), worked out on read from each hunt's
    start stamp and its looks' ledgers: per stakes reason, how often look 2 and
    look 3 added something and the cost per added finding; per shape (#7635),
    suggested against started with cost and wall time and, for wide hunts, the
    count of entries not covered (#7639); per hunt, suggested vs started and the
    Case's later person close."""
    from core.workflows import looks as hunt_looks

    return await hunt_looks.record(True)


@router.get("/workflows/runs/{run_id}/looks", dependencies=_RUN_READ)
async def get_hunt_looks(
    run_id: str, run_service: WorkflowRunService = Depends(provide_workflow_runs)
):
    """The join of the looks ``run_id`` is one of (#7612): per look its model,
    status, cost, time, what it proved and what it added; whether they disagree or
    one did not finish, and the settling hunt. Worked out on read; no vote."""
    row = await asyncio.to_thread(run_service.get_run, run_id, True)
    if not row:
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    first = (row.get("trigger_context") or {}).get(LOOKS_OF)
    if not first:
        raise HTTPException(
            status_code=404, detail=f"Run {run_id} is not a look of a hunt"
        )
    return await asyncio.to_thread(join_looks, first)


@router.post("/workflows/runs/{run_id}/looks", dependencies=[*_CHAT, *_RUN_READ])
async def add_hunt_look(
    run_id: str,
    request: AddLookRequest,
    http_request: Request,
    service: WorkflowsService = Depends(provide_workflows),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
    user: User = Depends(get_current_user),
):
    """One more independent look of the hunt ``run_id`` is a look of, or is (#7611).

    It runs on the first look's Case with its parameters, zone and budgets, blind
    to every other look's work. ``model`` names its model; else it takes an
    assigned model no earlier look used. A sixth look is refused with why."""
    try:
        result = await add_look(
            run_id,
            request.model.model_dump() if request.model else None,
            lambda one: run_service.get_run(one, readable=True),
            run_service.mark_first_look,
            _person_start(service, user, http_request),
        )
    except LooksRefused as refused:
        raise HTTPException(status_code=refused.status, detail=refused.detail) from None
    if not result.get("success"):
        raise _start_error(result)
    return result


# ---------------------------------------------------------------------------
# Run history (#127)
# ---------------------------------------------------------------------------


# Weakest first: a row resting on several systems is graded by the least of them.
_TIER_ORDER = (SourceTier.NOT_EVIDENCE, SourceTier.FEED, SourceTier.TELEMETRY)


def _finding_sources(finding_ids: List[str]) -> Dict[str, str]:
    """The ``data_source`` of each finding asked for that has one.

    Fail-open: a read that cannot be served names no system, and the row keeps
    the domain it was recorded under.
    """
    if not finding_ids:
        return {}
    try:
        from sqlalchemy import select

        from core.storage.models.finding import Finding
        from core.storage.unit_of_work import unit_of_work

        with unit_of_work() as session:
            rows = session.execute(
                select(Finding.finding_id, Finding.data_source).where(
                    Finding.finding_id.in_(finding_ids)
                )
            ).all()
    except Exception:  # noqa: BLE001
        logger.warning("could not read the sources of %d findings", len(finding_ids))
        return {}
    return {finding_id: source for finding_id, source in rows if source}


# Vigil's own tools a hunt queries, by the part of Vigil that answers them. A row that
# cites no alert and names no integration was read off the part of Vigil that answered
# the call it names, or, naming none, every call it could rest on. Calls to several
# parts, or to any other tool, leave the row's system unsaid rather than guessed (#2564).
_VIGIL_TOOL_SYSTEMS = {
    "search_findings": "vigil_alerts",
    "get_finding": "vigil_alerts",
    "recall_entity": "vigil_memory",
    "lookup_indicators": "vigil_threat_intel",
}

# A model sometimes writes several alert ids into one: "dl-007;dl-001".
_ID_SEPARATORS = re.compile(r"[\s,;|]+")


def _cited_ids(item: Dict[str, Any]) -> List[str]:
    ids = [one for one in item.get("finding_ids") or [] if isinstance(one, str)]
    return [part for one in ids for part in _ID_SEPARATORS.split(one) if part]


def _listed(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _turn(value: Any) -> Optional[int]:
    return value if isinstance(value, int) else None


def _vigil_part(tools: List[str]) -> Optional[str]:
    """The one part of Vigil that answered all these tools; none when it was not one."""
    parts = {_VIGIL_TOOL_SYSTEMS.get(tool) for tool in tools}
    return next(iter(parts)) if len(parts) == 1 else None


def _vigil_reads(calls: Any) -> Tuple[Dict[str, str], Dict[int, Optional[str]]]:
    """Each call's tool by ref, and the one part of Vigil each turn read, if one.

    A row that names the calls it rests on is read by those; the turn is for a ledger
    written before rows named them.
    """
    by_ref: Dict[str, str] = {}
    by_turn: Dict[int, List[str]] = {}
    for call in calls if isinstance(calls, list) else []:
        if not isinstance(call, dict):
            continue
        tool = str(call.get("tool") or "")
        if isinstance(call.get("ref"), str):
            by_ref[call["ref"]] = tool
        if isinstance(call.get("iteration"), int):
            by_turn.setdefault(call["iteration"], []).append(tool)
    return by_ref, {turn: _vigil_part(tools) for turn, tools in by_turn.items()}


def _stamp_source_tiers(folded: Optional[Dict[str, Any]]) -> None:
    """Label each hunt evidence row with where it came from and its Source Tier.

    ``origins`` is the system its rows came from (#2287): the ``data_source`` of
    the alerts it cites, or the integration that answered when it cites none, or
    the part of Vigil that answered the call it names, or every call it could rest
    on (#2458, #2564). The tier is that integration's; a row naming no integration is
    graded by its domain. Display labels, as configured now and not stored: a
    gap row names no source, so it gets neither.
    """
    rows = [
        item
        for item in (folded or {}).get("evidence") or []
        if isinstance(item, dict) and not item.get("is_gap")
    ]
    cited = [_cited_ids(item) for item in rows]
    sources = _finding_sources(sorted({one for ids in cited for one in ids}))
    by_ref, by_turn = _vigil_reads((folded or {}).get("calls"))
    for item, ids in zip(rows, cited):
        origins = list(dict.fromkeys(sources[one] for one in ids if one in sources))
        served = item.get("served_by")
        if not origins and isinstance(served, str) and served:
            origins = [served]
        if not origins:
            item["source_tier"] = resolve_source_tier(
                str(item.get("source_system") or ""), InvestigationKind.HUNT
            ).value
            if item.get("provenance") != "worker":
                continue
            own = item.get("read_ref")
            refs = (
                [own]
                if isinstance(own, str) and own
                else [
                    one
                    for one in _listed(item.get("call_refs"))
                    if isinstance(one, str)
                ]
            )
            part = (
                _vigil_part([by_ref.get(one, "") for one in refs])
                if refs
                else by_turn.get(_turn(item.get("iteration")))
            )
            if part:
                item["origins"] = [part]
            continue
        item["origins"] = origins
        tiers = [resolve_source_tier(one, InvestigationKind.CASE) for one in origins]
        item["source_tier"] = min(tiers, key=_TIER_ORDER.index).value


def _stamp_rated_status(
    run_service: WorkflowRunService, rows: List[Dict[str, Any]]
) -> None:
    """Each row's status as rates read it: a rejected run is stored failed."""
    rated = run_service.rated_statuses([row["run_id"] for row in rows])
    for row in rows:
        row["rated_status"] = rated.get(row["run_id"], row.get("status"))


@router.get("/workflows/runs/{run_id}", dependencies=_RUN_READ)
@covered(hides=True)
async def get_workflow_run(
    run_id: str,
    http: Request,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
    workflows: WorkflowsService = Depends(provide_workflows),
    evidence_limit: Annotated[
        Optional[int],
        Query(ge=1, description="Hunt evidence rows to return, newest first."),
    ] = None,
    moves_limit: Annotated[
        Optional[int],
        Query(ge=1, description="Hunt moves to return, newest first."),
    ] = None,
):
    """Fetch a single workflow run by id.

    Includes the full ``result_summary`` plus the list of phase rows
    (``workflow_run_phases``) written by the phased execution loop
    (#128). For one-shot runs with no phase rows, ``phases`` is just
    an empty list.
    """
    row = run_service.get_run(run_id, readable=True)
    if not row:
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    await hide_run_reply(http, run_id)
    row["phases"] = run_service.list_phases(run_id)
    _stamp_rated_status(run_service, [row])
    # Whether the signed-in person may stop it, by the rule the stop routes apply.
    row["can_stop"] = may_stop_run(
        session, current_user.user_id, _principal_of(current_user), run_id
    )
    folded = await read_projection(run_id, evidence_limit, moves_limit=moves_limit)
    run_kind = folded.get("run_kind") if isinstance(folded, dict) else None
    if not run_kind:
        try:
            run_kind = await asyncio.to_thread(run_kind_of, run_id)
        except Exception as exc:  # noqa: BLE001 — fall through to catalog.is_hunt
            logger.warning("could not read run_kind for %s: %s", run_id, exc)
    is_hunt = (
        is_hunt_like(run_kind)
        if run_kind
        else await asyncio.to_thread(catalog.is_hunt, workflows, row.get("workflow_id"))
    )
    if is_hunt:
        _stamp_source_tiers(folded)
        origin = (row.get("trigger_context") or {}).get("case_id")
        cases = resolve_projection(folded, run_id, str(origin) if origin else None)
        # Read-time repair of text stored before it was resolved; error and reason
        # too, so they still match the projection's reason.
        for field in ("result_summary", "reason", "error"):
            row[field] = resolve_cases(row.get(field), cases)
        row["hunt"] = folded
        # Look n of m and each look's model, for a hunt run as looks (#7611).
        row["looks"] = await asyncio.to_thread(
            looks_view, run_id, row.get("trigger_context")
        )
    else:
        row["projection"] = folded
    # A wide hunt's parts and what they came to, joined to the lead's ledger (#7609).
    if run_kind == "wide_hunt":
        from core.workflows.wide_hunt import wide_hunt_view

        try:
            row["wide_hunt"] = await wide_hunt_view(run_id, folded)
        except Exception as exc:  # noqa: BLE001 — the run still reads without it
            logger.warning("could not read wide hunt %s: %s", run_id, exc)
            row["wide_hunt"] = None
    # The site's trace viewer at this run's traces, when the site names one.
    link = get_settings().vigil_trace_link.strip()
    row["trace_link"] = (
        link.replace("{run_id}", quote(run_id, safe="")) if link else None
    )
    return row


@router.get("/workflows/runs/{run_id}/entities", dependencies=_RUN_READ)
@covered(hides=True)
async def get_workflow_run_entities(
    run_id: str,
    http: Request,
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
):
    """The Entity Keys this hunt holds, each with the declared subject naming it,
    whether it is a crown jewel, the links in force and held display fields (#7549).

    Names are what Vigil holds now, not what the hunt saw. A reader whose role
    hides identities gets no names and no linked key outside this run. Calls no
    source and stores nothing; an unread site or link store is an error, not "none".
    """
    from core.workflows.run_entities import read_run_entities

    row = run_service.get_run(run_id, readable=True)
    if not row:
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    await hide_run_reply(http, run_id)
    origin = (row.get("trigger_context") or {}).get("case_id")
    try:
        return await read_run_entities(
            run_id,
            str(origin) if origin else None,
            bool(http.scope.get(HIDE_SCOPE_KEY)),
        )
    except Exception as exc:  # noqa: BLE001 - unread is told apart from none
        logger.error("run %s entities unread: %s", run_id, exc)
        raise HTTPException(
            status_code=503, detail="Entity names could not be read"
        ) from None


@router.post("/workflows/runs/{run_id}/cancel")
@covered(hides=True)
async def cancel_workflow_run(
    run_id: str,
    request: WorkflowRunCancelRequest,
    http: Request,
    session: UnitOfWorkSession,
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
    current_user: User = Depends(get_current_user),
):
    """Cancel a paused or running workflow run (#128).

    An approver, or whoever started the run, may stop it. Its waiting
    questions are withdrawn, not answered, and the run finalises as
    ``cancelled`` with the supplied reason.
    """
    from core.agents.directives import refuse_stop
    from core.workflows.run_cancel import stop_run

    run = run_service.get_run(run_id, readable=True)
    if not run:
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    refuse_stop(session, current_user.user_id, _principal_of(current_user), run_id)
    if run.get("status") not in LIVE_RUN_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=f"Run {run_id} has already finished (status={run.get('status')})",
        )
    # A hidden person's reason names pseudonyms: the run gets the real values.
    await hide_run_reply(http, run_id)
    request.reason = (await resolve_typed(http, run_id, {"reason": request.reason}))[
        "reason"
    ] or ""

    # Ask the run to stop: the abort lets a hunt settle itself and write a report, and
    # the supervision pass ends one that cannot. The row finishes when the run's ending
    # is delivered, not before. A stop never hands the run an answer, so a paused
    # run ends through the abort too.
    stopped = stop_run(run_id, request.reason, current_user.username)
    if stopped["already_ended"]:
        raise HTTPException(
            status_code=409, detail=f"Run {run_id} has already finished"
        )
    if not stopped["recorded"]:
        # Not an agent run: no record to follow, so nothing else will finish the row.
        run_service.finalize_run(
            run_id, status="cancelled", error=f"Cancelled: {request.reason}"
        )
    return {
        "success": True,
        "status": "stopping",
        "run_id": run_id,
        "rejection_reason": request.reason,
        **stopped,
    }


@router.post("/workflows/runs/{run_id}/narrate", dependencies=[*_CHAT, *_RUN_READ])
@covered(hides=True)
async def narrate_workflow_run(
    run_id: str,
    http: Request,
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
):
    """Write a fresh account of ``run_id`` from its ledger.

    Answerable whichever state the run is in, a finished one included:
    the write-up reads the record and appends to it, so it needs neither
    the run's lease nor its loop.
    """
    from core.agents.projections import write_narrative

    if not run_service.get_run(run_id, readable=True):
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    await hide_run_reply(http, run_id)
    if run_id in _narrating:
        raise HTTPException(
            status_code=409,
            detail="This run is already being written up. Reopen it when that finishes.",
        )
    _narrating.add(run_id)
    try:
        narrative = await write_narrative(run_id)
    except Exception as exc:  # noqa: BLE001 — the operator is owed the reason
        logger.error("could not write up run %s: %s", run_id, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from None
    finally:
        _narrating.discard(run_id)

    cases = await _restate_summary(run_id, run_service)
    resolve_narrative(narrative, cases)
    return {"success": True, "narrative": narrative}


@router.get("/workflows/runs/{run_id}/replay", dependencies=_RUN_READ)
@covered(hides=True)
async def replay_workflow_run(
    run_id: str,
    http: Request,
    decision_id: Optional[str] = None,
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
):
    """Rebuild what each decision of a hunt was shown and compare it to the record.

    Not part of the polled run detail: this folds the whole ledger on the agent
    side, so it is answered only when an operator asks. Serve decides what is
    hunt-like; a run with nothing to replay is a 404 here too.
    """
    if not run_service.get_run(run_id, readable=True):
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    await hide_run_reply(http, run_id)
    try:
        report = await read_replay(run_id, decision_id)
    except Exception as exc:  # noqa: BLE001 — the operator is owed the reason
        logger.error("could not replay run %s: %s", run_id, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from None
    if report is None:
        raise HTTPException(
            status_code=404, detail=f"Nothing to replay for run: {run_id}"
        )
    return report


@router.get("/workflows/runs/{run_id}/calls/{ref}", dependencies=_RUN_READ)
@covered(hides=True)
async def read_workflow_run_call(
    run_id: str,
    http: Request,
    ref: str = Path(..., pattern=r"^r\d+$"),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
):
    """One call of a run, whole: the query it sent and the result it got back.

    What a reader opens from the Checked tab, or from an evidence row's source,
    to check a record against the query it came from.
    """
    if not run_service.get_run(run_id, readable=True):
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    await hide_run_reply(http, run_id)
    try:
        call = await read_call(run_id, ref)
    except Exception as exc:  # noqa: BLE001 — logged; the reader gets a fixed message
        logger.error("could not read call %s of run %s: %s", ref, run_id, exc)
        raise HTTPException(
            status_code=502, detail="Could not read the call from the agent layer"
        ) from None
    if call is None:
        raise HTTPException(status_code=404, detail=f"No call {ref} in run {run_id}")
    return call


@router.get("/workflows/runs/{run_id}/frames/{seq}", dependencies=_RUN_READ)
@covered(hides=True)
async def read_workflow_run_frame(
    run_id: str,
    http: Request,
    seq: int = Path(..., ge=0, le=2**31 - 1),
    ledger: Optional[str] = Query(
        None,
        pattern=r"^[0-9a-fA-F-]{36}$",
        description="The run's own ledger or one of its child ledgers",
    ),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
):
    """What the model was given on one frame of a run, in labelled parts.

    The agent layer refuses a frame recorded before masking and answers a hash
    it no longer holds as such; this only gates who may read the run.
    """
    if not run_service.get_run(run_id, readable=True):
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    await hide_run_reply(http, run_id)
    try:
        frame = await read_frame(run_id, seq, ledger)
    except Exception as exc:  # noqa: BLE001 — logged; the reader gets a fixed message
        logger.error("could not read frame %s of run %s: %s", seq, run_id, exc)
        raise HTTPException(
            status_code=502, detail="Could not read the frame from the agent layer"
        ) from None
    if frame is None:
        raise HTTPException(status_code=404, detail=f"No frame {seq} in run {run_id}")
    return frame


# Counts and the first broken seq: no identity values.
@router.get("/workflows/runs/{run_id}/verify", dependencies=_RUN_READ)
@covered
async def verify_workflow_run(
    run_id: str,
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
):
    """Walk the hash chain of ``run_id``. The agent layer hashes it.

    Python forwards the result and does not re-check the chain.
    """
    if not run_service.get_run(run_id, readable=True):
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    try:
        result = await read_verify(run_id)
    except Exception as exc:  # noqa: BLE001 — the operator is owed the reason
        logger.error("could not verify run %s: %s", run_id, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from None
    if result is None:
        raise HTTPException(
            status_code=404, detail=f"Nothing to verify for run: {run_id}"
        )
    return result


# result_summary was rendered with the account this rewrite supersedes. The console
# reads the projection and would show the new one either way, but the row is what an
# export and the case note the run filed both read, so leaving it makes two accounts
# of one hunt. Best effort: the account is written and journaled whatever happens here.
async def _restate_summary(
    run_id: str, run_service: WorkflowRunService
) -> Dict[str, str]:
    """Restate the summary; returns the run's handoff keys to their filed cases."""
    cases: Dict[str, str] = {}
    try:
        projection = await read_projection(run_id) or {}
        cases = filed_cases(
            run_id,
            handoff_keys(projection.get("handoffs")),
            _run_origin(run_id, run_service),
        )
        restated = projection.get("report_markdown")
        if restated:
            run_service.set_result_summary(run_id, resolve_cases(restated, cases))
    except Exception as exc:  # noqa: BLE001
        logger.warning("could not restate the stored summary of %s: %s", run_id, exc)
    return cases


def _run_origin(run_id: str, run_service: WorkflowRunService) -> Optional[str]:
    origin = ((run_service.get_run(run_id) or {}).get("trigger_context") or {}).get(
        "case_id"
    )
    return str(origin) if origin else None


@router.delete(
    "/workflows/runs/{run_id}",
    dependencies=[permission_gate("automation.write")],
)
async def delete_workflow_run(
    run_id: str,
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
    current_user: User = Depends(get_current_user),
):
    """Remove a finished run from the listings.

    A mark, not a drop: the row and the agent ledger behind it stay
    readable by run_id, because that ledger is the only account of what
    the agents did. A run still in flight is refused — cancel it first,
    so nothing is hidden while a worker is still writing to it.
    """
    run = run_service.get_run(run_id, readable=True)
    if not run:
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    if run.get("status") in LIVE_RUN_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="This run has not finished. Cancel it before removing it.",
        )
    if not run_service.delete_run(run_id, changed_by=str(current_user.user_id)):
        raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
    return {"success": True, "run_id": run_id}


@router.get("/workflows/{workflow_id}/runs", dependencies=_RUN_READ)
async def list_workflow_runs(
    workflow_id: str,
    status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
):
    """List past executions of ``workflow_id``, newest first.

    Omits ``result_summary`` from each entry so the listing stays
    light; use GET /workflows/runs/{run_id} for the full detail.
    """
    # Light-touch bounds so a buggy caller can't ask for 10k rows.
    limit = max(1, min(limit, 200))
    offset = max(0, offset)

    hidden: List[int] = []
    runs = run_service.list_runs(
        workflow_id=workflow_id,
        status=status,
        limit=limit,
        offset=offset,
        readable=True,
        hidden=hidden,
    )
    _stamp_rated_status(run_service, runs)
    # Runs on a restricted case the caller can't read: left out, and counted.
    return {
        "workflow_id": workflow_id,
        "runs": runs,
        "hidden": hidden[0] if hidden else 0,
    }


def _principal_of(user: User) -> Optional[str]:
    return getattr(user, "principal_id", None) or getattr(user, "user_id", None)
