# Agent runs — the frozen /api/v1/agent-runs surface: start, list, get, steer.
# "Runs" in 1.0 means agent runs (not workflow runs); see core/api/v1/README.md.

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any, Dict, Optional

import anyio.from_thread
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import text

from core.agents import run_limits
from core.agents.attribution import (
    TrailWriteError,
    note_run_start,
    note_terminal,
    phase_actors,
    plugin_actor,
)
from core.agents.directives import (
    DIRECTIVE_FIELDS,
    DIRECTIVE_KINDS,
    InvalidDirective,
    RunAlreadyEnded,
    UnknownRun,
    enqueue_directive,
    refuse_unpermitted,
)
from core.agents.operator_manifest import added_request
from core.agents.queue import (
    RUN_KINDS,
    build_start_job,
    enqueue_run,
    new_run_id,
)
from core.auth import tool_principal
from core.auth.current_user import get_current_user
from core.auth.permissions import RUN_CONTENT_GATES, covered, permission_gate
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import User
from core.workflows.enablement import disabled_message, is_enabled
from core.workflows.hidden_run import hide_run_reply, resolve_typed
from core.workflows.hypothesis_subjects import SubjectsRefused
from core.workflows.redecision_hold import NOT_STARTED_HERE, WORKFLOW_ID
from core.workflows.run_status import FINISHED_RUN_STATUSES
from core.workflows.workflow_run_service import WorkflowRunService, run_hidden

router = APIRouter()

_RUN_AGENTS = [permission_gate("ai_chat.use")]
router.dependencies.append(permission_gate("ai_chat.use"))

ROUTER_META = RouterMeta(
    prefix="/api/v1/agent-runs",
    tags=["agent-runs"],
    auth=Auth.REQUIRED,
    legacy_prefixes=("/api/agent-runs",),
)
logger = logging.getLogger(__name__)

# The scheme the agent layer resolves against /internal/playbooks
# (services/agent/core/playbooks.ts::WORKFLOW_SCHEME).
WORKFLOW_SCHEME = "workflow:"


class StartRunRequest(BaseModel):
    run_kind: str = Field(default="hunt", description=f"One of {', '.join(RUN_KINDS)}.")
    arch: str = Field(
        default="",
        description="Must be empty: the arch comes from the run-kind registry.",
    )
    playbook: str = Field(
        ...,
        description="A workflow reference, workflow:<id>, naming an enabled workflow.",
    )
    config: str = Field(
        ..., description="Must be empty: the workflow reference carries its config."
    )
    prompt: str = Field(default="", description="What the run is being asked to do.")
    overrides: Optional[Dict[str, Any]] = Field(
        default=None,
        description=(
            "Per-run budgets and runtime limits. The dollar ceiling"
            " (budgets.max_cost_usd) is checked before each model call, so a run can end above it by the cost of the call it was making"
            " (which can include retries). Calls that couldn't be priced (up to 3),"
            " calls whose usage had to be estimated, and requests a provider billed"
            " but Vigil recorded as nothing aren't fully counted. The allowance "
            "starts again when a run resumes."
        ),
    )
    model: Optional[Dict[str, Any]] = Field(
        default=None,
        description=(
            "A model for this run only, {provider, model, effort?}: an active"
            " provider's id and a model it lists. Hunt kinds only. The site's"
            " investigation assignment is unchanged; a refused one answers 422 with why."
        ),
    )
    tenant_id: Optional[str] = Field(
        default=None,
        deprecated=True,
        description="Accepted and ignored: Vigil has no tenant model.",
    )


class StartRunResponse(BaseModel):
    run_id: str
    job_id: str


class RunStatusResponse(BaseModel):
    run_id: str
    status: str = Field(..., description="queued, running or terminal.")
    events: int = Field(
        ..., description="Events on the ledger, so progress is visible."
    )
    outcome: Optional[str] = None
    reason: Optional[str] = None
    stop_cause: Optional[str] = Field(
        default=None,
        description="Why it stopped, beside the outcome. On a completed run: the answer was cut off and is incomplete.",
    )


class RunListItem(BaseModel):
    run_id: Optional[str] = None
    run_kind: Optional[str] = Field(
        default=None, description="hunt, lead, compose, ... — from the run's trigger."
    )
    status: Optional[str] = None
    triggered_by: Optional[str] = None
    started_at: Optional[str] = None
    finished_at: Optional[str] = None


class RunListResponse(BaseModel):
    runs: list[RunListItem]
    count: int = Field(..., description="Number of runs in this page.")
    hidden: int = Field(
        default=0,
        description="Runs that matched but are on a restricted case the caller can't read, left out.",
    )


# List agent runs newest-first from workflow_runs (filtered to source=agent);
# per-run detail is GET /{run_id}, which reads the ledger. See README.
@router.get("", response_model=RunListResponse)
@covered(hides=True)
def list_runs(
    status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> RunListResponse:
    from core.workflows.workflow_run_service import WorkflowRunService

    limit = max(1, min(limit, 200))
    offset = max(0, offset)
    hidden: list[int] = []
    rows = WorkflowRunService().list_runs(
        workflow_source="agent",
        status=status,
        limit=limit,
        offset=offset,
        readable=True,
        hidden=hidden,
    )
    items = [
        RunListItem(
            run_id=r.get("run_id"),
            run_kind=(r.get("trigger_context") or {}).get("run_kind"),
            status=r.get("status"),
            triggered_by=r.get("triggered_by"),
            started_at=(str(r["started_at"]) if r.get("started_at") else None),
            finished_at=(str(r["finished_at"]) if r.get("finished_at") else None),
        )
        for r in rows
    ]
    return RunListResponse(
        runs=items, count=len(items), hidden=hidden[0] if hidden else 0
    )


# Mint a run id and enqueue it. The worker opens the ledger, not this call.
@router.post(
    "", dependencies=_RUN_AGENTS, response_model=StartRunResponse, status_code=202
)
async def start_run(
    request: StartRunRequest,
    http_request: Request,
    user: User = Depends(get_current_user),
) -> StartRunResponse:
    if request.run_kind not in RUN_KINDS:
        raise HTTPException(
            status_code=400, detail=f"unknown run_kind: {request.run_kind}"
        )

    # Spec sources are the install's own definitions: a caller names a workflow,
    # never a file for the worker to read.
    named = request.playbook.removeprefix(WORKFLOW_SCHEME).strip()
    if not request.playbook.startswith(WORKFLOW_SCHEME) or not named:
        raise HTTPException(
            status_code=422, detail="playbook must be a workflow:<id> reference"
        )
    # Re-decision is enqueued by its starter, not this surface.
    if named == WORKFLOW_ID:
        raise HTTPException(status_code=422, detail=NOT_STARTED_HERE)
    # A try runs once, from POST /api/agents/custom/try, carrying its trial mark.
    from core.workflows.workflows_service import AGENT_TRY_PREFIX

    if named.startswith(AGENT_TRY_PREFIX):
        raise HTTPException(
            status_code=422, detail="A try is started from /api/agents/custom/try"
        )
    if request.arch or request.config:
        raise HTTPException(
            status_code=422,
            detail="arch and config must be empty; files are not accepted",
        )
    if not is_enabled(named):
        raise HTTPException(status_code=409, detail=disabled_message(named))
    # The playbook fetch would refuse it later; refuse before a run row exists.
    from core.llm import target
    from core.workflows.workflows_service import (
        WorkflowsService,
        _model_of,
        check_run_model,
    )

    try:
        # The definition's kind, not the caller's run_kind: the playbook fetch judges
        # by the definition, and a refusal there would come after the run row.
        definition = WorkflowsService().get_workflow(named) if request.model else None
        chosen = check_run_model(
            request.model, definition.run_kind if definition else request.run_kind
        )
    except target.ModelChoiceRefused as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if chosen is None and target.resolve_component("investigation") is None:
        raise HTTPException(status_code=503, detail=target.NO_PROVIDER_DETAIL)

    try:
        run_limits.check_overrides(request.overrides)
    except run_limits.OverrideRefused as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    run_id = new_run_id()
    payload: Dict[str, Any] = {
        "arch": request.arch,
        "playbook": request.playbook,
        "config": request.config,
        "prompt": request.prompt,
    }
    if request.overrides is not None:
        payload["overrides"] = request.overrides
    if chosen is not None:
        payload["model"] = chosen

    raw_person = getattr(user, "principal_id", None) or getattr(user, "user_id", None)
    person_id = raw_person if isinstance(raw_person, str) and raw_person else None
    actor = plugin_actor(request.run_kind)
    # Best-effort: without a workflow_runs row a parked run cannot raise an
    # answerable checkpoint. Like every write to that table, the ledger is truth.
    sid = tool_principal.sid_of(http_request)
    _begin_run_row(run_id, request, user.username, person_id, sid)

    try:
        await asyncio.to_thread(
            note_run_start,
            run_id=run_id,
            actor=actor,
            origin_kind="person",
            origin=person_id or "",
            spec=payload,
            model=_model_of(payload),
        )
    except TrailWriteError as exc:
        logger.error("run %s was not recorded on the trail: %s", run_id, exc)
        WorkflowRunService().finalize_run(
            run_id, status="failed", error="the action could not be recorded"
        )
        raise HTTPException(
            status_code=503, detail="the action could not be recorded"
        ) from exc

    try:
        job = build_start_job(
            run_id=run_id,
            run_kind=request.run_kind,
            # The skills an operator added ride the job, not the trail entry.
            request={
                **payload,
                **await asyncio.to_thread(added_request, request.run_kind),
            },
            enqueued_by=user.username,
            principal=tool_principal.mint(
                user.username,
                person_id=person_id,
                agent_id=actor,
                run_id=run_id,
                origin="person",
                ttl=tool_principal.RUN_TTL,
                sid=sid,
            ),
            actor=actor,
            origin="person",
        )
    except SubjectsRefused as exc:  # the row made above must not stay running
        WorkflowRunService().finalize_run(run_id, status="failed", error=str(exc))
        await asyncio.to_thread(note_terminal, run_id, "failed", "")
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        job_id = await enqueue_run(job)
    except Exception as exc:  # the queue is the only thing this endpoint can fail on
        logger.error("failed to enqueue agent run %s: %s", run_id, exc)
        WorkflowRunService().finalize_run(
            run_id, status="failed", error="run queue unavailable"
        )
        await asyncio.to_thread(note_terminal, run_id, "failed", "")
        raise HTTPException(status_code=503, detail="run queue unavailable") from exc

    return StartRunResponse(run_id=run_id, job_id=job_id)


# start_run has already checked the playbook is a workflow reference; the row is
# named for that workflow and carries its phases.
def _begin_run_row(
    run_id: str,
    request: StartRunRequest,
    triggered_by: str,
    person_id: Optional[str] = None,
    sign_in_id: Optional[str] = None,
) -> None:
    from core.workflows.workflow_run_service import WorkflowRunService
    from core.workflows.workflows_service import WorkflowsService

    workflow_id = request.playbook.removeprefix(WORKFLOW_SCHEME).strip()
    phases: Dict[str, str] = {}
    version: Optional[int] = None
    try:
        workflow = WorkflowsService().get_workflow(workflow_id)
    except Exception as exc:  # noqa: BLE001 — the row is best-effort
        logger.warning("no playbook phases for %s: %s", workflow_id, exc)
        workflow = None
    if workflow is not None:
        phases = phase_actors(workflow.phases)
        version = workflow.version
    WorkflowRunService().begin_run(
        workflow_id=workflow_id,
        workflow_name=workflow.name if workflow is not None else workflow_id,
        workflow_source="agent",
        workflow_version=version,
        trigger_context={
            "run_kind": request.run_kind,
            "prompt": request.prompt,
            **({"phase_agents": phases} if phases else {}),
        },
        triggered_by=triggered_by,
        triggered_by_principal_id=person_id,
        run_id=run_id,
        sign_in_id=sign_in_id,
    )


# Reports from state the worker persisted, using only the two permitted reads
# against agent_events; workflow_runs says whether the run was accepted at all.
# reason is the run's report, clamped: what the run read.
@router.get(
    "/{run_id}", dependencies=RUN_CONTENT_GATES, response_model=RunStatusResponse
)
@covered(hides=True)
def get_run(
    run_id: str, session: UnitOfWorkSession, request: Request
) -> RunStatusResponse:
    # Canonical form: workflow_runs.run_id is text, so the compare there is exact.
    try:
        run_id = str(uuid.UUID(run_id))
    except ValueError:
        raise HTTPException(status_code=404, detail=f"no such run: {run_id}") from None
    if run_hidden(session, run_id):
        raise HTTPException(status_code=404, detail=f"no such run: {run_id}")
    # A sync handler: the ledger read runs on the event loop that serves it.
    anyio.from_thread.run(hide_run_reply, request, run_id)

    counted = session.execute(
        text(
            "SELECT count(*) AS events FROM agent_events WHERE run_id = CAST(:run_id AS uuid)"
        ),
        {"run_id": run_id},
    ).one_or_none()
    events = int(counted.events) if counted is not None else 0
    if events == 0:
        # Only the worker writes agent_events; POST wrote workflow_runs. A row with no
        # events is not picked up yet, or ended before its ledger opened (the mirror's).
        row = session.execute(
            text(
                "SELECT status, outcome, error, reason, stop_cause FROM workflow_runs WHERE run_id = :run_id"
            ),
            {"run_id": run_id},
        ).one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail=f"no such run: {run_id}")
        if row.status in FINISHED_RUN_STATUSES:
            return RunStatusResponse(
                run_id=run_id,
                status="terminal",
                events=0,
                outcome=row.outcome or row.status,
                reason=row.reason or row.error,
                stop_cause=row.stop_cause,
            )
        return RunStatusResponse(run_id=run_id, status="queued", events=0)

    terminal = session.execute(
        text(
            "SELECT payload FROM agent_events "
            "WHERE run_id = CAST(:run_id AS uuid) AND kind = 'terminal' ORDER BY seq LIMIT 1"
        ),
        {"run_id": run_id},
    ).one_or_none()
    if terminal is None:
        return RunStatusResponse(run_id=run_id, status="running", events=events)

    payload = terminal.payload
    return RunStatusResponse(
        run_id=run_id,
        status="terminal",
        events=events,
        outcome=payload.get("outcome"),
        reason=payload.get("reason"),
        stop_cause=payload.get("stop_cause"),
    )


class DirectiveRequest(BaseModel):
    kind: str = Field(..., description=f"One of {', '.join(DIRECTIVE_KINDS)}.")
    text: str = Field(
        default="",
        max_length=2000,
        description="What the operator is telling the run.",
    )
    actor: Optional[str] = Field(
        default=None, description="Who is steering. Defaults to the session user."
    )
    fields: Optional[Dict[str, Any]] = Field(
        default=None, description=f"Any of {', '.join(DIRECTIVE_FIELDS)}."
    )


class DirectiveResponse(BaseModel):
    directive_id: str
    kind: str
    created_at: str


# Steer a run that is already going. It queues rather than journals: the run
# holding the ledger is what turns a directive into a ledger event.
@router.post(
    "/{run_id}/directives",
    dependencies=_RUN_AGENTS,
    response_model=DirectiveResponse,
    status_code=202,
)
@covered(hides=True)
def queue_directive(
    run_id: str,
    body: DirectiveRequest,
    request: Request,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
) -> DirectiveResponse:
    # Canonical before any check: workflow_runs and approvals key on the text, while
    # the queue casts to uuid, so an upper-case id would skip four-eyes.
    try:
        run_id = str(uuid.UUID(run_id))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"not a run id: {run_id}") from None
    if run_hidden(session, run_id):
        raise HTTPException(status_code=404, detail=f"no such run: {run_id}")
    principal = getattr(current_user, "principal_id", None) or getattr(
        current_user, "user_id", None
    )
    refuse_unpermitted(
        session, run_id, body.kind, body.fields, current_user.user_id, principal
    )
    # A hidden person writes pseudonyms: the run is told the real values, or the
    # directive is refused when one names nothing on the run.
    fields = dict(body.fields) if body.fields else body.fields
    typed = {"text": body.text}
    if fields and isinstance(fields.get("entity_key"), str):
        typed["entity_key"] = fields["entity_key"]
    typed = anyio.from_thread.run(resolve_typed, request, run_id, typed)
    if "entity_key" in typed:
        fields["entity_key"] = typed["entity_key"]
    text_ = typed["text"] or ""
    try:
        directive = enqueue_directive(
            session,
            run_id=run_id,
            kind=body.kind,
            body=text_,
            actor=current_user.username,
            fields=fields,
            actor_principal_id=principal,
        )
    except UnknownRun as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except RunAlreadyEnded as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except InvalidDirective as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except TrailWriteError as exc:
        raise HTTPException(
            status_code=503, detail="the action could not be recorded"
        ) from exc

    if body.kind == "abort":
        from core.workflows.run_cancel import withdraw_on_stop

        withdraw_on_stop(run_id, current_user.username, text_)

    return DirectiveResponse(
        directive_id=directive["directive_id"],
        kind=directive["kind"],
        created_at=directive["created_at"],
    )
