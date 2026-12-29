"""Cases API endpoints."""

import asyncio
import logging
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Dict, List, Optional

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    UploadFile,
)
from pydantic import BaseModel, Field, field_validator

from core.agents.projections import read_events
from core.auth.hidden_identities import call_results, resolver
from core.auth.permissions import (
    HIDE_SCOPE_KEY,
    KNOWN_SCOPE_KEY,
    RUN_CONTENT_READ,
    covered,
    missing_permission,
    permission_gate,
)
from core.cases import bulk_close as bulk_close_service
from core.cases import (
    case_journal_service,
    case_records_service,
    case_standing,
    open_disagreements,
)
from core.cases.agent_closure import closer_is_person
from core.cases.assignee import (
    require_current_owner,
    resolve_assignee,
    task_is_open,
    with_owner_state,
)
from core.cases.case_access import readable
from core.cases.case_attachment_service import attach_document
from core.cases.case_collaboration_service import CaseCollaborationService
from core.cases.case_evidence_service import CaseEvidenceService
from core.cases.case_handoff import ESCALATE_REPLACED
from core.cases.case_notification_service import WATCHER_NOTIFICATION_TYPES
from core.cases.case_record import merge_record, unread_row
from core.cases.case_sla_service import CaseSLAService, SlaOutcome
from core.cases.case_state import case_run_refs, primary_choice, run_ids
from core.cases.case_workflow_service import _CAUSE_OMITTED
from core.cases.closure import (
    ClosureCategory,
    FalsePositiveCause,
    requested_category,
)
from core.cases.run_reports import case_for_reader, reads_run_content
from core.documents.extract import ACCEPTED_TYPES, DocumentRefused, spool_upload
from core.exceptions import CaseBusy, CaseClosed, NotFoundError
from core.memory import parallel_hold
from core.routing import Auth, OptionalUnitOfWorkSession, RouterMeta, UnitOfWorkSession
from core.storage.database_data_service import DatabaseDataService
from core.storage.models import User
from core.storage.schemas import (
    CaseCommentSchema,
    CaseEscalationSchema,
    CaseEvidenceSchema,
    CaseRelationshipSchema,
    CaseSchema,
    CaseSLASchema,
    CaseSLAStatusSchema,
    CaseTaskSchema,
    CaseWatcherSchema,
)
from core.storage.schemas.case_api import (
    CLOSED_RESPONSE,
    BulkClosePreviewResponse,
    BulkCloseResponse,
    CaseCommentsResponse,
    CaseEscalationsResponse,
    CaseHeldImportsResponse,
    CasePurgeResponse,
    CaseRecordResponse,
    CaseRelationshipsResponse,
    CaseStandingResponse,
    CaseSuccessResponse,
    CaseTasksResponse,
    CaseWatchersResponse,
)
from services.api.middleware.auth import get_current_user

logger = logging.getLogger(__name__)

router = APIRouter()
router.dependencies.append(permission_gate("cases.read"))

_CASES_WRITE = [permission_gate("cases.write")]
_CASES_CLOSE = [*_CASES_WRITE, permission_gate("cases.close")]
# Routes a hidden-identity reader reaches are @covered(hides=True), writes too:
# the reply edge hides what they return (#6997). Deletes and the escalate stub
# stay uncovered.

ROUTER_META = RouterMeta(
    prefix="/api/cases",
    tags=["cases"],
    auth=Auth.REQUIRED,
)
data_service = DatabaseDataService()


class ActivityAdd(BaseModel):
    """Add activity to case."""

    activity_type: str  # e.g., "note", "status_change", "finding_added", "action_taken"
    description: str
    details: Optional[Dict[str, Any]] = None


class ResolutionStepAdd(BaseModel):
    """Add resolution step to case."""

    description: str
    action_taken: str
    result: Optional[str] = None


@router.delete(
    "/all",
    dependencies=[*_CASES_WRITE, permission_gate("cases.delete")],
    response_model=CasePurgeResponse,
)
async def clear_all_cases(
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Delete all cases and case-derived generated data (requires cases.delete).

    Restricted cases the caller may not read are kept and counted (#4354).
    """
    # The purge's one trail entry commits with it (case_trail.PURGE).
    result = case_records_service.purge_all_cases(session, current_user.username)
    killed = len(result.killed_investigation_ids)

    kept = (
        f"; {result.kept} restricted case{'' if result.kept == 1 else 's'} kept"
        if result.kept
        else ""
    )
    return {
        "success": True,
        "deleted": result.cases,
        "killed_investigations": killed,
        "restricted_kept": result.kept,
        "message": (
            f"Deleted {result.cases} cases and case-derived records; "
            f"killed {killed} live investigations{kept}"
        ),
    }


class BulkClosePreviewRequest(BaseModel):
    """Cases to inspect before closing together."""

    case_ids: List[str] = Field(min_length=1)


class BulkCloseRequest(BaseModel):
    """Close ticked cases together with one outcome and one reason."""

    case_ids: List[str] = Field(min_length=1)
    closure_category: ClosureCategory
    outcome: Optional[ClosureCategory] = None
    false_positive_reason: Optional[str] = None
    false_positive_cause: Optional[FalsePositiveCause] = None
    closure_notes: Optional[str] = None
    reason: Optional[str] = None
    snapshots: Dict[str, str] = Field(default_factory=dict)
    confirmed_case_ids: List[str] = Field(default_factory=list)


def _require_console_person() -> None:
    if not closer_is_person():
        raise HTTPException(
            status_code=403,
            detail="Only a person signed in to the console can bulk-close cases.",
        )


@router.post(
    "/bulk-close/preview",
    dependencies=_CASES_CLOSE,
    response_model=BulkClosePreviewResponse,
)
def preview_bulk_close(
    data: BulkClosePreviewRequest,
    current_user: User = Depends(get_current_user),
):
    """Inspect ticked cases for bulk closing (console-only)."""
    _require_console_person()
    return bulk_close_service.preview_bulk_close(data.case_ids)


@router.post(
    "/bulk-close",
    dependencies=_CASES_CLOSE,
    response_model=BulkCloseResponse,
)
def execute_bulk_close(
    data: BulkCloseRequest,
    current_user: User = Depends(get_current_user),
):
    """Close ticked cases one by one in separate transactions (console-only)."""
    _require_console_person()
    try:
        category = requested_category(data.closure_category, data.outcome)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    reason_text = (
        (data.reason or "").strip()
        or (data.false_positive_reason or "").strip()
        or (data.closure_notes or "").strip()
    )
    if (
        category
        in (
            ClosureCategory.FALSE_ALARM,
            ClosureCategory.EXPECTED_ACTIVITY,
            ClosureCategory.FALSE_POSITIVE,
        )
        and not reason_text
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "Say why this is a false alarm or expected activity — "
                "it becomes the reason on the record."
            ),
        )
    cause = (
        (data.false_positive_cause.value if data.false_positive_cause else None)
        if "false_positive_cause" in data.model_fields_set
        else _CAUSE_OMITTED
    )
    return bulk_close_service.execute_bulk_close(
        case_ids=data.case_ids,
        category=category,
        closed_by=current_user.username,
        false_positive_reason=data.false_positive_reason,
        false_positive_cause=cause,
        closure_notes=data.closure_notes,
        reason=data.reason,
        snapshots=data.snapshots,
        confirmed_case_ids=data.confirmed_case_ids,
    )


@router.post(
    "/{case_id}/activities",
    dependencies=_CASES_WRITE,
    response_model=CaseSchema,
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def add_case_activity(
    case_id: str,
    activity: ActivityAdd,
    current_user: User = Depends(get_current_user),
):
    """
    Add an activity/action to a case.

    Not async: the append waits for the case's lock, which must not stall the
    event loop a holder needs to commit.

    Args:
        case_id: The case ID
        activity: Activity data

    Returns:
        Updated case
    """
    if not data_service.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    if case_journal_service.reserved_activity_type(activity.activity_type):
        raise HTTPException(
            status_code=400,
            detail=f"activity_type {activity.activity_type!r} is reserved for Vigil",
        )

    added = case_journal_service.append_activity(
        data_service,
        case_id,
        activity_type=activity.activity_type,
        description=activity.description,
        details=activity.details,
    )
    if added is None:
        raise HTTPException(status_code=500, detail="Failed to add activity")

    return case_for_reader(
        data_service.get_case(case_id), reads_run_content(current_user.user_id)
    )


@router.post(
    "/{case_id}/resolution-steps",
    dependencies=_CASES_WRITE,
    response_model=CaseSchema,
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def add_resolution_step(
    case_id: str,
    step: ResolutionStepAdd,
    current_user: User = Depends(get_current_user),
):
    """
    Add a resolution step to a case.

    Args:
        case_id: The case ID
        step: Resolution step data

    Returns:
        Updated case
    """
    if not data_service.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found")

    added = case_journal_service.append_resolution_step(
        data_service,
        case_id,
        description=step.description,
        action_taken=step.action_taken,
        result=step.result,
    )
    if added is None:
        raise HTTPException(status_code=500, detail="Failed to add resolution step")

    return case_for_reader(
        data_service.get_case(case_id), reads_run_content(current_user.user_id)
    )


@router.delete(
    "/{case_id}",
    response_model=CaseSuccessResponse,
    dependencies=[permission_gate("cases.delete")],
)
async def delete_case(
    case_id: str,
    session: UnitOfWorkSession,
    current_user: Annotated[User, Depends(get_current_user)],
):
    """Delete a case that has no live Investigation (#1001)."""
    # Demo cases live in memory, not in the session, and nothing investigates
    # them, so there is no live run to guard against.
    if data_service.is_demo_mode():
        if not data_service.delete_case(case_id):
            raise HTTPException(status_code=404, detail="Case not found")
        return {"success": True}

    # The delete's trail entry commits with it (case_trail.DELETE).
    live = case_records_service.delete_case(session, case_id)

    if live is None:
        raise HTTPException(status_code=404, detail="Case not found")
    if live:
        plural = "s" if len(live) != 1 else ""
        raise HTTPException(
            status_code=409,
            detail=(
                f"case has {len(live)} live investigation{plural} "
                f"({', '.join(live)}); kill or finish them first"
            ),
        )
    return {"success": True}


# =============================================================================
# Enhanced Case Management Endpoints
# =============================================================================


# SLA Management
class SLAAssign(BaseModel):
    """Assign SLA to case."""

    sla_policy_id: Optional[str] = None


# Why an assignment was refused, in the caller's terms. A 500 said "something
# went wrong here", which was never true of any of these: each one is a thing
# the operator named and can act on.
_SLA_REFUSALS = {
    SlaOutcome.NO_SUCH_CASE: (404, "Case {case_id} not found"),
    SlaOutcome.POLICY_NOT_FOUND: (404, "SLA policy {policy_id} not found"),
    SlaOutcome.POLICY_RETIRED: (
        409,
        "SLA policy {policy_id} is deactivated, so no new case takes it. "
        "Name an active policy, or reactivate this one with "
        "PUT /api/sla-policies/{policy_id} (is_active=true).",
    ),
    SlaOutcome.NO_DEFAULT_POLICY: (
        409,
        "No active default SLA policy exists for this case's priority.",
    ),
    SlaOutcome.CASE_CLOSED: (
        409,
        "Case {case_id} is closed, so it takes no new SLA. "
        "Reopen the case to assign one.",
    ),
}


@router.post("/{case_id}/sla", dependencies=_CASES_WRITE, response_model=CaseSLASchema)
@covered(hides=True)
def assign_sla(
    case_id: str,
    data: SLAAssign,
    current_user: User = Depends(get_current_user),
):
    """Assign SLA policy to case. Who assigned it is the signed-in user."""
    sla_service = CaseSLAService()
    assignment = sla_service.assign_sla_to_case(
        case_id, data.sla_policy_id, record=True, signed_in=current_user.username
    )

    refusal = _SLA_REFUSALS.get(assignment.outcome)
    if refusal is not None:
        status_code, detail = refusal
        raise HTTPException(
            status_code=status_code,
            detail=detail.format(
                case_id=case_id, policy_id=assignment.policy_id or data.sla_policy_id
            ),
        )

    return CaseSLASchema.dump(assignment.sla)


@router.get("/{case_id}/sla", response_model=Optional[CaseSLAStatusSchema])
@covered(hides=True)
async def get_case_sla(case_id: str):
    """Get SLA status for case, or null when the case has no SLA."""
    sla_service = CaseSLAService()
    return sla_service.get_sla_status(case_id)


@router.post(
    "/{case_id}/sla/pause",
    dependencies=_CASES_WRITE,
    response_model=CaseSuccessResponse,
)
@covered(hides=True)
def pause_sla(case_id: str, current_user: User = Depends(get_current_user)):
    """Pause SLA timer. Who paused it is the signed-in user."""
    sla_service = CaseSLAService()
    success = sla_service.pause_sla(case_id, signed_in=current_user.username)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to pause SLA")
    return {"success": True}


@router.post(
    "/{case_id}/sla/resume",
    dependencies=_CASES_WRITE,
    response_model=CaseSuccessResponse,
)
@covered(hides=True)
def resume_sla(case_id: str, current_user: User = Depends(get_current_user)):
    """Resume SLA timer. Who resumed it is the signed-in user."""
    sla_service = CaseSLAService()
    success = sla_service.resume_sla(case_id, signed_in=current_user.username)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to resume SLA")
    return {"success": True}


# Comments and Collaboration
class CommentAdd(BaseModel):
    """Add comment to case."""

    author: Optional[str] = Field(
        default=None,
        description="Ignored: the signed-in user is recorded as the author.",
    )
    content: str
    parent_comment_id: Optional[int] = None


@router.get("/{case_id}/comments", response_model=CaseCommentsResponse)
@covered(hides=True)
async def get_comments(case_id: str):
    """Get all comments for case."""
    collab_service = CaseCollaborationService()
    comments = collab_service.get_case_comments(case_id)
    # After the case read check above: anyone who may read the comments sees this.
    hold = await asyncio.to_thread(parallel_hold.current)
    return {
        "comments": CaseCommentSchema.dump_many(comments),
        "withheld_from_runs": (
            "off" if hold is None else "parallel_run" if hold.run_id else "unchecked"
        ),
    }


@router.post(
    "/{case_id}/comments",
    dependencies=_CASES_WRITE,
    response_model=CaseCommentSchema,
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def add_comment(
    case_id: str,
    data: CommentAdd,
    request: Request,
    current_user: User = Depends(get_current_user),
):
    """Add comment to case."""
    collab_service = CaseCollaborationService()
    # A hidden person's pseudonyms are stored as the values they stand for (#7124).
    content = resolver(case_id, hidden=bool(request.scope.get(HIDE_SCOPE_KEY))).text(
        data.content
    )
    # The body field stays for clients that still send it; the record names the session user.
    comment = collab_service.add_comment(
        case_id, current_user.username, content, data.parent_comment_id
    )
    if not comment:
        raise HTTPException(status_code=500, detail="Failed to add comment")
    return CaseCommentSchema.dump(comment)


class CommentUpdate(BaseModel):
    """Update comment."""

    content: str


@router.put(
    "/{case_id}/comments/{comment_id}",
    dependencies=_CASES_WRITE,
    response_model=CaseSuccessResponse,
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def update_comment(
    case_id: str,
    comment_id: int,
    data: CommentUpdate,
    request: Request,
    current_user: User = Depends(get_current_user),
):
    """Update a comment on this case. The editor is the signed-in user."""
    collab_service = CaseCollaborationService()
    content = resolver(case_id, hidden=bool(request.scope.get(HIDE_SCOPE_KEY))).text(
        data.content
    )
    updated = collab_service.update_comment(
        case_id, comment_id, content, current_user.username
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Comment not found")
    return {"success": True}


@router.delete(
    "/{case_id}/comments/{comment_id}",
    dependencies=_CASES_WRITE,
    response_model=CaseSuccessResponse,
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def delete_comment(
    case_id: str,
    comment_id: int,
    current_user: User = Depends(get_current_user),
):
    """Delete a comment on this case. Who deleted it is the signed-in user."""
    collab_service = CaseCollaborationService()
    deleted = collab_service.delete_comment(case_id, comment_id, current_user.username)
    if not deleted:
        raise HTTPException(status_code=404, detail="Comment not found")
    return {"success": True}


# Watchers
class WatcherAdd(BaseModel):
    """Add watcher to case."""

    user_id: str
    # Keys are restricted to WATCHER_NOTIFICATION_TYPES: senders read this map
    # with ``prefs.get(notification_type, True)``, so any other key is
    # stored and never consulted. Accepting one silently told the caller they
    # had suppressed a notification they will still receive. See #553.
    notification_preferences: Optional[Dict[str, bool]] = None

    @field_validator("notification_preferences")
    @classmethod
    def _known_notification_types(
        cls, v: Optional[Dict[str, bool]]
    ) -> Optional[Dict[str, bool]]:
        unknown = sorted(set(v or {}) - WATCHER_NOTIFICATION_TYPES)
        if unknown:
            raise ValueError(
                f"unknown notification types: {unknown}; "
                f"known types: {sorted(WATCHER_NOTIFICATION_TYPES)}"
            )
        return v


@router.post(
    "/{case_id}/watchers", dependencies=_CASES_WRITE, response_model=CaseWatcherSchema
)
@covered(hides=True)
def add_watcher(
    case_id: str,
    data: WatcherAdd,
    current_user: User = Depends(get_current_user),
):
    """Add watcher to case."""
    collab_service = CaseCollaborationService()
    watcher = collab_service.add_watcher(
        case_id,
        data.user_id,
        data.notification_preferences,
        added_by=current_user.username,
    )
    if not watcher:
        if not data_service.get_case(case_id):
            raise HTTPException(status_code=404, detail="Case not found")
        raise HTTPException(status_code=500, detail="Failed to add watcher")
    return CaseWatcherSchema.dump(watcher)


@router.delete(
    "/{case_id}/watchers/{user_id}",
    dependencies=_CASES_WRITE,
    response_model=CaseSuccessResponse,
)
@covered(hides=True)
def remove_watcher(
    case_id: str,
    user_id: str,
    current_user: User = Depends(get_current_user),
):
    """Remove watcher from case."""
    collab_service = CaseCollaborationService()
    success = collab_service.remove_watcher(
        case_id, user_id, removed_by=current_user.username
    )
    if not success:
        if not data_service.get_case(case_id):
            raise HTTPException(status_code=404, detail="Case not found")
        raise HTTPException(status_code=500, detail="Failed to remove watcher")
    return {"success": True}


@router.get("/{case_id}/watchers", response_model=CaseWatchersResponse)
@covered(hides=True)
async def get_watchers(case_id: str):
    """Get all watchers for case."""
    collab_service = CaseCollaborationService()
    watchers = collab_service.get_case_watchers(case_id)
    return {"watchers": CaseWatcherSchema.dump_many(watchers)}


# Evidence Management


class ChainOfCustodyAdd(BaseModel):
    """Add chain of custody entry."""

    action: str
    user: Optional[str] = Field(
        default=None,
        description="Ignored: the signed-in user is recorded as the actor.",
    )
    notes: Optional[str] = None


@router.post(
    "/{case_id}/evidence/{evidence_id}/chain-of-custody",
    dependencies=_CASES_WRITE,
    response_model=CaseSuccessResponse,
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def add_custody_entry(
    case_id: str,
    evidence_id: int,
    data: ChainOfCustodyAdd,
    current_user: User = Depends(get_current_user),
):
    """Add chain of custody entry."""
    evidence_service = CaseEvidenceService()
    success = evidence_service.add_chain_of_custody_entry(
        case_id, evidence_id, data.action, current_user.username, data.notes
    )
    if not success:
        raise HTTPException(status_code=500, detail="Failed to add custody entry")
    return {"success": True}


# IOC Management


# Task Management
class TaskAdd(BaseModel):
    """Add task to case."""

    title: str
    description: Optional[str] = None
    assignee: Optional[str] = None
    priority: str = "medium"
    due_date: Optional[datetime] = None
    checklist_items: Optional[List[Dict]] = None


@router.post(
    "/{case_id}/tasks",
    dependencies=_CASES_WRITE,
    response_model=CaseTaskSchema,
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def add_task(
    case_id: str,
    data: TaskAdd,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Add task to case. Who added it is the signed-in user."""

    task = case_records_service.add_task(
        session,
        case_id,
        title=data.title,
        description=data.description,
        assignee=resolve_assignee(session, data.assignee),
        priority=data.priority,
        due_date=data.due_date,
        checklist_items=data.checklist_items,
        signed_in=current_user.username,
    )
    return CaseTaskSchema.dump(task)


@router.get("/{case_id}/tasks", response_model=CaseTasksResponse)
@covered(hides=True)
def get_tasks(case_id: str, session: OptionalUnitOfWorkSession):
    """Get all tasks for case, each with its owner's state."""
    tasks = CaseTaskSchema.dump_many(case_records_service.list_tasks(case_id))
    return {"tasks": with_owner_state(session, tasks)}


@router.get(
    "/{case_id}/standing",
    response_model=Optional[CaseStandingResponse],
    dependencies=[permission_gate("ai_decisions.read")],
)
@covered(hides=True)
def get_standing(case_id: str, session: OptionalUnitOfWorkSession):
    """Where the case stands: who has it, what containment is confirmed and what is
    only asked for, what recovery would rest on, and what is owed next, by whom and
    when. Null in demo mode, whose sample cases keep no steps or tasks to read."""
    if data_service.is_demo_mode():
        return None
    if session is None:
        raise HTTPException(status_code=503, detail="Database not initialized")
    return case_standing.standing(session, case_id)


class TaskUpdate(BaseModel):
    """Update task."""

    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    assignee: Optional[str] = None
    priority: Optional[str] = None
    due_date: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    actual_hours: Optional[float] = None


@router.put(
    "/{case_id}/tasks/{task_id}",
    dependencies=_CASES_WRITE,
    response_model=CaseTaskSchema,
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def update_task(
    case_id: str,
    task_id: int,
    data: TaskUpdate,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Update task. Who updated it is the signed-in user."""

    # A blank assignee unassigns; a refusal raises before anything is written.
    task = case_records_service.update_task(
        session,
        task_id,
        data.model_dump(),
        signed_in=current_user.username,
        case_id=case_id,
    )
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    # Judged once status and assignee are both applied; a refusal rolls it all back.
    require_current_owner(session, task.assignee, is_open=task_is_open(task.status))
    return CaseTaskSchema.dump(task)


# Case Relationships
class RelationshipAdd(BaseModel):
    """Add case relationship."""

    related_case_id: str
    relationship_type: str
    created_by: Optional[str] = Field(
        default=None,
        description="Ignored: the signed-in user is recorded as the creator.",
    )
    notes: Optional[str] = None


@router.post(
    "/{case_id}/relationships",
    dependencies=_CASES_WRITE,
    response_model=CaseRelationshipSchema,
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def add_relationship(
    case_id: str,
    data: RelationshipAdd,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Link related case. ``related`` and ``duplicate`` are written both ways,
    as the agent's link is (#7594); a pair a person removed is linked again."""

    if data.relationship_type in case_records_service.TWO_WAY:
        rel = case_records_service.link_both_ways(
            session,
            case_id,
            data.related_case_id,
            relationship_type=data.relationship_type,
            created_by=current_user.username,
            notes=data.notes,
        )
    else:
        rel = case_records_service.add_relationship(
            session,
            case_id,
            related_case_id=data.related_case_id,
            relationship_type=data.relationship_type,
            created_by=current_user.username,
            notes=data.notes,
        )
    return CaseRelationshipSchema.dump(rel)


@router.get("/{case_id}/relationships", response_model=CaseRelationshipsResponse)
@covered(hides=True)
async def get_relationships(case_id: str, session: UnitOfWorkSession):
    """Get related cases."""

    rows, hidden = case_records_service.list_relationships(session, case_id)
    return {
        "hidden": hidden,
        "relationships": [
            {
                **CaseRelationshipSchema.dump(rel),
                "related_title": title,
                "related_status": status,
            }
            for rel, title, status in rows
        ],
    }


class RelationshipRemove(BaseModel):
    """Remove a case link: who removed it is the signed-in person."""

    reason: str


@router.post(
    "/{case_id}/relationships/{relationship_id}/remove",
    dependencies=_CASES_WRITE,
    response_model=List[CaseRelationshipSchema],
    responses=CLOSED_RESPONSE,
)
@covered(hides=True)
def remove_relationship(
    case_id: str,
    relationship_id: int,
    data: RelationshipRemove,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Remove a link, both ways when it is two-way, with a required reason. A
    person only: a run's token or a service account is refused (#7594)."""

    rows = case_records_service.remove_relationship(
        session,
        case_id,
        relationship_id,
        removed_by=current_user.username,
        reason=data.reason,
    )
    return [CaseRelationshipSchema.dump(r) for r in rows]


# Case Closure


@router.post("/{case_id}/escalate", dependencies=_CASES_WRITE, status_code=410)
async def escalate_case(case_id: str):
    """Escalation has been replaced by the beta move and ``move_case``."""
    raise HTTPException(
        status_code=410,
        detail=ESCALATE_REPLACED.format(case_id=case_id),
    )


@router.get("/{case_id}/escalations", response_model=CaseEscalationsResponse)
@covered(hides=True)
async def get_escalations(case_id: str, session: UnitOfWorkSession):
    """Get escalation history."""

    escalations = case_records_service.list_escalations(session, case_id)
    return {"escalations": CaseEscalationSchema.dump_many(escalations)}


# A count only: no identity values.
@router.get("/{case_id}/held-imports", response_model=CaseHeldImportsResponse)
@covered
async def get_held_imports(case_id: str):
    """How many imported rows a Parallel Run's hold kept out of this case's reads.

    Summed from the read log when asked; nothing is written to the case.
    """
    if not await asyncio.to_thread(readable, case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    return {"held": await asyncio.to_thread(parallel_hold.held_for_case, case_id)}


async def _run_events(ref: dict) -> tuple[Optional[list], str]:
    """One run's ledger, or None with the reason it could not be read."""
    try:
        events = await read_events(ref["run_id"])
    except Exception as exc:  # noqa: BLE001 — the operator is owed the reason
        logger.error("could not read the record of run %s: %s", ref["run_id"], exc)
        return None, str(exc)
    if events is None:
        return None, "the agent layer has no such run"
    # The agent answers an unknown run with an empty list. A run that has ended
    # wrote at least its start, so empty there is a run the agent never had; a
    # live run may simply not have written yet.
    if not events and not ref.get("live"):
        return None, "the agent layer has no events for it"
    return events, ""


@router.get("/{case_id}/record", response_model=CaseRecordResponse)
@covered(hides=True)
async def get_case_record(
    case_id: str,
    session: OptionalUnitOfWorkSession,
    request: Request,
    current_user: User = Depends(get_current_user),
):
    """The case record: every run's ledger, trail entries, audit rows and activities.

    Newest first. Trail entries are the case's own (``payload.case_id``). The agent returns each ledger with snapshots off, read
    concurrently; a run that cannot be read is one row saying why, not a failed
    record. Audit rows are ``entity_type == case`` and ``entity_id`` this case —
    the table has no ``case_id`` column. ``run_id`` is the case's run
    (``primary_choice``), which Replay, Verify chain and Export audit read, and
    ``primary_basis`` names what picked it. A run's ledger is run content: a
    reader without ``RUN_CONTENT_READ`` gets one row per run saying so instead.
    """
    if data_service.is_demo_mode():
        from core.platform.demo_data_service import DemoDataService

        case = DemoDataService().get_case(case_id)
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        # Demo cases have no runs and no audit rows. A missing session is how
        # this handler is called when the database was never opened, and also
        # how the record tests call it, so the shortcut is demo mode only.
        return {
            "run_id": None,
            "investigation_id": None,
            "rows": merge_record(
                [],
                [],
                case.get("activities") or [],
                [],
                case_id=case_id,
                run_content=reads_run_content(current_user.user_id),
            ),
        }

    case = data_service.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    # Before the merge reads an activity's words (#7513).
    case = open_disagreements.for_caller(session, case)

    found = case_records_service.case_runs(session, case_id)
    investigations, case_runs = found.investigations, found.runs
    facts = case_records_service.list_run_facts(
        session, run_ids(investigations, case_runs)
    )
    refs = [
        ref
        for ref, _ in case_run_refs(
            investigations, case_runs, facts=facts, origins=found.origins
        )
    ]
    primary, basis = primary_choice(refs)
    uid = current_user.user_id
    missing = next(
        (p for p in RUN_CONTENT_READ if missing_permission(uid, p, session)), None
    )
    if missing:
        reads = [(None, f"reading it needs {missing}")] * len(refs)
    else:
        reads = await asyncio.gather(*(_run_events(ref) for ref in refs))
    runs, unread = [], []
    for ref, (events, reason) in zip(refs, reads):
        if events is None:
            unread.append(unread_row(ref["run_id"], ref.get("created_at"), reason))
        else:
            runs.append((ref["run_id"], events))

    # A ledger's tool results name what its prose does: a hidden reader's known values.
    if request.scope.get(HIDE_SCOPE_KEY):
        request.scope[KNOWN_SCOPE_KEY] = [
            c for _, events in runs for c in call_results(events)
        ]
    audits = case_records_service.list_case_audit(session, case_id)
    entries = case_records_service.list_case_trail(session, case_id)
    return {
        "run_id": primary["run_id"] if primary else None,
        "investigation_id": primary["investigation_id"] if primary else None,
        "primary_basis": basis,
        "rows": merge_record(
            runs,
            audits,
            case.get("activities") or [],
            unread,
            case_id=case_id,
            trail=entries,
            run_content=not missing,
        ),
    }


@router.post(
    "/{case_id}/attachments",
    dependencies=_CASES_WRITE,
    response_model=CaseEvidenceSchema,
)
@covered(hides=True)
async def attach_case_document(
    case_id: str,
    session: UnitOfWorkSession,
    file: UploadFile = File(...),
    name: Optional[str] = Form(None),
    pages: int = Form(1, ge=1),
    current_user: User = Depends(get_current_user),
):
    """Keep the original of a document attached to a hunt, as ``document`` evidence.

    Extraction already happened, at ``/workflows/threat-hunt/document``, so this
    stores the file and says nothing about its text.
    """
    if not data_service.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    filename = file.filename or "document"
    suffix = Path(filename).suffix.lower()
    if suffix not in ACCEPTED_TYPES:
        raise HTTPException(
            status_code=415, detail=f"{suffix or 'That'} files cannot be attached"
        )
    try:
        path = await spool_upload(file, suffix)
    except DocumentRefused as refused:
        raise HTTPException(status_code=refused.status, detail=refused.reason) from None
    try:
        # Off the event loop: the write waits on the case's lock.
        evidence = await asyncio.to_thread(
            attach_document,
            session,
            case_id,
            path,
            filename,
            name=name,
            pages=pages,
            collected_by=current_user.username or current_user.user_id,
        )
    except (CaseBusy, CaseClosed, NotFoundError):
        raise
    except Exception as exc:  # noqa: BLE001 -- the reason is in the log
        logger.error("could not attach a document to %s: %s", case_id, exc)
        raise HTTPException(
            status_code=500, detail="The document could not be kept on the case"
        ) from None
    finally:
        path.unlink(missing_ok=True)
    return CaseEvidenceSchema.dump(evidence)


# Case Merge


# Advanced Search
