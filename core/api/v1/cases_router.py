"""Cases — versioned contract surface (``/api/v1/cases``).

The case record and its lifecycle: list, get, create, update, close, merge,
search, the case summary, finding links, evidence (chain of custody), and IOCs.
These are the durable record an external caller or the platform reads and
writes.

Everything console-flavoured or unsettled stays on the unversioned router in
``services/api/routers/cases.py`` at ``/api/cases``: comments, watchers, tasks,
activities, resolution steps, SLA, escalation, relationships, per-case report
generation, and the destructive ``DELETE /all`` and ``DELETE /{id}`` wipes.

Request schemas for the contract routes are defined here (they are part of the
contract); the console router does not use them.
"""

import logging
from dataclasses import asdict
from datetime import date, datetime, timezone
from typing import Dict, List, Literal, Optional, Union

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.auth.current_user import get_current_user
from core.auth.hidden_identities import replacer, resolver
from core.auth.permissions import (
    DISPLAY_SCOPE_KEY,
    HIDE_SCOPE_KEY,
    KNOWN_SCOPE_KEY,
    REPORT_SCOPE_KEY,
    SEARCH_HIDDEN,
    covered,
    deny_unless,
    may_read_case,
    permission_gate,
)
from core.cases import (
    case_alarm,
    case_journal_service,
    case_readers,
    case_records_service,
    case_trail,
    elastic_alert_sync,
    jira_readback,
    merge_refusal,
    open_disagreements,
    opencti_send,
)
from core.cases.agent_closure import title_edited_activity
from core.cases.assignee import (
    owner_states,
    require_current_owner,
    require_owner_reads,
    resolve_assignee,
    with_handoff,
    with_owner_state,
)
from core.cases.case_brief import linked_values
from core.cases.case_evidence_service import ACCESSED, CaseEvidenceService, case_dirs
from core.cases.case_handoff import (
    acknowledge_case,
    assignee_needs_assign,
    claim_case,
    handoff_handed_back,
    may_claim,
    may_move,
    may_take_from,
)
from core.cases.case_handoff import move_case as move_case_row
from core.cases.case_handoff import (
    newly_set_owner,
    note_hand_back,
    note_owner,
    record_response,
    require_case_owner_on_team,
    require_owner_can_write,
)
from core.cases.case_ioc_service import CaseIOCService
from core.cases.case_records_service import case_to_read
from core.cases.case_sla_service import open_case
from core.cases.case_state import closure_view, detail_fields, run_ids
from core.cases.case_status import (
    CLOSED,
    CaseStatus,
    StatusChange,
    record_created_closed,
    record_status_change,
    status_change,
)
from core.cases.closer_filter import ClosedBy, closed_by_clause, closure_is
from core.cases.closure import (
    KIND_RUN,
    ClosureCategory,
    FalsePositiveCause,
    api_closure,
    requested_category,
    same_conclusion,
)
from core.cases.closure_block import preview_closure_block
from core.cases.combined_state import queue_item
from core.cases.figure_lists import (
    Figure,
    FigureError,
    bounds,
    close_details,
    figure_list,
)
from core.cases.linked_entities import finding_entities
from core.cases.run_reports import case_for_reader, reads_run_content
from core.deps import provide_workflows
from core.detections.inventory import catalog
from core.findings.arrival_counts import range_window
from core.findings.source_evidence import stored_rule_guide
from core.findings.source_link import resolve_source_link
from core.ingestion.sample_alerts import is_practice_case, practice_case_sql
from core.memory.entity_keys import finding_entity_keys
from core.reporting.recheck_review import case_recheck
from core.response.approval_service import carried_challenges, needs_you
from core.routing import Auth, OptionalUnitOfWorkSession, RouterMeta, UnitOfWorkSession
from core.site import SiteUnreadable, UnknownZone, zone_findings
from core.storage.case_repository import PAGE_LIMIT, CaseRepository, first_finding_id
from core.storage.database_data_service import DatabaseDataService
from core.storage.models import (
    Case,
    CaseClosureInfo,
    CaseEvidence,
    Finding,
    User,
    case_findings,
)
from core.storage.schemas import (
    CaseClosureInfoSchema,
    CaseEvidenceSchema,
    CaseIOCSchema,
    CaseSchema,
)
from core.storage.schemas.case_api import (
    CLOSED_RESPONSE,
    CaseClosedResponse,
    CaseCloseKeepOpenResponse,
    CaseCloseResponse,
    CaseCloseStopsResponse,
    CaseConflictResponse,
    CaseDetailResponse,
    CaseEvidenceListResponse,
    CaseFieldConflict,
    CaseIndicatorConfirmationsResponse,
    CaseIOCBulkResponse,
    CaseIOCExportResponse,
    CaseIOCListResponse,
    CaseKeepOpenResponse,
    CaseLinkedFinding,
    CaseListResponse,
    CaseMergeResponse,
    CaseOwnersResponse,
    CaseRulesResponse,
    CaseSearchResponse,
    CaseSummaryResponse,
    CaseUnsettledResponse,
    CaseUpdateResponse,
    ChallengeAnswerResponse,
    ClosureDispositionsResponse,
    ConclusionChoiceResponse,
    DisagreementListResponse,
)
from core.storage.service import (
    DECISION,
    EDIT,
    OPEN,
    case_for_write,
    landed_after_close,
    landed_merged_into,
)
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow
from core.workflows.workflows_service import WorkflowsService

logger = logging.getLogger(__name__)

router = APIRouter()
router.dependencies.append(permission_gate("cases.read"))

_CASES_WRITE = [permission_gate("cases.write")]
# Closing and changing readers are split from cases.write (#6996).
_CASES_CLOSE = [*_CASES_WRITE, permission_gate("cases.close")]
_CASES_RESTRICT = [*_CASES_WRITE, permission_gate("cases.restrict")]
# Versioned, not frozen: the contract snapshot skips x-vigil-beta.
_BETA = {"openapi_extra": {"x-vigil-beta": True}}

ROUTER_META = RouterMeta(
    prefix="/api/v1/cases",
    tags=["cases"],
    auth=Auth.REQUIRED,
    legacy_prefixes=("/api/cases",),
)

data_service = DatabaseDataService()


class CaseCreate(BaseModel):
    """Case creation request.

    ``restricted`` (or a ``readers`` or ``reader_teams`` list) creates the case
    restricted in the same insert, so its content is never open. ``readers`` are
    principal ids; left out, the list is the defaults (you, when you are a person
    or service account). ``reader_teams`` are team ids whose members read it:
    naming one is a person's own act and needs users.read; never the default team.
    """

    title: str
    description: str = ""
    finding_ids: List[str]
    priority: str = "medium"
    status: CaseStatus = "open"
    restricted: Optional[bool] = None
    readers: Optional[List[str]] = None
    reader_teams: Optional[List[str]] = None


class CaseRestrict(BaseModel):
    """Restrict an open case. ``readers`` (principal ids) is the whole list in one
    act; left out, it is the owner, the task assignees, and you. ``reader_teams``
    (team ids) adds teams whose members read it, a person's own act."""

    model_config = ConfigDict(extra="forbid")

    readers: Optional[List[str]] = None
    reader_teams: Optional[List[str]] = None


class CaseReadersChange(BaseModel):
    """Change a restricted case's readers and reader teams. Removing narrows;
    adding widens and needs a person acting directly."""

    model_config = ConfigDict(extra="forbid")

    add: List[str] = []
    remove: List[str] = []
    add_teams: List[str] = []
    remove_teams: List[str] = []


class CaseExpected(BaseModel):
    """The values a caller last saw, for the fields it means to change.

    A field left out is not compared. Per field, not ``updated_at``: agents and
    runs touch a case throughout an investigation, so a whole-row version would
    refuse every edit made during a run.

    ``closed_at`` names the close the caller saw (``closure.closed_at`` on the
    case read). It is compared as a time with the standing close, so a reopen is
    caught where the status alone is not. ``concluded_at`` names the conclusion
    the caller saw (``closure.concluded_at``): it moves on every close that
    determines, so a second close of a closed case and an Agree are caught too
    (#7079).
    """

    model_config = ConfigDict(extra="forbid")

    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    assignee: Optional[str] = None
    closed_at: Optional[datetime] = None
    concluded_at: Optional[datetime] = None


class CaseMove(BaseModel):
    """Move a case to another team. Beta: the shape may still change.

    ``source_team_id`` is the team the caller showed. No ``expected`` object.
    """

    model_config = ConfigDict(extra="forbid")

    source_team_id: str = Field(min_length=1)
    destination_team_id: str = Field(min_length=1)
    reason: Optional[str] = None
    owner: Optional[str] = None


_FINGERPRINT_DOC = (
    "On a person's close: the ``unsettled_fingerprint`` from closure-dispositions "
    "they saw. A new run or step since is a 409 carrying the list now (#7151)."
)
_OVER_DOC = (
    "On an API token's or bearer session's close: close over the open work "
    "(live runs, open steps) the close would otherwise be refused over. Live "
    "runs stop and proposed steps become Not taken. Ignored for anyone else."
)


class CaseUpdate(BaseModel):
    """Case update request."""

    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[CaseStatus] = None
    priority: Optional[str] = None
    notes: Optional[str] = None
    assignee: Optional[str] = None
    expected: Optional[CaseExpected] = None
    # Why a close or reopen was made; beside the hash on its Record entry (#7003).
    # Only with a status change.
    reason: Optional[str] = None
    conclusion_no_longer_holds: Optional[bool] = Field(
        default=None,
        description="On a reopen by a person: their conclusion no longer holds, "
        "so it is cleared. Otherwise a person's conclusion stays on the reopened "
        "case. Not read from anyone but a person (#7004).",
    )
    answers_challenge: Optional[str] = Field(
        default=None,
        description="On a person's close: the ``raised_at`` of the open challenge "
        "it answers (#7006). Another, or one already answered, is a 409.",
    )
    unsettled_fingerprint: Optional[str] = Field(
        default=None,
        description=_FINGERPRINT_DOC,
    )
    close_over_open_work: Optional[bool] = Field(
        default=None,
        description=_OVER_DOC,
    )


class EvidenceAdd(BaseModel):
    """Add evidence to case."""

    evidence_type: str
    name: str
    collected_by: Optional[str] = Field(
        default=None,
        description="Ignored: the signed-in user is recorded as the collector.",
    )
    description: Optional[str] = None
    file_path: Optional[str] = None
    source: Optional[str] = None
    tags: Optional[List[str]] = None


class IOCAdd(BaseModel):
    """Add IOC to case."""

    ioc_type: str
    value: str
    threat_level: Optional[str] = None
    confidence: Optional[float] = None
    source: Optional[str] = None
    tags: Optional[List[str]] = None
    context: Optional[str] = None


class IOCMark(BaseModel):
    """Mark or clear an indicator as a false positive on this case.

    Named by type and value, not id: an indicator a linked alert names has none.
    """

    ioc_type: str
    value: str
    is_false_positive: bool = True


class IOCBulkAdd(BaseModel):
    """Bulk add IOCs."""

    iocs: List[Dict]


class ClosureInfo(BaseModel):
    """Close case with metadata.

    No ``closed_by`` and no channel: who closed it, and whether that was the
    console cookie, come from the session. A client-supplied name or kind
    would let any caller claim an analyst concluded.
    """

    closure_category: ClosureCategory
    # The exact one of the six outcomes, stored in place of the old word above,
    # which it must agree with (#7007). Omitted stores ``closure_category`` as sent.
    outcome: Optional[ClosureCategory] = None
    root_cause: Optional[str] = None
    lessons_learned: Optional[str] = None
    recommendations: Optional[str] = None
    executive_summary: Optional[str] = None
    false_positive_reason: Optional[str] = None
    # Stated, including null, stores that on a false-positive close. Omitted
    # leaves a standing cause. Any other category drops a value in the set.
    false_positive_cause: Optional[FalsePositiveCause] = None
    closure_notes: Optional[str] = None
    # Why, for the close's Record entry (#7003). Left out, the first stated of
    # the false-positive reason, root cause, executive summary and notes.
    reason: Optional[str] = None
    # Whether this person opened the evidence. Absent stores null. An agent
    # close stores null even when the field is sent.
    evidence_opened: Optional[bool] = None
    expected: Optional[CaseExpected] = None
    # False when the same save already named an owner: the close then leaves
    # it. Can only narrow (#4983).
    take_ownership: bool = True
    # The raised_at of the open challenge a person's close answers (#7006).
    answers_challenge: Optional[str] = None
    unsettled_fingerprint: Optional[str] = Field(
        default=None, description=_FINGERPRINT_DOC
    )
    close_over_open_work: Optional[bool] = Field(default=None, description=_OVER_DOC)


class ChallengeAnswerRequest(BaseModel):
    """A person's answer to an agent's challenge (#7006). ``raised_at`` names the
    challenge answered. Change states the new conclusion, and closes or (``close``
    false) keeps working."""

    model_config = ConfigDict(extra="forbid")

    raised_at: str = Field(min_length=1)
    answer: Literal["keep", "change"]
    # Required: refused with a message saying so when blank.
    reason: Optional[str] = None
    closure_category: Optional[ClosureCategory] = None
    close: bool = True


class MergeRequest(BaseModel):
    """Merge another case into this one."""

    source_case_id: str
    merged_by: str = "system"
    # Reopens a closed target in the same save, with this reason (#7104);
    # ignored when the target is open. Without one a closed target is sealed.
    reopen_reason: Optional[str] = None
    # Which conclusion stands on this case (#7168): the merged case's, this
    # case's own, or neither, with a reason. A person in the console must choose
    # when a person's conclusion stands on an open source and this case's
    # differs or the source is challenged; otherwise it is ignored.
    conclusion_choice: Optional[Literal["source", "target", "neither"]] = None
    conclusion_reason: Optional[str] = None


class SearchRequest(BaseModel):
    """Advanced search request."""

    query_text: Optional[str] = None
    status: Optional[List[str]] = None
    priority: Optional[List[str]] = None
    assignee: Optional[List[str]] = None
    # Cases with no owner (NULL or ""), alongside any named in ``assignee``.
    unassigned: bool = False
    tags: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    created_after: Optional[datetime] = None
    created_before: Optional[datetime] = None
    limit: int = Field(100, ge=1, le=1000)
    offset: int = Field(0, ge=0)
    # Match the text as the matcher does (title, description, case ID, indicators)
    # and answer with list-shaped ``rows``, ``matched_on`` and ``indicators_searched``.
    wide: bool = False


def _team_ids(values: Optional[List[str]]) -> Optional[List[str]]:
    """Blank team ids are no filter. Duplicates are dropped, order kept."""
    if not values:
        return None
    ids: List[str] = []
    for value in values:
        text = (value or "").strip()
        if text and text not in ids:
            ids.append(text)
    return ids or None


def _owner(value: Optional[str]) -> Optional[str]:
    """An owner filter is exact: blank is no filter, anything else is kept as sent."""
    return value if value and value.strip() else None


def _blank(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    value = value.strip()
    return value or None


def _needs_you_rows(
    items: list,
) -> tuple[list[str], dict[str, tuple[str, Optional[str]]]]:
    """Case ids in list order, and each case's most urgent item.

    The list is already oldest-within-kind. The first item that names a case
    is the one the row shows.
    """
    order: list[str] = []
    detail: dict[str, tuple[str, Optional[str]]] = {}
    for item in items:
        ids = [one for one in item.get("case_ids") or [] if one]
        for case_id in ids:
            if case_id in detail:
                continue
            detail[case_id] = (item.get("reason") or "", item.get("group"))
            order.append(case_id)
    return order, detail


def _empty_queue(limit: int, offset: int) -> dict:
    """A database that is not connected has nothing to page."""
    return {
        "cases": [],
        "total": 0,
        "limit": limit,
        "offset": offset,
        "has_more": False,
        "exact": None,
        "exact_in_list": False,
        "strip": {
            "by_state": {},
            "sla_at_risk": 0,
            "closed_today": 0,
            "agent_closure_share": 0.0,
            "needs_you": 0,
            "waiting": 0,
            "working": 0,
            "idle": 0,
        },
    }


def _zone_finding_ids(zone: Optional[str], findings: Optional[list] = None):
    """The findings on any case that the site places in ``zone`` (#7207); None
    without a zone. Demo passes its findings. An unknown zone answers 422."""
    if zone is None:
        return None

    def read():
        if findings is not None:
            return [(f.get("finding_id"), f.get("entity_context")) for f in findings]
        with unit_of_work() as session:
            return session.execute(
                select(Finding.finding_id, Finding.entity_context).where(
                    Finding.finding_id.in_(select(case_findings.c.finding_id))
                )
            ).all()

    try:
        return zone_findings(zone, read)
    except UnknownZone as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _know_cases(request: Request, case_ids: List[str]) -> None:
    """A hidden reader's page of cases: its alerts' values are known values for
    the reply edge, as a ``/{case_id}`` route's are (#6997)."""
    if request.scope.get(HIDE_SCOPE_KEY):
        request.scope[KNOWN_SCOPE_KEY] = linked_values(case_ids)


def _queue_cases(
    session,
    repo: CaseRepository,
    now: datetime,
    needs_you_ids: set,
    needs_you_detail: dict,
    **filters,
):
    """The list's rows for one ``repo.queue`` read:
    ``(cases, rows, total, hidden, exact_listed)``.

    The one place a row is built (the list and the wide search both call it): the
    queue item, its owner state and handoff, and its runs (#7436).
    """
    rows, total, hidden, exact_listed = repo.queue(
        now=now,
        needs_you_ids=needs_you_ids,
        practice_sql=practice_case_sql("cases.case_id"),
        **filters,
    )
    cases = []
    for row in rows:
        reason, group = needs_you_detail.get(row.case_id, (None, None))
        cases.append(
            asdict(
                queue_item(
                    row,
                    now,
                    needs_you=row.case_id in needs_you_ids,
                    needs_you_reason=reason,
                    needs_you_group=group,
                )
            )
        )
    # owner_state and owner_on_team, from one membership lookup.
    with_owner_state(session, cases)
    with_handoff(session, cases, now)
    # Each row's runs and their words, for the row's verdict (#7436).
    case_records_service.with_runs(session, cases)
    return cases, rows, total, hidden, exact_listed


# Case routes a hidden-identity reader reaches are @covered(hides=True): the reply
# edge hides their bodies, writes' echoes included (#6997). Close, merge, restrict
# and unlinking an alert (its values would no longer be known, so
# the case's prose would show them) stay uncovered.
@router.get("", response_model=CaseListResponse)
@covered(hides=True)
def get_cases(
    request: Request,
    state: Optional[str] = None,
    workflow: Optional[str] = None,
    priority: Optional[str] = None,
    data_source: Optional[str] = None,
    sla_at_risk: bool = False,
    assignee: Optional[str] = None,
    team: Optional[List[str]] = Query(default=None),
    unassigned: bool = False,
    closed: Optional[bool] = None,
    query: Optional[str] = None,
    needs_you_only: bool = Query(default=False, alias="needs_you"),
    working: bool = False,
    idle: bool = False,
    closed_by: Optional[ClosedBy] = None,
    alerts_from: Optional[Literal["today", "24h", "all"]] = None,
    alerts_or_new_from: Optional[Literal["today", "24h", "all"]] = None,
    kind: Optional[str] = None,
    zone: Optional[str] = None,
    figure: Optional[Figure] = None,
    model: Optional[str] = None,
    like: Optional[str] = None,
    period: Optional[Literal["24h", "7d", "30d"]] = None,
    since: Union[date, datetime, None] = None,
    until: Union[date, datetime, None] = None,
    limit: int = Query(default=PAGE_LIMIT, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    workflows: WorkflowsService = Depends(provide_workflows),
    # The caller the restricted-case rule reads as (#4354).
    current_user: User = Depends(get_current_user),
):
    """One page of the case queue, plus the strip.

    Default is cases that are not closed. One ``needs_you()`` read supplies
    the case ids, in that list's order, which sort first; then resolution time
    left ascending, rows with no SLA last, then last activity descending. The
    same read marks ``needs_you`` on each row and, from its most urgent item,
    ``needs_you_reason`` and ``needs_you_group``. Page size defaults to the
    repository limit.
    ``needs_you=true`` keeps just those cases, and ``kind`` keeps cases whose
    latest investigation ran a workflow of that ``run_kind`` (none when no
    workflow has it); both compose with the other filters. ``working=true``
    keeps open cases with an assigned or executing run (the Status column's
    live states) that do not need you, ``idle=true`` keeps the other open cases
    that do not need you (the Overview's idle count), ``closed_by`` keeps
    closed cases by who closed them: ``person``, ``run`` (a Vigil workflow run),
    ``chat``, ``api_token``, ``mcp`` (an outside client), ``jira``, ``local`` (dev
    mode's account) or ``unrecorded`` (the agent channel with no run on the row).
    ``agent`` is ``run`` plus ``unrecorded`` plus a case with no closure row, as
    before kinds. ``draw`` is the ``not_checked_yet`` figure's list.
    ``figure`` opens the cases a figure about agents counted (#7058), open or closed:
    the rows of ``agent_agreement``, so its count is this list's total. ``workflow``
    and ``model`` (``(unknown)`` for runs under no single model) scope it as the
    panel's per-workflow and per-model figures are; ``period`` (``24h``, ``7d``,
    ``30d``) or ``since`` and ``until`` is its window, all time when none is given. A
    date is a UTC day (``until`` to its end); a datetime is that exact instant.
    ``same_way`` takes ``like``, an agent's close: the same workflow's and model's
    no-attack closes 7 days either side of it unless a window is given, ones
    no person has checked first. Its rows carry ``permitted_by`` and the close.
    Figure lists skip the ``team`` and ``workflow`` filters.
    And ``alerts_from=today|24h|all`` keeps cases holding an
    alert created that UTC day, in the last 24 hours, or ever.
    ``alerts_or_new_from`` (same ranges) keeps those and also the cases opened in
    the range that hold no alert and were not merged away: the cases the Overview
    counts. ``alerts_from`` alone returns what it always did. The strip follows
    ``alerts_from``, ``alerts_or_new_from`` and ``team``, and ignores the other filters. ``team`` is
    the owning team's id, repeated for several; omitting it returns every
    readable case. ``assignee`` is an exact stored owner; ``unassigned=true``
    adds cases with no owner (NULL or "").
    ``zone`` keeps cases holding a finding the declared site places in that zone
    (``core.site.place``, #7207); an undeclared zone answers 422 naming the
    declared ones.

    Restricted cases the caller may not read are left out of the page, the
    total and the strip; ``restricted_not_counted`` says how many there are,
    whatever the filters, so a filter can't probe what they hold.
    """
    team_ids = _team_ids(team)
    if closed_by == "draw":  # one definition of "sampled, not checked yet"
        figure, closed_by = figure or "not_checked_yet", None
    # Demo cases live in memory. The database being down is a different empty.
    if data_service.is_demo_mode():
        from core.findings.demo_reads import case_queue, load_demo

        findings, cases = load_demo()
        zone_ids = _zone_finding_ids(_blank(zone), findings)
        return case_queue(
            cases,
            findings,
            now=utcnow(),
            limit=limit,
            offset=offset,
            query=_blank(query),
            priority=_blank(priority),
            assignee=_owner(assignee),
            unassigned=unassigned,
            state=_blank(state),
            closed=closed,
            sla_at_risk=sla_at_risk,
            needs_you_only=needs_you_only,
            working=working,
            idle=idle,
            closed_by=closed_by,
            alerts_from=alerts_from,
            alerts_or_new_from=alerts_or_new_from,
            workflow_constrained=bool(_blank(workflow) or _blank(kind)),
            data_source=_blank(data_source),
            teams=team_ids,
            finding_ids=zone_ids,
            figure=figure,
        )
    if not data_service.is_using_database():
        _zone_finding_ids(_blank(zone), [])  # an unknown zone still answers 422
        if figure:  # an unreadable list is not an empty one
            raise HTTPException(
                status_code=503,
                detail="The database is not open, so this list cannot be read.",
            )
        return _empty_queue(limit, offset)
    zone_ids = _zone_finding_ids(_blank(zone))

    now = utcnow()
    # One read: the queue order, the id set, and each row's reason and group.
    needs_you_order, needs_you_detail = _needs_you_rows(needs_you()["items"])
    needs_you_ids = set(needs_you_order)
    kind = _blank(kind)
    workflow_ids = (
        {w["id"] for w in workflows.list_workflows() if w.get("run_kind") == kind}
        if kind
        else None
    )
    alerts_span = (
        None if alerts_from is None else range_window(alerts_from, now) or (None, None)
    )
    counted_span = (
        None
        if alerts_or_new_from is None
        else range_window(alerts_or_new_from, now) or (None, None)
    )
    with unit_of_work() as session:
        repo = CaseRepository(session)
        listed = None
        if figure:
            try:
                listed = figure_list(
                    session,
                    figure,
                    workflow=_blank(workflow),
                    model=_blank(model),
                    like=_blank(like),
                    window=bounds(period, since, until, now),
                )
            except FigureError as exc:
                raise HTTPException(status_code=exc.status, detail=exc.message)
        # A case id typed in the box, if the reader may read that case.
        exact_id = None if listed else repo.readable_case_id(query)
        cases, rows, total, hidden, exact_listed = _queue_cases(
            session,
            repo,
            now,
            needs_you_ids,
            needs_you_detail,
            exact_case_id=exact_id,
            limit=limit,
            offset=offset,
            query_text=_blank(query),
            priority=_blank(priority),
            assignee=_owner(assignee),
            unassigned=unassigned,
            workflow=None if listed else _blank(workflow),
            data_source=_blank(data_source),
            sla_at_risk=sla_at_risk,
            state=_blank(state),
            closed=closed,
            needs_you_order=needs_you_order,
            needs_you_only=needs_you_only,
            workflow_ids=workflow_ids,
            working=working,
            idle=idle,
            closed_by=closed_by_clause(closed_by) if closed_by else None,
            alerts_span=alerts_span,
            counted_span=counted_span,
            team_ids=None if listed else team_ids,
            finding_ids=zone_ids,
            listed_ids=listed.ids if listed else None,
        )
        strip = repo.strip(
            now=now,
            needs_you_ids=needs_you_ids,
            alerts_span=alerts_span,
            counted_span=counted_span,
            team_ids=team_ids,
            run_closed=closure_is(KIND_RUN),
        )
        # The named case's row: the page's first row when the filters keep it
        # (page 1), else its own read, closed or open, outside the filters.
        exact = None
        if exact_id and exact_listed and offset == 0:
            exact = cases[0]
        elif exact_id:
            exact = _queue_cases(
                session,
                repo,
                now,
                needs_you_ids,
                needs_you_detail,
                listed_ids=[exact_id],
                limit=1,
                offset=0,
            )[0][0]
        if listed:
            found = close_details(session, [c["case_id"] for c in cases])
            for c in cases:
                c.update(found.get(c["case_id"], {}))
    _know_cases(
        request, [c["case_id"] for c in cases] + ([exact["case_id"]] if exact else [])
    )
    return {
        "exact": exact,
        "exact_in_list": exact_listed,
        "figure": listed
        and {
            "figure": figure,
            "since": listed.start.replace(tzinfo=timezone.utc),
            "until": listed.end.replace(tzinfo=timezone.utc),
            "workflow_id": listed.workflow_id,
            "model": listed.model,
        },
        "cases": cases,
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(rows) < total,
        "strip": asdict(strip),
        "restricted_not_counted": hidden,
    }


@router.get(
    "/disagreements",
    response_model=DisagreementListResponse,
    openapi_extra=_BETA["openapi_extra"],
)
@covered(hides=True)
def get_disagreements(
    session: UnitOfWorkSession,
    period: Optional[Literal["24h", "7d", "30d"]] = None,
    since: Optional[date] = None,
    until: Optional[date] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    """Where a person overruled an agent, newest first, read from the case trail (#7060).

    Five kinds: a person reopened a Vigil run's close, a person closed a case on
    the other side of what an agent concluded, a run delivered after a person
    closed the case the other way, a run's close was refused by a person's
    standing conclusion (the conclusion stands until a person acts), and a run
    challenged a person's conclusion (open until a person answers it or it ends).
    Each is one row at its latest stage.
    The period (``period``, default 7 days, or ``since`` and ``until`` as dates, UTC)
    goes by when the person disagreed, when the late run finished, when the close was refused, or when the challenge was raised. Nothing is guessed: an entry that cannot say
    who acted makes no row, and ``history_starts`` is the trail's oldest entry.
    Restricted cases the caller may not read are left out of the rows and the total;
    ``left_out`` says how many. There is no figure by person.
    """
    from core.cases.disagreements import listing

    if data_service.is_demo_mode() or not data_service.is_using_database():
        # Sample cases keep no trail to read.
        now = utcnow().replace(tzinfo=timezone.utc)
        return {
            "rows": [],
            "total": 0,
            "limit": limit,
            "offset": offset,
            "has_more": False,
            "left_out": 0,
            "history_starts": None,
            "since": now,
            "until": now,
        }

    def day(value: Optional[date]) -> Optional[datetime]:
        return (
            None
            if value is None
            else datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
        )

    return listing(
        session,
        period=period,
        since=day(since),
        until=day(until),
        limit=limit,
        offset=offset,
    )


@router.get("/owners", response_model=CaseOwnersResponse)
@covered(hides=True)
def get_case_owners():
    """The Cases list's owner filter values.

    Each distinct non-blank owner stored on a case the reader can list, closed
    included, with its owner state. Unassigned is the ``unassigned`` filter,
    not a value here.
    """
    if data_service.is_demo_mode():
        from core.findings.demo_reads import case_owners, load_demo

        return {"owners": case_owners(load_demo()[1])}
    if not data_service.is_using_database():
        return {"owners": []}
    with unit_of_work() as session:
        names = CaseRepository(session).owners()
        states = owner_states(session, names)
    return {"owners": [{"owner": n, "owner_state": states[n]} for n in names]}


def _linked_findings(session, finding_ids: object) -> List[CaseLinkedFinding]:
    """Rows that still exist for the ids already on the case, in that order.

    One query. An id with no row is omitted. ``source_link`` is the same
    resolver Overview uses, and ``configs`` is the per-source cache it passes.
    """
    ids = (
        [item for item in finding_ids if isinstance(item, str)]
        if isinstance(finding_ids, list)
        else []
    )
    rows = {
        row.finding_id: row for row in CaseRepository(session).resolve_findings(ids)
    }
    configs: Dict[str, Dict[str, str]] = {}
    entries: List[CaseLinkedFinding] = []
    for finding_id in ids:
        row = rows.get(finding_id)
        if row is None:
            continue
        entries.append(
            CaseLinkedFinding(
                finding_id=row.finding_id,
                title=row.title,
                description=row.description,
                entities=finding_entities(row.entity_context),
                entity_keys=finding_entity_keys(
                    [{"entity_context": row.entity_context}]
                ),
                rule_guide=stored_rule_guide(row.entity_context),
                emulation=row.emulation,
                source_link=resolve_source_link(
                    {
                        "evidence_links": list(row.evidence_links or []),
                        "data_source": row.data_source,
                        "external_id": row.external_id,
                    },
                    configs=configs,
                ),
            )
        )
    return entries


def _load_case(case_id: str) -> Optional[dict]:
    """Demo rows come from the in-memory service even if this process's snapshot is stale."""
    if data_service.is_demo_mode():
        from core.platform.demo_data_service import DemoDataService

        return DemoDataService().get_case(case_id)
    return data_service.get_case(case_id)


def _for(user: User, case: Optional[dict], session=None) -> Optional[dict]:
    """``case`` as ``user`` may read it: a run's report is run content."""
    return case_for_reader(case, reads_run_content(user.user_id, session))


@router.get("/{case_id}", response_model=CaseDetailResponse)
@covered(hides=True)
def get_case(
    case_id: str,
    session: OptionalUnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """
    Get a specific case by ID.

    ``combined_state`` is the one function the header pill reads. Investigations
    are newest first; the audit run is ``run_id_for`` of the latest, never the
    shadow adjudication. ``linked_findings`` is one entry per linked finding
    that still exists, with ``source_link`` when the resolver can fill one.
    ``opened_from`` is the first finding linked to the case. ``can_move``,
    ``can_merge_across`` and ``can_claim`` answer for the reader with the
    checks the move, merge and claim routes run; null in demo mode.

    Args:
        case_id: The case ID

    Returns:
        Case details
    """
    loaded = _load_case(case_id)
    if not loaded:
        raise HTTPException(status_code=404, detail="Case not found")
    if session is None and not data_service.is_demo_mode():
        raise HTTPException(status_code=503, detail="Database not initialized")
    # Copy: a demo-mode case is the stored dict, and this read must not write it.
    # Another case's disagreement shows only that it disagrees to a reader who
    # may not open that case (#7513).
    case = open_disagreements.for_caller(session, dict(loaded))
    case["disagreements"] = open_disagreements.views(case.get("activities"))
    if session is None:
        investigations, closure, runs, steps, facts = [], None, [], {}, {}
        found = None
    else:
        found = case_records_service.case_runs(session, case_id, withheld=True)
        investigations, runs = found.investigations, found.runs
        closure = session.get(CaseClosureInfo, case_id)
        steps = case_records_service.run_step_counts(
            session, [run.run_id for run in runs]
        )
        facts = case_records_service.list_run_facts(
            session, run_ids(investigations, runs)
        )
    case.update(
        detail_fields(
            case.get("status"),
            investigations,
            closure,
            runs,
            steps,
            facts,
            found.origins if found else {},
            found.withheld if found else (),
        )
    )
    with_owner_state(session, [case])
    with_handoff(session, [case], utcnow())
    case["alarm"] = case_alarm.view(session, case)
    if session is not None:
        case["alerts_since_last_run"] = case_records_service.alerts_since_last_run(
            session, case_id
        )
        case["carried_challenges"] = carried_challenges(session, case_id)
        case["merged_conclusions"] = merge_refusal.recorded_conclusions(
            session, case_id, session.get(CaseClosureInfo, case_id)
        )
    # Past the read check above: a case the caller can't read never gets here.
    case["jira"] = jira_readback.tickets(session, case_id) if session else []
    if session is not None and (row := session.get(Case, case_id)) is not None:
        case["opencti"] = opencti_send.case_view(session, row)
        # The move, merge and claim routes' own checks, for this reader.
        name, user_id = current_user.username, current_user.user_id
        case["can_move"] = may_move(session, row, name, user_id)
        case["can_merge_across"] = may_take_from(
            session, name, row.team_id, user_id=user_id
        )
        case["can_claim"] = may_claim(session, row, current_user)
        case["practice"] = is_practice_case(session, case_id)
    if data_service.is_demo_mode():
        from core.findings.demo_reads import (
            demo_challenge,
            demo_jira,
            linked_findings,
            load_demo,
        )

        findings, cases = load_demo()
        sample = demo_jira(cases)
        if sample and sample[0] == case_id:
            case["jira"] = sample[1]["issues"]
        # The sample closed case in question from a linked case (#7172).
        if question := demo_challenge(case_id, cases):
            case["closure"] = question
        case["linked_findings"] = linked_findings(case.get("finding_ids"), findings)
    else:
        case["linked_findings"] = _linked_findings(session, case.get("finding_ids"))
    case["opened_from"] = (
        first_finding_id(session, case_id) if session is not None else None
    )
    if session is not None:
        case.update(case_recheck(session, case_id))
    else:
        case["recheck"] = None
        case["reviewers_differ"] = False
    return _for(current_user, case, session)


@router.post("", dependencies=_CASES_WRITE, response_model=CaseSchema)
@covered(hides=True)
def create_case(
    case_data: CaseCreate,
    current_user: User = Depends(get_current_user),
):
    """
    Create a new case, open or restricted.

    Args:
        case_data: Case creation data

    Returns:
        Created case
    """
    # Linking a finding puts its summary on the case page: it takes findings.read too.
    if case_data.finding_ids:
        deny_unless(current_user.user_id, "findings.read")
    if case_data.status == CLOSED:
        deny_unless(current_user.user_id, "cases.close")
    readers = reader_teams = None
    # ``restricted`` decides when sent; a reader or team list alone also restricts.
    restricted = case_data.restricted
    if restricted is None:
        restricted = case_data.readers is not None or case_data.reader_teams is not None
    if restricted:
        _refuse_demo_restrict()
        with unit_of_work() as session:
            readers, reader_teams = case_readers.readers_for_new_case(
                session,
                case_data.readers,
                case_readers.http_restricter(session, current_user),
                case_data.reader_teams,
            )
    case = open_case(
        data_service,
        title=case_data.title,
        finding_ids=case_data.finding_ids,
        priority=case_data.priority,
        description=case_data.description,
        status=case_data.status,
        readers=readers,
        reader_teams=reader_teams,
    )

    if not case:
        raise HTTPException(status_code=500, detail="Failed to create case")
    if case_data.status == CLOSED and not data_service.is_demo_mode():
        # Created closed: its close entry says it concluded nothing (#7003).
        try:
            with unit_of_work() as session:
                record_created_closed(
                    session, case["case_id"], closed_by=current_user.username
                )
        except Exception:
            logger.exception(
                "could not record the close of new case %s", case["case_id"]
            )
            data_service.delete_case(case["case_id"])
            raise HTTPException(status_code=500, detail="Failed to create case")
        case = data_service.get_case(case["case_id"]) or case
    return case


def _refuse_demo_restrict() -> None:
    """Demo mode holds no restricted cases."""
    if data_service.is_demo_mode():
        raise HTTPException(status_code=409, detail="Demo cases can't be restricted")


def _readers_response(session: Session, case: Case) -> dict:
    """The gate takes a case without its findings; the answer names them."""
    session.expire(case, ["findings"])
    return CaseSchema.dump(case)


@router.post(
    "/{case_id}/restrict",
    dependencies=_CASES_RESTRICT,
    response_model=CaseSchema,
    openapi_extra=_BETA["openapi_extra"],
)
def restrict_case(
    case_id: str,
    body: CaseRestrict,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Restrict an open case to the named readers. Beta.

    Any principal holding cases.restrict that can read the case may restrict it.
    The list is taken whole; an empty one is refused. A service account is
    named only by itself, when it is the one restricting.
    """
    _refuse_demo_restrict()
    # Who may read a case is never sealed (#6967).
    if (case := case_for_write(session, case_id, write=OPEN)) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    case_readers.restrict(
        session,
        case,
        body.readers,
        case_readers.http_restricter(session, current_user),
        body.reader_teams,
    )
    return _for(current_user, _readers_response(session, case), session)


@router.patch(
    "/{case_id}/readers",
    dependencies=_CASES_RESTRICT,
    response_model=CaseSchema,
    openapi_extra=_BETA["openapi_extra"],
)
def change_case_readers(
    case_id: str,
    body: CaseReadersChange,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Add or remove readers on a restricted case. Beta.

    Removing is open to any principal holding cases.restrict. Adding needs a person
    acting directly (a person must do this). The list may not end empty.
    """
    _refuse_demo_restrict()
    # Who may read a case is never sealed (#6967).
    if (case := case_for_write(session, case_id, write=OPEN)) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    case_readers.change_readers(
        session,
        case,
        case_readers.http_restricter(session, current_user),
        add=body.add,
        remove=body.remove,
        add_teams=body.add_teams,
        remove_teams=body.remove_teams,
    )
    return _for(current_user, _readers_response(session, case), session)


@router.delete(
    "/{case_id}/restrict",
    dependencies=_CASES_RESTRICT,
    response_model=CaseSchema,
    openapi_extra=_BETA["openapi_extra"],
)
def lift_case_restriction(
    case_id: str,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Open a restricted case to everyone again: a person's own act. Beta."""
    _refuse_demo_restrict()
    # Who may read a case is never sealed (#6967).
    if (case := case_for_write(session, case_id, write=OPEN)) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    case_readers.lift(
        session, case, case_readers.http_restricter(session, current_user)
    )
    return _for(current_user, _readers_response(session, case), session)


def _naive_utc(at: datetime) -> datetime:
    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at


def _stale_fields(
    session: Session, case: dict, expected: CaseExpected
) -> List[CaseFieldConflict]:
    """Blank and null are the same value: a form cannot tell them apart.

    The standing close is read on the session holding the case's lock. Demo
    cases keep no closure record, so there only a reopen is caught.
    """
    seen = expected.model_dump(exclude_unset=True)
    seen_close = seen.pop("closed_at", None)
    seen_conclusion = seen.pop("concluded_at", None)
    closed = case.get("status") == "closed"
    closure = (
        session.get(CaseClosureInfo, case["case_id"])
        if closed and not data_service.is_demo_mode()
        else None
    )
    standing = closure_view(closure) if closure is not None else None
    conflicts = [
        CaseFieldConflict.model_validate(
            {
                "field": field,
                "expected": value,
                "current": case.get(field),
                "standing_close": standing if field == "status" else None,
            }
        )
        for field, value in seen.items()
        if (case.get(field) or "") != (value or "")
    ]
    for field, saw in (("closed_at", seen_close), ("concluded_at", seen_conclusion)):
        if saw is not None and (
            not closed
            or (closure and _naive_utc(saw) != _naive_utc(getattr(closure, field)))
        ):
            conflicts.append(
                CaseFieldConflict(
                    field=field,
                    expected=saw.isoformat(),
                    current=standing[field] if standing else "reopened",
                    standing_close=standing,
                )
            )
    return conflicts


def _conflict_response(
    conflicts: List[CaseFieldConflict], unsettled: Optional[list] = None
) -> JSONResponse:
    from core.cases.close_check import fingerprint

    return JSONResponse(
        status_code=409,
        content=CaseConflictResponse(
            detail="This case changed after you last read it.",
            conflicts=conflicts,
            **(
                {
                    "unsettled": unsettled,
                    "unsettled_fingerprint": fingerprint(unsettled),
                }
                if unsettled is not None
                else {}
            ),
        ).model_dump(),
    )


def _close_check(
    session: Session,
    case: dict,
    expected: Optional[CaseExpected],
    seen: Optional[str],
    over: Optional[bool],
    outcome: Optional[str] = None,
) -> tuple[Optional[list], Optional[JSONResponse]]:
    """A person's or an outside caller's close, under the case's lock (#7151).

    Returns what the close goes over, for its trail entry, or the 409 that
    refuses it: stale ``expected`` fields, a person's fingerprint that a new run
    or step moved, or an outside close over open work without ``OVER_FIELD``.
    Closing a closed case again (Agree) is not re-checked, and demo cases keep
    no runs or steps to check.
    """
    from core.cases import close_check

    conflicts = _stale_fields(session, case, expected) if expected else []
    kind = close_check.closer_kind()
    if kind is None or case.get("status") == CLOSED or data_service.is_demo_mode():
        return None, _conflict_response(conflicts) if conflicts else None
    items = close_check.unsettled(case["case_id"], outcome=outcome)
    now = close_check.fingerprint(items)
    if kind == close_check.PERSON and seen is not None and seen != now:
        conflicts.append(
            CaseFieldConflict(field="unsettled", expected=seen, current=now)
        )
        return items, _conflict_response(conflicts, items)
    if conflicts:
        return items, _conflict_response(conflicts)
    if kind == close_check.OUTSIDE and (
        why := close_check.outside_refusal(items, bool(over))
    ):
        return items, JSONResponse(
            status_code=409,
            content=CaseUnsettledResponse(
                detail=why, field=close_check.OVER_FIELD, unsettled=items
            ).model_dump(),
        )
    return items, None


# What a person writes into a case here, in their own words.
_WRITTEN = ("title", "description", "notes")

_STALE_RESPONSE = {
    409: {
        "model": Union[CaseConflictResponse, CaseClosedResponse, CaseUnsettledResponse],
        "description": "A field in `expected` no longer holds that value, or "
        "the case is closed (`CASE_CLOSED`): reopen it to change it. On a close: "
        "a new run or step since the person's `unsettled_fingerprint`, or an API "
        "close over open work without `close_over_open_work` (`close_unsettled`).",
    }
}


@router.patch(
    "/{case_id}",
    dependencies=_CASES_WRITE,
    response_model=CaseUpdateResponse,
    responses=_STALE_RESPONSE,
)
@covered(hides=True)
def update_case(
    case_id: str,
    case_data: CaseUpdate,
    request: Request,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """
    Update an existing case.

    A field named in ``expected`` is compared with the stored value before
    anything is written; a mismatch is a 409 naming each such field, and writes
    nothing. A field left out of ``expected`` is written without a comparison.

    Args:
        case_id: The case ID
        case_data: Case update data

    Returns:
        Success status
    """
    reason = (case_data.reason or "").strip() or None
    if reason and case_data.status is None:
        raise HTTPException(
            status_code=422,
            detail="A reason goes with a close or a reopen: send the status it "
            "explains, or leave the reason out",
        )
    if request.scope.get(HIDE_SCOPE_KEY):
        # A hidden person's pseudonyms are stored as the values they stand for, and
        # `expected` holds the pseudonymised text they read: resolved alike (#7124).
        # Before the case's lock: the case's values are read on another connection.
        resolve = resolver(case_id).text
        update: dict = {n: resolve(getattr(case_data, n)) for n in _WRITTEN}
        if case_data.expected:
            seen = case_data.expected
            update["expected"] = seen.model_copy(
                update={
                    n: resolve(getattr(seen, n))
                    for n in ("title", "description")
                    if n in seen.model_fields_set
                }
            )
        case_data = case_data.model_copy(update=update)
    # Every read the edit makes comes from this locked row, on the session that
    # writes: a read on a second connection would need a free one while this
    # lock has other edits of the case queued up holding theirs. On a closed
    # case only a reopen, with whatever edits it carries, gets past the seal.
    write = OPEN if case_data.status not in (None, CLOSED) else EDIT
    if (case := case_for_write(session, case_id, write=write)) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    case = case if isinstance(case, dict) else CaseSchema.dump(case)
    closed_over = None
    if status_change(case.get("status"), case_data.status) is StatusChange.CLOSE:
        # Before the list is read: a caller who may not close learns nothing of it.
        deny_unless(current_user.user_id, "cases.close", session)
        closed_over, refused = _close_check(
            session,
            case,
            case_data.expected,
            case_data.unsettled_fingerprint,
            case_data.close_over_open_work,
        )
        if refused:
            return refused
    elif case_data.expected and (
        conflicts := _stale_fields(session, case, case_data.expected)
    ):
        return _conflict_response(conflicts)

    # Build updates dict
    updates = {}
    # One new entry per list, added under the lock with the rest of the write.
    entries = {}
    if case_data.title is not None:
        updates["title"] = case_data.title
        if edited := title_edited_activity(case, case_data.title):
            entries["activities"] = edited
    if case_data.description is not None:
        updates["description"] = case_data.description
    if case_data.status is not None:
        updates["status"] = case_data.status
    if case_data.priority is not None:
        updates["priority"] = case_data.priority
    if case_data.assignee is not None:
        # Empty or whitespace unassigns; anything else must name one person.
        stored_owner = case.get("assignee")
        updates["assignee"] = resolve_assignee(
            session, case_data.assignee, current=stored_owner
        )
        # An echo needs nothing extra. Clearing your own needs cases.write,
        # which this route already required. Anyone else's owner needs assign.
        if assignee_needs_assign(
            stored_owner, updates["assignee"], current_user.username
        ):
            deny_unless(current_user.user_id, "cases.assign", session)
        if named := newly_set_owner(stored_owner, updates["assignee"]):
            require_owner_can_write(session, named)
            require_case_owner_on_team(session, case, named, case_id)
            require_owner_reads(session, case, named)
    if case_data.notes is not None:
        entries["notes"] = {
            "timestamp": utcnow().isoformat() + "Z",
            "content": case_data.notes,
        }

    # Open work keeps a current owner or none, whatever this save changed.
    require_current_owner(
        session,
        updates["assignee"] if "assignee" in updates else case.get("assignee"),
        is_open=updates.get("status", case.get("status")) != CLOSED,
    )

    change = status_change(case.get("status"), case_data.status)
    # A close needs cases.close; a reopen or any other edit stays on cases.write.
    if change is StatusChange.CLOSE:
        deny_unless(current_user.user_id, "cases.close", session)
    # Read before the write: a hand back while a handoff waits tells its hander.
    handed_back = (
        handoff_handed_back(
            session, case_id, updates["assignee"], current_user.username
        )
        if "assignee" in updates and not data_service.is_demo_mode()
        else None
    )

    # The write and a close share this session: a refused trail append raises
    # (500, nothing written); Paused is a 503.
    if not data_service.append_to_case(
        case_id, entries, session=session, write=write, **updates
    ):
        raise HTTPException(status_code=500, detail="Failed to update case")

    if "assignee" in updates:
        note_owner(
            session,
            case_id=case_id,
            previous=case.get("assignee"),
            new=updates["assignee"],
        )
        note_hand_back(session, case_id, handed_back)
        record_response(
            session,
            case_id,
            newly_set_owner(case.get("assignee"), updates["assignee"]),
            caller=current_user.username,
        )
        if not data_service.is_demo_mode() and change is not StatusChange.CLOSE:
            # A hand back or a reassignment reopens a live alarm (#7019).
            case_alarm.on_owner_change(
                session, case_id, case.get("assignee"), updates["assignee"]
            )

    if change:
        record_status_change(
            session,
            case_id,
            change,
            closed_by=current_user.username,
            take_ownership="assignee" not in updates,
            reason=reason,
            no_longer_holds=bool(case_data.conclusion_no_longer_holds),
            answers=case_data.answers_challenge,
            closed_over=closed_over,
        )
    from core.cases.case_workflow_service import standing_conclusion

    # A person's conclusion this reopen kept on the case (#7004).
    standing = (
        standing_conclusion(session, case_id)
        if change is StatusChange.REOPEN and not data_service.is_demo_mode()
        else None
    )
    kept = {"standing_conclusion": standing} if standing else {}

    # A person's save sends the status again even when it did not change; that is
    # how a failed update is redone. A close or reopen above queued it already.
    if case_data.status is not None:
        elastic_alert_sync.queue(session, case_id, current_user.username)

    # An API token's edit of a closed case lands, and says so (#6967).
    result: dict = {
        "success": True,
        "after_close": landed_after_close(session, case_id),
        "merged_into": landed_merged_into(session, case_id),
        **kept,
    }
    if reason and not change:
        result["reason_note"] = (
            f"The case was already {case_data.status}; the rest was saved "
            "and the reason was not recorded."
            if case_data.status == case.get("status")
            else "Only a close or a reopen keeps a reason; the rest was saved "
            "and the reason was not recorded."
        )
    elif reason and data_service.is_demo_mode():
        result["reason_note"] = "Demo mode keeps no record; the reason was not kept."
    return result


@router.post(
    "/{case_id}/move",
    dependencies=_CASES_WRITE,
    response_model=CaseSchema,
    openapi_extra=_BETA["openapi_extra"],
)
@covered(hides=True)
def move_case(
    case_id: str,
    body: CaseMove,
    request: Request,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Move the case to another team. Beta, and left out of the frozen snapshot.

    A person sends a reason. The owner stays only when they are a current
    member of the destination; otherwise the case arrives unowned.
    """
    case = move_case_row(
        session,
        case_id,
        source_team_id=body.source_team_id,
        destination_team_id=body.destination_team_id,
        reason=resolver(case_id, hidden=bool(request.scope.get(HIDE_SCOPE_KEY))).text(
            body.reason
        ),
        owner=body.owner,
        username=current_user.username,
        user_id=current_user.user_id,
        http=True,
    )
    return _for(current_user, CaseSchema.dump(case), session)


@router.post(
    "/{case_id}/claim",
    dependencies=_CASES_WRITE,
    response_model=CaseSchema,
    openapi_extra=_BETA["openapi_extra"],
)
@covered(hides=True)
def claim_case_route(
    case_id: str,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Assign to me. Beta, and left out of the frozen snapshot.

    A current member of the case's team takes it when it is unowned, the stored
    owner is not a current account, or (with cases.assign) the owner has not
    acknowledged its confirmed attack. That claim ends the case's alarm.
    """
    case = claim_case(session, case_id, current_user)
    return _for(current_user, CaseSchema.dump(case), session)


@router.post(
    "/{case_id}/acknowledge",
    dependencies=_CASES_WRITE,
    response_model=CaseSchema,
    openapi_extra=_BETA["openapi_extra"],
)
@covered(hides=True)
def acknowledge_case_route(
    case_id: str,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Acknowledge a case handed to you. Beta, and left out of the frozen snapshot.

    Only the owner may, while the handoff that gave it to them, or a confirmed
    attack, waits on them; a case with nothing waiting is a 409.
    """
    case = acknowledge_case(session, case_id, current_user.username)
    return _for(current_user, CaseSchema.dump(case), session)


@router.post(
    "/{case_id}/findings/{finding_id}",
    dependencies=[*_CASES_WRITE, permission_gate("findings.read")],
    response_model=CaseSchema,
)
def add_finding_to_case(
    case_id: str, finding_id: str, current_user: User = Depends(get_current_user)
):
    """
    Add a finding to a case.

    Args:
        case_id: The case ID
        finding_id: The finding ID to add

    Returns:
        Updated case
    """
    linked = case_journal_service.link_finding(data_service, case_id, finding_id)
    if linked is None:
        if not data_service.get_case(case_id):
            raise HTTPException(status_code=404, detail="Case not found")
        raise HTTPException(status_code=500, detail="Failed to add finding")

    return _for(current_user, data_service.get_case(case_id))


@router.delete(
    "/{case_id}/findings/{finding_id}",
    dependencies=_CASES_WRITE,
    response_model=CaseSchema,
)
def remove_finding_from_case(
    case_id: str, finding_id: str, current_user: User = Depends(get_current_user)
):
    """
    Remove a finding from a case.

    Removing an alert that intake merged into this Case sends it back to intake.

    Args:
        case_id: The case ID
        finding_id: The finding ID to remove

    Returns:
        Updated case
    """
    unlinked = case_journal_service.unlink_finding(data_service, case_id, finding_id)
    if unlinked is None:
        if not data_service.get_case(case_id):
            raise HTTPException(status_code=404, detail="Case not found")
        raise HTTPException(status_code=500, detail="Failed to remove finding")

    return _for(current_user, data_service.get_case(case_id))


# Counts by status and priority: no identity values (#6994).
@router.get("/stats/summary", response_model=CaseSummaryResponse)
@covered
def get_cases_summary():
    """
    Get summary statistics for cases.

    Counted and grouped in SQL over every case, so ``total`` is not capped by
    a row limit (#1438). Restricted cases the caller may not read are not
    counted; ``restricted_not_counted`` says how many.

    Returns:
        Summary statistics
    """
    return data_service.get_cases_summary()


def _missing_case(case_id: str) -> None:
    """A write that failed on a case that is not there is a 404, not a 500."""
    if not data_service.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found")


@router.post(
    "/{case_id}/evidence", dependencies=_CASES_WRITE, response_model=CaseEvidenceSchema
)
@covered(hides=True)
def add_evidence(
    case_id: str,
    data: EvidenceAdd,
    current_user: User = Depends(get_current_user),
):
    """Add evidence to case."""
    evidence_service = CaseEvidenceService()
    try:
        # The body field stays for the frozen contract; the record names the session user.
        evidence = evidence_service.add_evidence(
            case_id=case_id,
            evidence_type=data.evidence_type,
            name=data.name,
            collected_by=current_user.username,
            description=data.description,
            file_path=data.file_path,
            source=data.source,
            tags=data.tags,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    if not evidence:
        _missing_case(case_id)
        raise HTTPException(status_code=500, detail="Failed to add evidence")
    return CaseEvidenceSchema.dump(evidence)


@router.get("/{case_id}/rules", response_model=CaseRulesResponse)
@covered(hides=True)
def get_case_rules(case_id: str, session: UnitOfWorkSession):
    """The proof card of each rule version that raised the case's alerts.

    Each linked finding is traced to the rule version that fired it as the
    Detections page traces it; one version is one card, with its stored checks,
    worst problem and (overlay) stage, worst first. Alerts traced to no rule are
    counted in ``unresolved``, each with why.
    """
    case = session.get(Case, case_id)
    if case is None or not may_read_case(case):
        raise HTTPException(status_code=404, detail="Case not found")
    rows = session.execute(
        select(
            Finding.finding_id,
            Finding.title,
            Finding.timestamp,
            Finding.data_source,
            Finding.entity_context,
        )
        .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
        .where(case_findings.c.case_id == case_id)
        .order_by(Finding.timestamp.desc(), Finding.finding_id)
    ).all()
    return catalog.case_rules(session, rows)


@router.get("/{case_id}/evidence", response_model=CaseEvidenceListResponse)
@covered(hides=True)
def get_evidence(case_id: str, evidence_type: Optional[str] = None):
    """Get all evidence for case."""
    evidence_service = CaseEvidenceService()
    evidence_list = evidence_service.get_case_evidence(case_id, evidence_type)
    return {"evidence": CaseEvidenceSchema.dump_many(evidence_list)}


@router.get(
    "/{case_id}/evidence/{evidence_id}/file",
    response_class=FileResponse,
    responses={
        200: {
            "description": "The stored file, as it was hashed.",
            "content": {"application/octet-stream": {}},
        },
        404: {"description": "No such item, or it has no file stored in Vigil."},
    },
)
def download_evidence_file(
    case_id: str, evidence_id: int, current_user: User = Depends(get_current_user)
):
    """Stream one evidence item's stored file, after an ``accessed`` custody entry
    for the caller (written on a closed case too). Read only from the evidence
    directories of the case and the cases merged into it. 404 for an item with no
    stored file: one kept in a tool, a URL, or a description only."""
    service = CaseEvidenceService()
    with unit_of_work() as session:
        case_to_read(session, case_id)
        row = (
            session.query(CaseEvidence)
            .filter(
                CaseEvidence.evidence_id == evidence_id,
                CaseEvidence.case_id == case_id,
            )
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Evidence not found")
        # Only a stored file is hashed; a reference (a URL, a share) is not.
        try:
            path = (
                service.resolve_case_file(row.file_path, case_dirs(session, case_id))
                if row.file_path and row.file_hash_sha256
                else None
            )
        except ValueError:
            path = None
        if path is None or not path.is_file():
            raise HTTPException(
                status_code=404, detail="This evidence has no file stored in Vigil"
            )
        sha256 = row.file_hash_sha256
    if not service.add_chain_of_custody_entry(
        case_id,
        evidence_id,
        ACCESSED,
        current_user.username,
        "Downloaded the stored file",
        detail={"sha256": sha256},
    ):
        raise HTTPException(status_code=500, detail="Failed to record the download")
    # Streamed from disk: a capture may be as large as max_upload_size_mb.
    return FileResponse(path, media_type="application/octet-stream", filename=path.name)


@router.post("/{case_id}/iocs", dependencies=_CASES_WRITE, response_model=CaseIOCSchema)
@covered(hides=True)
def add_ioc(
    case_id: str,
    data: IOCAdd,
    current_user: User = Depends(get_current_user),
):
    """Add IOC to case."""
    ioc_service = CaseIOCService()
    ioc = ioc_service.add_ioc(
        case_id=case_id,
        ioc_type=data.ioc_type,
        value=data.value,
        threat_level=data.threat_level,
        confidence=data.confidence,
        source=data.source,
        tags=data.tags,
        context=data.context,
        added_by=current_user.username,
    )
    if not ioc:
        _missing_case(case_id)
        raise HTTPException(status_code=500, detail="Failed to add IOC")
    return CaseIOCSchema.dump(ioc)


@router.put(
    "/{case_id}/iocs/false-positive",
    dependencies=_CASES_WRITE,
    response_model=CaseIOCListResponse,
)
@covered(hides=True)
def mark_ioc_false_positive(
    case_id: str,
    data: IOCMark,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Mark or clear an indicator as a false positive on this case.

    While marked, no alert joins the case or links to it on that value. It
    covers the value under any spelling, and a value a linked alert names gets
    a recorded, marked row. Unless the case is closed as a false positive, its
    Verdict in memory won't list a marked value, and hunts count it as already
    checked for a time. Clearing may list it again.
    """
    try:
        rows, _ = CaseIOCService().set_false_positive(
            case_id,
            data.ioc_type,
            data.value,
            data.is_false_positive,
            session=session,
            added_by=current_user.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    session.flush()
    return {"iocs": CaseIOCSchema.dump_many(rows)}


@router.get(
    "/{case_id}/indicator-confirmations",
    response_model=CaseIndicatorConfirmationsResponse,
    openapi_extra=_BETA["openapi_extra"],
)
@covered(hides=True)
def get_indicator_confirmations(case_id: str, session: UnitOfWorkSession):
    """The OpenCTI indicators this case's findings matched, each with whether it
    was confirmed as really seen here and, if so, the figures Vigil holds."""
    from core.cases import indicator_confirmations

    return indicator_confirmations.listing(session, case_id)


def _indicator_write(
    session: Session, case_id: str, stix_id: str, username: str, seen: bool
) -> dict:
    """Confirm or withdraw under the case's row lock, then the list as it stands."""
    from core.cases import indicator_confirmations as ic

    if case_for_write(session, case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    try:
        if seen:
            ic.confirm(session, case_id, stix_id, by=username, kind=ic.PERSON)
        else:
            ic.withdraw(session, case_id, stix_id, by=username)
    except ic.NotOffered as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return ic.listing(session, case_id)


@router.put(
    "/{case_id}/indicator-confirmations/{stix_id}",
    dependencies=_CASES_WRITE,
    response_model=CaseIndicatorConfirmationsResponse,
    openapi_extra=_BETA["openapi_extra"],
)
@covered(hides=True)
def confirm_indicator(
    case_id: str,
    stix_id: str,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Confirm that a feed indicator this case matched was really seen.

    Only an explicit act confirms: closing the case does not. Confirming twice
    changes nothing; a STIX id the case did not match is 422.
    """
    return _indicator_write(session, case_id, stix_id, current_user.username, True)


@router.delete(
    "/{case_id}/indicator-confirmations/{stix_id}",
    dependencies=_CASES_WRITE,
    response_model=CaseIndicatorConfirmationsResponse,
    openapi_extra=_BETA["openapi_extra"],
)
@covered(hides=True)
def withdraw_indicator(
    case_id: str,
    stix_id: str,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Withdraw a confirmation; withdrawing one not held changes nothing."""
    return _indicator_write(session, case_id, stix_id, current_user.username, False)


@router.get("/{case_id}/iocs", response_model=CaseIOCListResponse)
@covered(hides=True)
def get_iocs(case_id: str, session: UnitOfWorkSession, ioc_type: Optional[str] = None):
    """Get all IOCs for case: the ones recorded, then those its linked alerts name.

    Each says what intake does with it and whether the index holds it yet.
    """
    return {"iocs": CaseIOCService().list_iocs(case_id, ioc_type, session=session)}


@router.post(
    "/{case_id}/iocs/bulk",
    dependencies=_CASES_WRITE,
    response_model=CaseIOCBulkResponse,
)
@covered(hides=True)
def bulk_add_iocs(
    case_id: str,
    data: IOCBulkAdd,
    current_user: User = Depends(get_current_user),
):
    """Bulk add IOCs to case."""
    ioc_service = CaseIOCService()
    count = ioc_service.bulk_add_iocs(
        case_id, data.iocs, added_by=current_user.username
    )
    if count is None:
        _missing_case(case_id)
        raise HTTPException(status_code=500, detail="Failed to add IOCs")
    return {"added": count}


@router.get("/{case_id}/iocs/export", response_model=CaseIOCExportResponse)
@covered(hides=True, report=True)
def export_iocs(
    case_id: str,
    request: Request,
    session: UnitOfWorkSession,
    format: str = "json",
    hide_identities: bool = False,  # read by the hidden-identity gate, not here
):
    """Export IOCs (json, csv, or stix).

    A hidden-identity caller's export always hides identities under this
    report's own pseudonyms, as does a holder of ``entities.clear`` with
    ``hide_identities=true``. An export with real values is audited (#7120).
    """
    ioc_service = CaseIOCService()
    hidden = bool(request.scope.get(HIDE_SCOPE_KEY))
    names_identity = None
    if hidden and format == "stix":
        # External indicators stay readable unless this is a wall display,
        # which hides every address. Internal ones are left out. The edge's
        # known values for this route (linked alerts' and the case's own
        # user and host IOCs) decide which patterns it would rewrite.
        display = bool(request.scope.get(DISPLAY_SCOPE_KEY))
        if not display:
            request.scope[REPORT_SCOPE_KEY]["all_ips"] = False
        names_identity = replacer(linked_values([case_id]), all_ips=display)

    try:
        if format == "stix":
            content, left = ioc_service.export_iocs_stix(
                case_id, session, names_identity
            )
            out = {"format": "stix", "content": content, **left}
        else:
            if format == "csv":
                content, withheld = ioc_service.export_iocs_csv(
                    case_id, session, quote_all=hidden
                )
            else:
                format = "json"
                content, withheld = ioc_service.export_iocs_json(case_id, session)
            out = {"format": format, "content": content, "withheld": withheld}
    except SiteUnreadable:
        # The do-not-share list could not be read: export nothing rather than all.
        raise HTTPException(
            status_code=503, detail="The declared site could not be read; try again"
        )
    if not hidden:  # real values leave: the entry names the case and format only
        case_trail.append_case(session, case_trail.IOC_EXPORT, case_id, format=format)
    return {**out, "identities": "hidden" if hidden else "clear"}


@router.get(
    "/{case_id}/closure-dispositions",
    response_model=ClosureDispositionsResponse,
    openapi_extra=_BETA["openapi_extra"],
)
def closure_dispositions(
    case_id: str,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """The disposition block a close now would append, or empty when it would not.

    The same text ``close_case`` appends, including Not taken for an ask this
    close would settle. Empty when that text is already the latest block.
    Read-only: the record of who accepted what is not a field the closer edits.
    A caller who cannot read the case gets no text. A recommendation on a case
    the caller cannot read is left out; the close itself stores the full list.

    Beside it, what a close now would go over (#7151), from the one check every
    close makes (``close_check.unsettled``), and its fingerprint. On a closed
    case, what its latest close went over instead.
    """
    from core.audit.words import CLOSED_OVER, held_words
    from core.cases import close_check

    if data_service.is_demo_mode():
        # A sample case lives in demo data, not the case table.
        if (demo := data_service.get_case(case_id)) is None:
            raise HTTPException(status_code=404, detail="Case not found")
        items = close_check.demo_unsettled(demo)
        return {
            "text": "",
            "unsettled": items if demo.get("status") != CLOSED else [],
            "unsettled_fingerprint": close_check.fingerprint(items),
        }
    case = session.get(Case, case_id)
    if case is None or not may_read_case(case):
        raise HTTPException(status_code=404, detail="Case not found")
    text = preview_closure_block(session, case_id, closer=current_user.username)
    # A closed case's close again is not checked, but still stops its live runs.
    items = close_check.unsettled(case_id)
    over = close_check.closed_over_last(case_id) if case.status == CLOSED else None
    return {
        "text": text,
        "unsettled": items,
        "unsettled_fingerprint": close_check.fingerprint(items),
        "closed_over": held_words(over, CLOSED_OVER) if over else None,
    }


@router.post(
    "/{case_id}/close",
    dependencies=_CASES_CLOSE,
    response_model=CaseCloseResponse,
    responses=_STALE_RESPONSE,
)
def close_case(
    case_id: str,
    data: ClosureInfo,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Close case with closure metadata."""

    from core.cases.case_workflow_service import (
        CaseWorkflowService,
        standing_conclusion,
    )

    # Always through the read check: without it, omitting expected would close
    # a restricted case the caller may not read (#6602). A person may Agree or
    # close again without reopening; Vigil's agents may not (#6967).
    if (case := case_for_write(session, case_id, write=DECISION)) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    case = case if isinstance(case, dict) else CaseSchema.dump(case)
    closed_over, refused = _close_check(
        session,
        case,
        data.expected,
        data.unsettled_fingerprint,
        data.close_over_open_work,
        data.outcome or data.closure_category,
    )
    if refused:
        return refused
    try:
        category = requested_category(data.closure_category, data.outcome)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    closure = CaseWorkflowService().close_case(
        session,
        case_id,
        closure_category=category,
        closed_by=current_user.username,
        root_cause=data.root_cause,
        lessons_learned=data.lessons_learned,
        recommendations=data.recommendations,
        executive_summary=data.executive_summary,
        false_positive_reason=data.false_positive_reason,
        closure_notes=data.closure_notes,
        evidence_opened=data.evidence_opened,
        take_ownership=data.take_ownership,
        reason=data.reason,
        answers=data.answers_challenge,
        closed_over=closed_over,
        **(
            {
                "false_positive_cause": (
                    data.false_positive_cause.value
                    if data.false_positive_cause
                    else None
                )
            }
            if "false_positive_cause" in data.model_fields_set
            else {}
        ),
    )
    if not closure:
        raise HTTPException(status_code=404, detail="Case not found")

    # A person's close sends again even on a closed case, to redo a failed update.
    elastic_alert_sync.queue(session, case_id, current_user.username)
    # A person's conclusion stood over this one's (#7004).
    stood = category is not ClosureCategory.UNSPECIFIED and not same_conclusion(
        category.value, closure.closure_category
    )
    return {
        "success": True,
        "closure": api_closure(CaseClosureInfoSchema.dump(closure)),
        **(
            {"standing_conclusion": standing_conclusion(session, case_id)}
            if stood
            else {}
        ),
    }


@router.post(
    "/{case_id}/challenge/answer",
    dependencies=_CASES_WRITE,
    response_model=ChallengeAnswerResponse,
    responses={
        403: {"description": "Not a person in the console: answer it there."},
        409: {
            "description": "Answered already, or another challenge: `answer` is the one that stands."
        },
    },
)
def answer_challenge(
    case_id: str,
    data: ChallengeAnswerRequest,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """A person answers an agent's challenge to the conclusion: Keep or Change (#7006).

    Only the console cookie, or the dev-mode local account: a bearer session, an
    API token, /mcp and every agent are refused with a 403. Keep re-closes an
    open case with the conclusion that stands. Change closes with the new
    conclusion, or with ``close`` false keeps the case open with it standing.
    A merged source's challenge is answered on the source; the surviving case
    is never touched.
    """
    from core.cases.case_workflow_service import CaseWorkflowService

    if data.answer == "change" and data.closure_category is None:
        raise HTTPException(
            status_code=422,
            detail="Choose the conclusion that replaces the one that stands.",
        )
    if data_service.is_demo_mode():
        # The sample question is answered in the demo data (#7172).
        from core.findings.demo_reads import answer_demo_question

        reason = (data.reason or "").strip()
        if not reason:
            raise HTTPException(status_code=422, detail="An answer needs a reason.")
        answered = answer_demo_question(
            case_id,
            raised_at=data.raised_at,
            answer=data.answer,
            reason=reason,
            by=current_user.username,
            category=data.closure_category.value if data.closure_category else None,
            close=data.close,
        )
        if answered is None:
            raise HTTPException(
                status_code=409,
                detail="This demo case carries no open challenge. Nothing was changed.",
            )
        return {"success": True, "answer": answered}
    # An answer that closes takes cases.close, as every other close does.
    if data.answer == "keep" or data.close:
        case = session.get(Case, case_id)
        if case is not None and (data.answer == "change" or case.status != "closed"):
            deny_unless(current_user.user_id, "cases.close", session)
    answered = CaseWorkflowService().answer_challenge(
        session,
        case_id,
        raised_at=data.raised_at,
        answer=data.answer,
        reason=data.reason,
        answered_by=current_user.username,
        category=data.closure_category,
        close=data.close,
    )
    if answered is None:
        raise HTTPException(status_code=404, detail="Case not found")
    from core.cases.case_state import answer_view

    return {"success": True, "answer": answer_view(session, answered)}


@router.get("/{case_id}/close-stops", response_model=CaseCloseStopsResponse)
def close_stops(case_id: str, session: UnitOfWorkSession):
    """The runs a person's close of this case would stop now (#7006): the same
    read ``close_stop.stop`` makes once the close commits."""
    from core.auth import sign_in_runs

    case = session.get(Case, case_id)
    if case is None or not may_read_case(case):
        raise HTTPException(status_code=404, detail="Case not found")
    runs = sign_in_runs.case_runs(case_id)
    return {
        "runs": [{"run_id": run_id, "label": label} for run_id, label in runs.items()]
    }


@router.post(
    "/{case_id}/jira/keep-open",
    dependencies=_CASES_WRITE,
    response_model=CaseKeepOpenResponse,
)
def keep_jira_open(
    case_id: str,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Keep the case open against Jira's resolution (#6942).

    Clears the case's Jira item in Needs you until Jira has a new resolution, and
    stores who and when. Refused with 409 when no issue is resolved.
    """
    # The read check, as a close takes it; a closed case is sealed (409).
    if case_for_write(session, case_id, write=EDIT) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    kept = jira_readback.keep_open(session, case_id, current_user.username)
    if not kept:
        raise HTTPException(
            status_code=409, detail="No Jira issue on this case is resolved"
        )
    return {"success": True, "issue_keys": kept}


@router.post(
    "/{case_id}/close/keep-open",
    dependencies=_CASES_WRITE,
    response_model=CaseCloseKeepOpenResponse,
)
def keep_close_open(
    case_id: str,
    current_user: User = Depends(get_current_user),
):
    """A person's answer to an agent's waiting close: keep the case open (#7152).

    Drops the waiting close, with its activity, and holds any later agent close
    for a person until a new alert arrives (``close_check.kept_open_at``). Refused
    with 409 when the case has no waiting close.
    """
    import contextvars

    from core.cases.close_check import KEEP_OPEN_ACTION
    from core.config import is_demo_mode
    from core.workflows.run_bridge_router import _waiting_runs, settle_waiting

    if is_demo_mode():
        raise HTTPException(status_code=409, detail="Demo mode stores no answer")
    # Read before the case is taken: nothing else opens while it is held.
    waiting = [run_id for _c, run_id in _waiting_runs(case_id)]
    # Its own transaction: the entry is committed before the hold reads it.
    with unit_of_work() as session:
        if case_for_write(session, case_id, write=EDIT) is None:
            raise HTTPException(status_code=404, detail="Case not found")
        if not waiting:
            raise HTTPException(
                status_code=409, detail="This case has no close waiting"
            )
        case_trail.append_or_legacy(
            session,
            action=KEEP_OPEN_ACTION,
            signed_in=current_user.username,
            case_id=case_id,
            ids=lambda: {"run_ids": waiting},
        )
    # Dropped through the hold's own path, in a fresh context: the activity is the
    # waiting close's, not this request's. The answer stands either way; the
    # daemon's tick drops one not read now.
    for run_id in waiting:
        try:
            contextvars.Context().run(settle_waiting, case_id, run_id)
        except Exception:  # noqa: BLE001
            logger.exception("Keep open: %s not dropped yet on %s", run_id, case_id)
    return {"success": True, "run_ids": waiting}


@router.post(
    "/{case_id}/merge",
    dependencies=_CASES_CLOSE,
    response_model=CaseMergeResponse,
    responses={
        **CLOSED_RESPONSE,
        422: {
            "model": ConclusionChoiceResponse,
            "description": "Choose which conclusion stands (`conclusion_choice_required`).",
        },
    },
)
def merge_cases(
    case_id: str,
    data: MergeRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
):
    """Merge source case into target case.

    Moves all findings, timeline entries, activities, IOCs, evidence, tasks,
    and comments from the source case into the target. The source case is
    closed with a note and linked via a 'merged_into' relationship.

    A closed target is reopened first, in the same save, when
    ``reopen_reason`` is given; a target that was itself merged away is
    refused, naming the case it went into.

    A person in the console who must choose which conclusion stands and sent
    no ``conclusion_choice`` or reason gets a 422 ``conclusion_choice_required``
    carrying both conclusions and the source's open challenge (#7168).
    """
    if case_id == data.source_case_id:
        raise HTTPException(status_code=400, detail="Cannot merge a case into itself")

    from core.cases.case_workflow_service import CaseWorkflowService

    # A missing case surfaces as NotFoundError, which the shared handler
    # renders as a 404 naming which of the two it was.
    threads: List[str] = []
    moved_findings = CaseWorkflowService().merge_cases(
        case_id,
        data.source_case_id,
        current_user.username,
        current_user,
        reopen_reason=data.reopen_reason,
        conclusion_choice=data.conclusion_choice,
        conclusion_reason=data.conclusion_reason,
        source_threads=threads,
    )
    # After the commit, on the app's loop; a failure never reaches the merge.
    from core.cases import slack_thread

    background_tasks.add_task(slack_thread.announce_merge, threads, case_id)

    result_case = _for(current_user, data_service.get_case(case_id))
    return {
        "success": True,
        "target_case": result_case,
        "findings_moved": moved_findings,
        "source_case_status": "closed",
        "message": f"Case {data.source_case_id} merged into {case_id}",
    }


# exclude_unset: a plain search carries no rows, matched_on or indicators_searched.
@router.post(
    "/search", response_model=CaseSearchResponse, response_model_exclude_unset=True
)
@covered(hides=True)
def search_cases(
    data: SearchRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
):
    """Advanced case search."""
    from core.cases.case_search_service import CaseSearchService

    # A hidden reader's free text is refused, as the list's `query` is (#6997).
    if request.scope.get(HIDE_SCOPE_KEY) and (data.query_text or "").strip():
        raise HTTPException(status_code=403, detail=SEARCH_HIDDEN)

    search_service = CaseSearchService()
    # One needs_you() read, as the list makes, so a row's mark matches the list's.
    needs_you_order, needs_you_detail = (
        _needs_you_rows(needs_you()["items"]) if data.wide else ([], {})
    )
    with unit_of_work() as session:
        results = search_service.search_cases(
            query_text=data.query_text,
            status=data.status,
            priority=data.priority,
            assignee=data.assignee,
            unassigned=data.unassigned,
            tags=data.tags,
            mitre_techniques=data.mitre_techniques,
            created_after=data.created_after,
            created_before=data.created_before,
            limit=data.limit,
            offset=data.offset,
            wide=data.wide,
            session=session,
        )
        page = results.get("results") or []
        if data.wide:
            reasons = results.pop("reasons")
            ids = [c.get("case_id") for c in page]
            rows = []
            if ids:
                # Only listed_ids narrows: the list's own filters must not shrink a search.
                rows = _queue_cases(
                    session,
                    CaseRepository(session),
                    utcnow(),
                    set(needs_you_order),
                    needs_you_detail,
                    limit=len(ids),
                    listed_ids=ids,
                )[0]
            results["rows"] = rows
            # Nothing extra is said when the text is in the title or the ID.
            results["matched_on"] = [
                (
                    []
                    if {"title", "case_id"} & reasons.get(r["case_id"], set())
                    else sorted(reasons.get(r["case_id"], set()))
                )
                for r in rows
            ]
    _know_cases(
        request,
        [c.get("case_id") for c in page],
    )
    reads = reads_run_content(current_user.user_id)
    results["results"] = [case_for_reader(c, reads) for c in page]
    return results
