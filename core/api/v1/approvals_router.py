"""Approvals API — list/approve/reject pending human-in-the-loop actions (#128).

Workflow phase approvals surface here alongside any other pending
action the ``ApprovalService`` is tracking. Approving a workflow-linked
action auto-resumes the paused run; rejecting cancels it with the supplied
reason. Approving an isolation or account disable runs it on the vendor's
own ID at once (#5059); Release or Enable on an executed one undoes it (#5060).
"""

import asyncio
import logging
from dataclasses import asdict
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from core.agents.projections import read_events
from core.auth.current_user import get_current_user
from core.auth.hidden_identities import UNCHECKED, call_results
from core.auth.permissions import (
    HIDE_SCOPE_KEY,
    KNOWN_SCOPE_KEY,
    covered,
    permission_gate,
)
from core.auth.tool_principal import Claims
from core.cases.assignee import OwnerNotCurrent
from core.cases.case_access import readable
from core.cases.case_brief import case_values
from core.deps import provide_approvals, provide_mcp_registry
from core.exceptions import NotFoundError
from core.findings.overview import alert_values
from core.integrations.mcp.registry import MCPRegistry
from core.response import capture, containment, containment_tests
from core.response.approval_decisions import (
    ActionNotFound,
    decide_reject,
    fix_decided,
    record_decision,
    rollout_decided,
)
from core.response.approval_service import (
    CONTAINMENT_TYPES,
    AlreadyDecided,
    ApprovalService,
    CarrierMismatch,
    ClosedAnswerRefused,
    FourEyesRefused,
    NotAFailedStep,
    NotEligible,
    NotOutside,
    NotUndoable,
    ReviewNotDue,
    StepAnswered,
    TestNotFailed,
    add_decision_answers,
    answer_outside,
    answer_review,
    deal_with_step,
    keep_failed_test,
    name_responsible,
    needs_you,
    proposal_case_ids,
    reopen_before,
    responsible_choices,
    screen_action,
    screen_actions,
    withdraw_review_answer,
)
from core.response.proposal_targets import check_until
from core.routing import Auth, RouterMeta
from core.run_ids import run_id_for
from core.storage.models import User
from core.storage.schemas.case_api import CaptureReading

router = APIRouter()

_DECIDE = [permission_gate("ai_decisions.approve")]
router.dependencies.append(permission_gate("ai_decisions.read"))

ROUTER_META = RouterMeta(
    # Versioned contract surface. The whole approvals router is external — every
    # route is a durable record or an act on it (list, get, approve, reject) —
    # so it moves wholesale rather than splitting. Routes carry the full
    # ``/approvals`` path, so the prefix is the version root, not ``/api/v1/approvals``.
    prefix="/api/v1",
    tags=["approvals"],
    auth=Auth.REQUIRED,
    legacy_prefixes=("/api",),
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class ApproveRequest(BaseModel):
    approved_by: Optional[str] = Field(
        default=None,
        description="Identity of the approving analyst. Defaults to 'analyst'.",
    )
    candidate: Optional[str] = Field(
        default=None,
        description=(
            "An isolation or account disable: the id of the stored candidate "
            "(parameters.containment.candidates) to act on. May be omitted when "
            "there is one."
        ),
    )
    record_only: bool = Field(
        default=False,
        description=(
            "False (the default) expects Vigil to carry the step out: a step with no "
            "carrier is refused with 409, as before. True records an acceptance only, "
            "for a step with no carrier: it is set to accepted, nothing runs, and "
            "four-eyes and holds do not apply. 409 naming the current carrier state "
            "when it does not match what was expected; the row stays pending."
        ),
    )
    reopen_reason: Optional[str] = Field(
        default=None,
        max_length=2000,
        description=(
            "A person in the console running a step again on a closed case: why. The "
            "case is reopened with it first. Left out, the call is as it was: it works "
            "on the closed case and is marked as coming after the close."
        ),
    )
    reopen_case_id: Optional[str] = Field(
        default=None,
        description=(
            "On an action whose every case is closed, a person's answer reopens one "
            "with the answer's own reason. Which one, when it is on several."
        ),
    )


class RejectRequest(BaseModel):
    reason: str = Field(..., description="Why the action is being rejected.")
    rejected_by: Optional[str] = Field(
        default=None,
        description="Identity of the rejecting analyst. Defaults to 'analyst'.",
    )


class UndoRequest(BaseModel):
    reason: Optional[str] = Field(
        default=None,
        max_length=2000,
        description=(
            "Why the containment is being undone. Later runs read it in an analyst note "
            "once the tool confirms the undo, on targets Vigil keeps notes on (not a "
            "network, or a tool block for every caller)."
        ),
    )
    reopen_reason: Optional[str] = Field(
        default=None,
        max_length=2000,
        description=(
            "A person in the console releasing on a closed case: why. The case is "
            "reopened with it first. Left out, the call is as it was: it works on the "
            "closed case and is marked as coming after the close."
        ),
    )
    reopen_case_id: Optional[str] = Field(
        default=None,
        description=(
            "On an action whose every case is closed, a person's answer reopens one "
            "with the answer's own reason. Which one, when it is on several."
        ),
    )


class DealtWithRequest(BaseModel):
    why: str = Field(
        min_length=1,
        max_length=2000,
        description="Why the step is dealt with. Required, and kept with who and when. "
        "On a closed case it is also the reopen's reason.",
    )
    reopen_case_id: Optional[str] = Field(
        default=None,
        description=(
            "On an action whose every case is closed, a person's answer reopens one "
            "with the answer's own reason. Which one, when it is on several."
        ),
    )


class StepAnswer(BaseModel):
    by: str
    at: str
    why: str


class DealtWithResponse(BaseModel):
    answer: StepAnswer
    recorded: bool = Field(
        description="False when another person answered first: answer is theirs, the one that stands."
    )


class OutsideAnswerRequest(BaseModel):
    answer: Literal["leave_released", "contain_again"] = Field(
        description=(
            "leave_released: the act stays no longer in force and the item ends; a reason "
            "is required. contain_again: proposes the act on the same target as a "
            "person's own ask, through the same gates as any proposal."
        )
    )
    why: str = Field(
        default="",
        max_length=2000,
        description="Kept with who and when. Required for leave_released, and for either "
        "answer on a closed case, where it is also the reopen's reason.",
    )
    reopen_case_id: Optional[str] = Field(
        default=None,
        description=(
            "On an action whose every case is closed, a person's answer reopens one "
            "with the answer's own reason. Which one, when it is on several."
        ),
    )


class OutsideAnswer(BaseModel):
    kind: Literal["left_released", "contain_again"]
    by: str
    at: str
    why: str
    action_id: Optional[str] = Field(
        default=None, description="contain_again: the proposal it made."
    )


class OutsideAnswerResponse(BaseModel):
    answer: OutsideAnswer
    recorded: bool = Field(
        description="False when another person answered first: answer is theirs, the one that stands."
    )


class ApprovalReview(BaseModel):
    """How the calls behind a pending request were reviewed, read with the approval."""

    state: Literal["held", "upheld", "none", "running", "unreadable"]
    asked: Optional[str] = Field(
        default=None,
        description="The word a held filer asked for.",
    )
    because: Optional[str] = Field(
        default=None,
        description="Why a held filer was held.",
    )
    contradicted: Optional[bool] = Field(
        default=None,
        description="True when the held reason begins with the review overturning the call.",
    )
    run_id: Optional[str] = Field(
        default=None,
        description="The upheld run that stands behind this request: the filer if it is upheld, otherwise one joining run.",
    )


class ApprovalAttempt(BaseModel):
    """What is known of a containment's attempts, computed at each read."""

    carried_by: Literal["vigil", "run", "nobody"] = Field(
        description=(
            "Who sends it: Vigil's backend, the run that asked (a run's checkpoint), "
            "or nobody (approved with no tool). Only vigil's can be interrupted."
        )
    )
    interrupted: bool = Field(
        description=(
            "An approved containment, not held, with no recorded outcome 15 minutes "
            "after it was set going: its call may never have been sent, or its answer "
            "never recorded. Its status stays approved."
        )
    )
    started: bool = Field(
        description=(
            "An attempt was marked running and no answer was recorded for it, so "
            "Vigil cannot tell whether it took effect. False: nothing was sent."
        )
    )
    set_going_at: Optional[str] = Field(
        default=None,
        description="The latest of its start, its release from a stop and its approval.",
    )
    unanswered_at: Optional[str] = Field(
        default=None, description="When the attempt with no recorded answer started."
    )
    unanswered_by: Optional[str] = None
    timed_out: bool = Field(
        default=False,
        description=(
            "The attempt with no recorded answer timed out: the tool did not answer "
            "within the act timeout, so it may have acted."
        ),
    )
    read_back: bool = Field(
        default=False,
        description=(
            "The tool can be asked whether the attempt with no recorded answer took "
            "effect, by the vendor ID it was sent with."
        ),
    )


class ApprovalInForce(BaseModel):
    """Whether an act holds now, derived at each read from the row's own result and
    last reading (#7012). Nothing is stored and no vendor is asked."""

    state: Literal["in_force", "no_longer_in_force", "cant_tell", "not_applicable"] = (
        Field(
            description=(
                "in_force: the tool confirmed it and nothing since says otherwise. "
                "no_longer_in_force: an undo the tool confirmed. cant_tell: Vigil has no "
                "reading that says (still running, no way to read it back, no recorded answer). "
                "not_applicable: nothing lasting, or the step was not carried out by Vigil."
            )
        )
    )
    words: str = Field(
        description="The answer in the words the console shows, with its time or reason."
    )
    at: Optional[str] = Field(
        default=None,
        description="in_force: when Vigil last confirmed it. no_longer_in_force: when it was undone.",
    )
    by: Optional[str] = Field(
        default=None, description="no_longer_in_force: who undid it, when recorded."
    )


class FindingsAfter(BaseModel):
    count: int = Field(
        description="Findings naming the address since it was carried out."
    )
    last_at: Optional[str] = Field(
        default=None, description="The newest one's time (UTC). Null when none."
    )


class ContainmentTest(BaseModel):
    """A carried-out contain_workload's test state while it has no result (#7677)."""

    state: Literal["due", "not_tested", "testing", "awaiting_result"] = Field(
        description="due: Vigil offers it on its hourly pass, or a person's Test "
        "again starts it when `held`; not_tested: no test can run (released, not in "
        "force, workload not listed, no emulator, no declared technique, the gaps "
        "workflow off); testing: a "
        "test is queued or working; awaiting_result: its run finished and Vigil "
        "settles the result once Findings have had 30 minutes to arrive."
    )
    reason: str = Field(description="Why, in words.")
    held: Optional[bool] = Field(
        default=None,
        description="On due: an unattended run would not make the emulator call "
        "(the reason says why), so it waits for a person's Test again.",
    )


class PendingActionResponse(BaseModel):
    """Frozen shape of an approval action.

    Value types are permissive where the underlying dataclass carries open JSON
    (evidence, parameters, execution_result); the key set is the promise.
    """

    action_id: Optional[str] = None
    action_type: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    target: Optional[Any] = None
    confidence: Optional[float] = Field(
        default=None,
        description=(
            "The step score's value (parameters.step_score.value) on a containment "
            "an investigation filed; null on a row without one."
        ),
    )
    reason: Optional[str] = None
    evidence: Optional[Any] = None
    created_at: Optional[str] = None
    created_by: Optional[str] = None
    requires_approval: Optional[bool] = None
    status: Optional[str] = None
    approved_at: Optional[str] = None
    approved_by: Optional[str] = None
    executed_at: Optional[str] = None
    execution_result: Optional[Any] = None
    rejection_reason: Optional[str] = None
    parameters: Optional[Any] = None
    workflow_run_id: Optional[str] = None
    workflow_phase_id: Optional[str] = None
    reversibility: Optional[str] = None
    idempotency_key: Optional[str] = None
    restricted: bool = Field(
        default=False,
        description="An action on a restricted case the caller can't read: only its id, state and times are shown.",
    )
    held: bool = Field(
        default=False,
        description="An approved action a stop is holding: releasing the hold runs it.",
    )
    waiting: Optional[str] = Field(
        default=None,
        description="Why a pending action waits: no reader of its restricted case can approve it.",
    )
    disposition: Optional[
        Literal["proposed", "accepted", "rejected", "not_taken", "ended"]
    ] = Field(
        default=None,
        description=(
            "What became of the step, read from status and who ended it: proposed "
            "(pending); accepted (approved, executed, failed or accepted: an accepted "
            "status was recorded and nothing ran); rejected (a person or an agent's "
            "reject tool decided it); not_taken (left unanswered at a close or "
            "expiry); ended (a run withdrew it or the reason is not stored: read "
            "rejection_reason)."
        ),
    )
    can_carry_out: Optional[bool] = Field(
        default=None,
        description="Whether Vigil can carry the step out: a carrier is bound for it, or its run or rollout acts on the answer.",
    )
    attempt: Optional[ApprovalAttempt] = Field(
        default=None,
        description=(
            "A containment Vigil sends to a tool: whether it is interrupted, and "
            "whether an attempt has no recorded answer. Null for anything else."
        ),
    )
    in_force: Optional[ApprovalInForce] = Field(
        default=None,
        description="Whether the act holds now. Absent on a restricted placeholder.",
    )
    permitted_by: Optional[str] = Field(
        default=None,
        description=(
            "What permitted the act: a person's acceptance, or the autonomy level and "
            "limits read when a run no person started released it. 'not recorded' on an "
            "older row; null before it is accepted, and on a restricted placeholder."
        ),
    )
    review: Optional[ApprovalReview] = Field(
        default=None,
        description=(
            "How the calls behind this request were reviewed: held, upheld, none, "
            "running, or unreadable. Absent on a restricted placeholder."
        ),
    )
    responsible: Optional[str] = Field(
        default=None,
        description="Who answers for it, shown even when they no longer qualify. Null when nobody is named, and on a restricted placeholder.",
    )
    responsible_state: Optional[Literal["current", "inactive", "lost_access"]] = Field(
        default=None,
        description="Whether `responsible` still qualifies: inactive (disabled, deleted or a service account) or lost_access (no approve permission or case read access).",
    )
    can_change_responsible: bool = Field(
        default=False,
        description="Whether someone may be named to answer for it: carried out, not an undo, no end time, in force or can't tell. The rule `POST /approvals/{action_id}/responsible` applies; the caller's permission is separate.",
    )
    reopen_cases: Optional[List[str]] = Field(
        default=None,
        description="When every case it is on is closed and `can_change_responsible`: the cases a change reopens one of (`reopen_case_id` picks, when there are several). Null otherwise.",
    )
    after: Optional[FindingsAfter] = Field(
        default=None,
        description=(
            "On a case's read (`case_id`), for a carried-out block_ip or mark_ip: the "
            "findings, from anywhere, naming its address with a time after it was "
            "carried out. States no cause. Null on other rows and other reads."
        ),
    )
    capture: Optional[CaptureReading] = Field(
        default=None,
        description=(
            "On a case's read (`case_id`), for an isolate_host with a capture key: "
            "its host capture's state and what it says. Null on other rows and reads."
        ),
    )
    test: Optional[ContainmentTest] = Field(
        default=None,
        description=(
            "On a case's read (`case_id`), for a carried-out contain_workload with no "
            "test result yet (`parameters.outcome`): its test state, worked out now. "
            "Null on other rows and reads."
        ),
    )


class ApprovalListResponse(BaseModel):
    count: int
    actions: List[PendingActionResponse] = Field(default_factory=list)


class ApprovalActionResult(BaseModel):
    action: PendingActionResponse
    resume_result: Optional[Dict[str, Any]] = None


class ReviewAnswerRequest(BaseModel):
    answer: Literal["keep", "end_time", "release"]
    review_at: str = Field(
        description="The review being answered: the item's `review_at`, as shown."
    )
    reason: str = Field(
        min_length=1,
        max_length=2000,
        description="Why. Required; on a closed case it is also the reopen's reason.",
    )
    reopen_case_id: Optional[str] = Field(
        default=None,
        description=(
            "On an action whose every case is closed, a person's answer reopens one "
            "with the answer's own reason. Which one, when it is on several."
        ),
    )
    date: Optional[str] = Field(
        default=None,
        description=(
            "keep: the new review date, not before now (7 days is offered). "
            "end_time: when the containment ends, still ahead. Not used by release."
        ),
    )


class ReviewAnswer(BaseModel):
    who: Optional[str] = None
    at: str
    answer: Literal["keep", "end_time", "release"]
    reason: str
    replaced: str = Field(description="The review date this answer replaced.")
    set: Optional[str] = Field(
        default=None, description="The new review date, or the end time given."
    )


class ReviewAnswerResult(BaseModel):
    answered: bool = Field(
        description="False when the review was already answered: `answer` is the first one, and nothing changed."
    )
    answer: ReviewAnswer
    action: Optional[PendingActionResponse] = Field(
        default=None, description="A release: the undo row it ran."
    )


class TestKeepRequest(BaseModel):
    run_id: str = Field(
        description="The failed test being answered: the item's `run_id`, as shown."
    )
    reason: str = Field(
        min_length=1,
        max_length=2000,
        description="Why it stays in force. Required; on a closed case it is also the reopen's reason.",
    )
    reopen_case_id: Optional[str] = Field(
        default=None,
        description="On an action whose every case is closed: which one to reopen, when it is on several.",
    )


class TestKeepAnswer(BaseModel):
    who: Optional[str] = None
    at: str
    reason: str


class TestKeepResult(BaseModel):
    answered: bool = Field(
        description="False when the failed test was already answered: `answer` is the first one, and nothing changed."
    )
    answer: TestKeepAnswer


class ResponsiblePerson(BaseModel):
    username: str
    display_name: Optional[str] = None


class ResponsibleChoices(BaseModel):
    people: List[ResponsiblePerson] = Field(
        description="Who may answer for it (active, holds ai_decisions.approve, reads every case it is on); the caller first when they may."
    )


class ResponsibleRequest(BaseModel):
    username: Optional[str] = Field(
        default=None, description="Who answers for it. Defaults to the caller."
    )
    review_at: Optional[str] = Field(
        default=None,
        description="When it comes back for review, a future UTC time. Defaults to 7 days on.",
    )
    reopen_reason: Optional[str] = Field(
        default=None,
        max_length=2000,
        description=(
            "Required when every case the containment is on is closed: why. The case "
            "is reopened with it, in the same request, and it is kept with the "
            "responsible entry. Ignored on an open case. Left out on a closed case, "
            "the call is refused with 422 `reason_required`."
        ),
    )
    reopen_case_id: Optional[str] = Field(
        default=None,
        description=(
            "On an action whose every case is closed, a person's answer reopens one "
            "with the answer's own reason. Which one, when it is on several."
        ),
    )


class ResponsibleResult(BaseModel):
    who: str
    set_by: str
    at: str
    review_at: str
    action: PendingActionResponse


class NeedsYouHypothesis(BaseModel):
    hypothesis_id: str = ""
    statement: str
    provenance: str = ""


class NeedsYouJiraIssue(BaseModel):
    key: str
    status: Optional[str] = None
    last_read: Optional[str] = None
    resolution: Optional[str] = None
    resolver: Optional[str] = None
    resolved_at: Optional[str] = None
    unreadable_since: Optional[str] = Field(
        default=None, description="Set once the issue has been unreadable for a day."
    )
    kept_open: Optional[Dict[str, Any]] = None
    from_case_id: Optional[str] = Field(
        default=None,
        description="The case a ticket moved here by a merge was first on.",
    )
    merged_at: Optional[str] = Field(
        default=None, description="When a merge moved the ticket here."
    )


class NeedsYouJiraClose(BaseModel):
    category: Optional[str] = Field(
        default=None,
        description=(
            "The closure category, only when every issue is resolved and mapped "
            "and they agree; else null."
        ),
    )
    reason: Optional[str] = None
    note: Optional[str] = Field(
        default=None,
        description=(
            "Why nothing is prepared: an issue unresolved, unmapped, or disagreeing; "
            "or, beside a category in an older word (resolved, false_positive, "
            "unable_to_resolve), that the person picks the outcome."
        ),
    )


class NeedsYouJiraAgent(BaseModel):
    run_id: str
    at: str = Field(description="When the look ended (UTC).")
    disposition: str = Field(description="What the run concluded.")
    category: Optional[str] = Field(
        default=None,
        description="The category that disposition would close as; null when it closes nothing (malicious, suspicious, inconclusive).",
    )
    jira_category: Optional[str] = Field(
        default=None, description="The category Jira's resolutions map to, if one."
    )
    reason: Optional[str] = Field(
        default=None,
        description="Why the run left the case open, or its report's text; capped.",
    )


class NeedsYouJira(BaseModel):
    issues: List[NeedsYouJiraIssue]
    prepared: NeedsYouJiraClose
    unsettled: List[str] = Field(
        default_factory=list,
        description="What a close would leave: runs, response work, containment in force, unread alerts.",
    )
    look: Optional[str] = Field(
        default=None,
        description="Why no agent has looked at the resolution: automatic runs are off, a run was on the case, the case was looked at within the hour, a Parallel Run is on, Vigil could not check whether one is, or the queued look has not started.",
    )
    agent: Optional[NeedsYouJiraAgent] = Field(
        default=None,
        description="What the agent's look at this resolution concluded, when one began after it and ended with a disposition. When it concluded anything but Jira's category, prepared is empty.",
    )


class NeedsYouUnsettled(BaseModel):
    kind: Literal[
        "run",
        "step",
        "failed_step",
        "containment",
        "alerts",
        "keep_open",
        "alarm",
        "unchecked",
    ]
    reason: str
    run_id: Optional[str] = None
    run_ids: Optional[List[str]] = None
    action_id: Optional[str] = None
    step: Optional[str] = None
    run_again_id: Optional[str] = None
    run_again_via: Optional[str] = None
    status: Optional[str] = None
    finding_ids: Optional[List[str]] = None
    part: Optional[str] = None
    timed: Optional[bool] = Field(
        default=None, description="The containment has an end time."
    )


class NeedsYouReadyClose(BaseModel):
    category: str = Field(description="The closure category the agent's close records.")
    reason: Optional[str] = None


class NeedsYouReadyToClose(BaseModel):
    run_id: str = Field(description="The run whose close waits.")
    disposition: Optional[str] = Field(
        default=None, description="What the agent concluded; null when it stated none."
    )
    conclusion: str = Field(description="The agent's conclusion, in words.")
    summary: Optional[str] = None
    held_at: Optional[str] = None
    person: List[NeedsYouUnsettled] = Field(
        default_factory=list, description="What only a person can settle."
    )
    vigil: List[NeedsYouUnsettled] = Field(
        default_factory=list, description="What Vigil is still settling."
    )
    prepared: NeedsYouReadyClose
    steps: List["NeedsYouItem"] = Field(
        default_factory=list,
        description="The case's items about the held steps, answered here rather than listed on their own.",
    )
    can_keep_open: bool = Field(
        default=True, description="False in demo mode, which stores no answer."
    )


class NeedsYouContainmentReview(BaseModel):
    action_type: str
    target: Optional[str] = None
    undo_verb: str = Field(description="Release, Enable, Unblock or Restore.")
    review_at: str = Field(
        description="When the review fell due; sent back to answer it."
    )
    carried_out_at: Optional[str] = None
    in_force: str = Field(
        description="Whether it holds now, as the case page words it."
    )
    approver: str = Field(
        description="What permitted it, else who accepted it, else 'not recorded'."
    )
    owner: Optional[str] = Field(
        default=None, description="The case's current owner, as plain text."
    )
    responsible: Optional[str] = Field(
        default=None,
        description="Who answers for it, shown even when they no longer qualify.",
    )
    responsible_state: Optional[Literal["current", "inactive", "lost_access"]] = Field(
        default=None,
        description="Whether `responsible` still qualifies: inactive (disabled, deleted or a service account) or lost_access (no approve permission or case read access).",
    )
    can_change_responsible: bool = Field(
        default=False,
        description="Whether someone may be named to answer for it: false for a timed act a close left for a person.",
    )
    case_closed: bool = Field(
        description="Every case it is on is closed: an answer reopens one first, with its reason."
    )
    can_answer: bool = Field(
        default=False,
        description="The caller may answer it now: they hold the approve permission and demo mode is off.",
    )


class NeedsYouContainmentTest(BaseModel):
    target: Optional[str] = None
    workload: Optional[str] = None
    policy: Optional[str] = None
    run_id: Optional[str] = Field(
        default=None, description="The failed test's run; sent back to Keep it."
    )
    at: Optional[str] = Field(default=None, description="When the result was written.")
    reason: Optional[str] = None
    undo_verb: str = Field(description="Release.")
    in_force: str = Field(
        description="Whether it holds now, as the case page words it."
    )
    case_closed: bool = Field(
        description="Every case it is on is closed: Keep reopens one first, with its reason."
    )
    can_answer: bool = Field(
        default=False,
        description="The caller may Keep or Release it: the approve permission, demo mode off. Test again takes ai_chat.use.",
    )


class NeedsYouItem(BaseModel):
    kind: Literal[
        "approval",
        "checkpoint",
        "recommendation",
        "parked",
        "blocked",
        "open_case",
        "containment_review",
        "containment_test_failed",
        "failed_step",
        "released_outside",
    ] = Field(
        description=(
            "recommendation: a pending action nothing in Vigil executes, answered by "
            "acting in your own tools and closing its case. "
            "parked: a hunt stopped at a limit, answered with Keep going on its case; "
            "its source_id is the run id. "
            "blocked: a run whose last call was refused (autonomy, Stop, a hold, a role), "
            "waiting on a person to lift it; answered with Stop on its case, not Keep going. "
            "Its source_id is the run id. "
            "open_case: a case that waits on a person, answered by opening it, or a "
            "demo-mode case that is not closed. Its source_id is the case id "
            "(a ready_to_close one's is the waiting run's id). "
            "It offers no approve or reject. "
            "containment_review: a containment carried out with no end time, due for "
            "review; its source_id is the action id. Answered with "
            "POST /approvals/{action_id}/review: can_approve says whether the caller may. "
            "containment_test_failed: a carried-out contain_workload whose test failed, "
            "until a person answers it or a later test holds; its source_id is the "
            "action. Answered with Test again "
            "(POST /api/autonomy/emulation/test-containment/{source_id}), Release "
            "(POST /approvals/{source_id}/undo) or Keep "
            "(POST /approvals/{source_id}/test-keep). "
            "failed_step: a containment or drafted fix that failed, a release owed for "
            "an hour, or an act the tool never confirmed for a day; its source_id is "
            "the action. Answered with Run again (run_again_id) or Mark dealt with "
            "(POST /approvals/{source_id}/dealt-with). "
            "released_outside: a confirmed containment the tool shows released that Vigil "
            "did not release, or that the tool no longer has by its own ID; its source_id "
            "is the act. Answered with Leave it released or Contain it again "
            "(POST /approvals/{source_id}/released-outside)."
        )
    )
    source_id: str
    title: str
    reason: str
    created_at: str = Field(
        description="'' when nothing recorded when it started waiting."
    )
    reversibility: Literal["reversible", "irreversible"]
    case_id: Optional[str] = Field(
        default=None, description="The first of case_ids: the case that asked."
    )
    case_title: Optional[str] = Field(
        default=None,
        description="The title of case_id, when readable. Absent on caseless items and restricted placeholders.",
    )
    case_ids: List[str] = Field(
        default_factory=list,
        description="Every case this item is on. A proposal several cases made is one item listing them all.",
    )
    finding_id: Optional[str] = Field(
        default=None,
        description="The first stored alert the approval's evidence names, so an item with no case can open it.",
    )
    run_id: Optional[str] = None
    checkpoint_id: Optional[str] = Field(
        default=None,
        description="The run's own checkpoint this item answers, so a page reading the run can tell it was answered.",
    )
    checkpoint_class: Optional[str] = None
    interrupted: bool = Field(
        default=False,
        description="open_case: the emergency Stop interrupted the case's run, and it waits to be started again.",
    )
    investigation_id: Optional[str] = Field(
        default=None,
        description="An interrupted open_case's investigation, which POST /api/orchestrator/investigations/{id}/wake runs again.",
    )
    hypotheses: List[NeedsYouHypothesis] = Field(
        default_factory=list,
        description="A hypothesis approval's explanations, each with where it came from; base_rate is the benign one to beat.",
    )
    tool: Optional[str] = Field(
        default=None, description="The gated tool call this approval releases."
    )
    args: Optional[str] = Field(
        default=None,
        description="That call's arguments, verbatim: approving releases exactly these.",
    )
    containment: Optional[Dict[str, Any]] = Field(
        default=None,
        description=(
            "An isolation or account disable: the vendor IDs its target resolved "
            "to (candidates), or which tool is missing (missing)."
        ),
    )
    step_score: Optional[Dict[str, Any]] = Field(
        default=None,
        description=(
            "A containment an investigation filed: its step score's value, band "
            "('none' when no factor is in force, 'unknown' when value is null), "
            "lowest factor, the line on what would raise it, and the factors."
        ),
    )
    target_named: Optional[Dict[str, Any]] = Field(
        default=None,
        description=(
            "A containment: whether Vigil found its target named in its case's "
            "telemetry findings (result: named, not_named, unknown or "
            "not_applicable, with a reason), and the counts read. Holds nothing."
        ),
    )
    group: Optional[
        Literal[
            "alarm",
            "not_settled",
            "held_dismissal",
            "challenge",
            "jira_resolution",
            "ready_to_close",
        ]
    ] = Field(
        default=None,
        description=(
            "Which wait an open_case is: an alarm, a run that did not settle, a "
            "held dismissal, an agent's open challenge to a person's conclusion, "
            "a Jira issue of the case resolved, or an agent's close waiting on a "
            "person (ready_to_close). Absent on an ask, a demo case and a "
            "restricted placeholder."
        ),
    )
    jira: Optional[NeedsYouJira] = Field(
        default=None,
        description=(
            "A jira_resolution open_case: each Jira issue of the case, the close "
            "its resolutions prepare, and what is unsettled on the case."
        ),
    )
    ready_to_close: Optional[NeedsYouReadyToClose] = Field(
        default=None,
        description=(
            "A ready_to_close open_case: the agent's waiting close, what only a person "
            "can settle and what Vigil still is. Close posts prepared when person is "
            "empty; Keep open is POST /cases/{case_id}/close/keep-open."
        ),
    )
    containment_review: Optional[NeedsYouContainmentReview] = Field(
        default=None,
        description="A containment_review: what is in force, who permitted it, and who owns the case.",
    )
    containment_test: Optional[NeedsYouContainmentTest] = Field(
        default=None,
        description="A containment_test_failed: the workload, policy and failed run.",
    )
    restricted: bool = Field(
        default=False,
        description="An item on a restricted case the caller can't read: no case, run or content.",
    )
    waiting: Optional[str] = Field(
        default=None,
        description="Why it waits: no reader of its restricted case can approve it.",
    )
    disposition: Optional[str] = Field(
        default=None,
        description="An approval or checkpoint: always proposed here. None for parked and open_case.",
    )
    can_carry_out: Optional[bool] = Field(
        default=None,
        description="An approval or checkpoint: whether Vigil can carry the step out. False is a recommendation: Accept records it as accepted, not carried out.",
    )
    review: Optional[ApprovalReview] = Field(
        default=None,
        description=(
            "An approval or checkpoint: how the calls behind it were reviewed. "
            "Absent on parked, open_case, and a restricted placeholder."
        ),
    )

    step: Optional[
        Literal["failed", "owed", "unconfirmed", "interrupted", "released", "gone"]
    ] = Field(
        default=None,
        description="failed_step: what went wrong: it failed; its release is owed; the tool never confirmed it; or it was set going and never answered. released_outside: the tool shows it released, or no longer has it by its ID (gone: Vigil can't tell whether it was released).",
    )
    proposed_again_id: Optional[str] = Field(
        default=None,
        description="released_outside: a person's proposal to contain it again that still waits; Contain it again is not offered while it does.",
    )
    run_again_id: Optional[str] = Field(
        default=None,
        description="failed_step: the action Run again acts on, None for an unconfirmed act, which only a person's answer or the tool's confirmation ends.",
    )
    run_again_via: Optional[Literal["approve", "undo"]] = Field(
        default=None,
        description="failed_step: Run again is POST /approvals/{run_again_id}/approve or /undo.",
    )
    closed_case: bool = Field(
        default=False,
        description="failed_step or released_outside: every case it is on is closed: an answer reopens one first, with the answer's reason.",
    )
    can_decide: Optional[bool] = Field(
        default=None,
        description="failed_step or released_outside: whether the caller may Run again, Mark dealt with, Leave it released or Contain it again (the decide permission, a person).",
    )
    can_approve: Optional[bool] = Field(
        default=None,
        description="A proposal: whether the caller may approve (or accept) it now. False under four-eyes for who proposed it, or without the permission.",
    )
    can_reject: Optional[bool] = Field(
        default=None,
        description="A proposal: whether the caller may reject it.",
    )
    blocked: Optional[Literal["permission", "four_eyes"]] = Field(
        default=None,
        description="Why can_approve is false: the caller lacks the permission to decide, or four-eyes refuses the proposer. None when nothing blocks.",
    )


NeedsYouReadyToClose.model_rebuild()


class ContainmentCase(BaseModel):
    case_id: str
    title: Optional[str] = None
    closed: bool = False
    deleted: bool = Field(default=False, description="The case no longer exists.")


class ContainmentRow(BaseModel):
    action_id: str
    kind: str
    target: Optional[str] = None
    cases: List[ContainmentCase] = Field(
        description="Empty when the act has no case link."
    )
    executed_at: Optional[str] = None
    permitted_by: Optional[str] = Field(
        default=None, description="What permitted it; ``not recorded`` where absent."
    )
    state: str = Field(description="``standing_of``'s state: in_force, cant_tell, ...")
    words: str = Field(
        description="``standing_of``'s words, as the case page shows them."
    )
    confirmed_at: Optional[str] = Field(
        default=None, description="``in_force.at``: when Vigil last confirmed it."
    )
    until: Optional[str] = Field(default=None, description="``parameters.until``.")
    review_at: Optional[str] = Field(
        default=None,
        description="``parameters.review_at``; none with an end time, unless a close left it for a person.",
    )
    review_due: bool = Field(
        description="``approval_service.review_due``: Needs you's test, the same one."
    )
    review_answered: bool = Field(
        description="The current review (``review_at``) has an answer."
    )
    review_answer: Optional[ReviewAnswer] = Field(
        default=None,
        description="The latest entry of ``parameters.review_answers``: a keep moved ``review_at`` on, so the current review reads unanswered.",
    )
    run_by: Optional[str] = Field(
        default=None,
        description="``execution_result.run_by``, as a case page shows it.",
    )
    by: Literal["alone", "person", "local_account", "unrecorded"] = Field(
        description="alone: the ceiling or a run's direct call. local_account: dev mode's account (a person)."
    )
    responsible: Optional[str] = Field(
        default=None,
        description="Who answers for it, shown even when they no longer qualify. Null when nobody is named, and on a restricted placeholder.",
    )
    responsible_state: Optional[Literal["current", "inactive", "lost_access"]] = Field(
        default=None,
        description="Whether `responsible` still qualifies: inactive (disabled, deleted or a service account) or lost_access (no approve permission or case read access).",
    )
    can_change_responsible: bool = Field(
        default=False,
        description="Whether someone may be named to answer for it: carried out, not an undo, no end time, in force or can't tell. The rule `POST /approvals/{action_id}/responsible` applies; the caller's permission is separate.",
    )


class ContainmentListResponse(BaseModel):
    rows: List[ContainmentRow]
    total: int
    limit: int
    offset: int
    has_more: bool
    left_out: int = Field(
        description="Rows left out because the caller may not read their case."
    )
    counts: Dict[str, int] = Field(
        description="in_force: in_force, cant_tell, and due (overlapping them, not added to total). alone: alone, person and unrecorded."
    )
    since: Optional[datetime] = None
    until: Optional[datetime] = None


class NeedsYouResponse(BaseModel):
    count: int
    items: List[NeedsYouItem] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


def _person(user: User) -> Claims:
    """The signed-in person, as a containment's call runs."""
    principal_id = getattr(user, "principal_id", None) or getattr(user, "user_id", None)
    return Claims(
        username=user.username,
        person_id=principal_id and str(principal_id),
        agent_id=None,
        run_id=None,
        origin="person",
    )


async def _know_approvals(request: Request, rows: List[Dict[str, Any]]) -> None:
    """A hidden reader's titles, targets and parameters name hosts with no field
    beside them: the values are those of each row's run ledger, its cases and its
    alerts, read once per distinct one. A failed read is never sent raw."""
    if not request.scope.get(HIDE_SCOPE_KEY):
        return
    runs, cases, alerts = set(), set(), set()
    for row in rows:
        params = (
            row.get("parameters") if isinstance(row.get("parameters"), dict) else {}
        )
        close = (
            row.get("ready_to_close")
            if isinstance(row.get("ready_to_close"), dict)
            else {}
        )
        runs.update(
            r
            for r in (
                row.get("run_id"),
                row.get("workflow_run_id"),
                params.get("run_id"),
                close.get("run_id"),
            )
            if isinstance(r, str) and r
        )
        if isinstance(params.get("investigation_id"), str):
            runs.add(run_id_for(params["investigation_id"]))
        cases.update(row.get("case_ids") or [])
        cases.update(proposal_case_ids(params))
        cases.update(c for c in (row.get("case_id"),) if c)
        alerts.update(
            row.get("evidence") if isinstance(row.get("evidence"), list) else []
        )
        alerts.add(row.get("finding_id"))
    try:
        known: List[Any] = []
        for events in await asyncio.gather(*(read_events(r) for r in runs)):
            known += call_results(events)
        for case_id in cases:
            if await asyncio.to_thread(readable, case_id):
                known += await case_values(case_id)
        known += await asyncio.to_thread(
            alert_values, [a for a in alerts if isinstance(a, str)]
        )
    except Exception as exc:  # noqa: BLE001 - unchecked is never sent raw
        logger.error("approval known values unread: %s", exc)
        raise HTTPException(status_code=500, detail=UNCHECKED) from None
    request.scope[KNOWN_SCOPE_KEY] = known


@router.get("/approvals", response_model=ApprovalListResponse)
@covered(hides=True)
async def list_approvals(
    request: Request,
    status: Optional[str] = Query(
        default=None,
        description=(
            "Filter by stored status: pending | approved | rejected | executed | "
            "failed | accepted | not_taken. accepted is a recorded acceptance "
            "nothing ran; not_taken was left unanswered at a close. Each row's "
            "disposition reads them together with legacy rejected rows."
        ),
    ),
    workflow_run_id: Optional[str] = Query(
        default=None,
        description="Restrict to approvals linked to this workflow run.",
    ),
    case_id: Optional[str] = Query(
        default=None,
        description=(
            "Only actions on this case that the caller may see, newest first, "
            "however old; ``limit`` counts only those. Its pending containments "
            "are resolved and its requested ones read again first, for a "
            "bounded wait: a slow vendor's answer is recorded for a later read."
        ),
    ),
    limit: Optional[int] = Query(
        default=None,
        ge=1,
        le=500,
        description=(
            "At most this many, newest first. Default 100, or with ``case_id`` "
            "all of the case's."
        ),
    ),
    service: ApprovalService = Depends(provide_approvals),
    registry: MCPRegistry = Depends(provide_mcp_registry),
):
    """List approval actions, newest first."""
    from core.response.approval_service import ActionStatus

    status_enum: Optional[ActionStatus] = None
    if status:
        try:
            status_enum = ActionStatus(status)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid status: {status}")

    if case_id:
        # The case's own read: filters and visibility apply before any limit, and
        # a failed read raises. Its open containments are checked with the vendor
        # for at most a bounded wait, then the list is read again to show it.
        open_ = await asyncio.to_thread(
            service.list_on_case,
            case_id,
            [ActionStatus.PENDING, ActionStatus.EXECUTED],
        )
        await containment.refresh_case(case_id, open_, registry)
        actions = await asyncio.to_thread(
            service.list_on_case,
            case_id,
            [status_enum] if status_enum else None,
            workflow_run_id,
            limit,
        )
        # The findings naming each carried-out address act's address since.
        await asyncio.to_thread(service.attach_after, actions)
        await asyncio.to_thread(capture.attach, actions)
        await asyncio.to_thread(containment_tests.attach, actions, registry)
    else:
        listed = service.list_actions(
            status=status_enum,
            workflow_run_id=workflow_run_id,
            limit=limit or 100,
        )
        actions = screen_actions(listed)
    rows = [asdict(a) for a in actions]
    await _know_approvals(request, rows)
    return {"count": len(actions), "actions": rows}


@router.get("/approvals/pending")
async def list_pending_approvals(
    service: ApprovalService = Depends(provide_approvals),
) -> Dict[str, List[Dict[str, Any]]]:
    """Shortcut: only actions with ``status=pending`` and
    ``requires_approval=True``. Used by the AI Decisions approvals tab."""
    actions = screen_actions(service.list_pending_approvals())
    return {"actions": [asdict(a) for a in actions]}


@router.get("/approvals/needs-you", response_model=NeedsYouResponse)
@covered(hides=True)
async def list_needs_you(
    request: Request,
    case_id: Optional[str] = Query(
        default=None,
        description="Only items whose resolved case id is this one.",
    ),
    registry: MCPRegistry = Depends(provide_mcp_registry),
    current_user: User = Depends(get_current_user),
):
    """Pending approvals and checkpoints that need a person, oldest first.

    Declared before ``/approvals/{action_id}`` so the literal path is not
    read as an action id. Uncapped: the decisions list stops at 500.
    Containments are resolved, and requested ones read again, first. Each
    proposal says whether the caller may approve and reject it.
    """
    await containment.refresh_open(await containment.live_registry(registry))
    found = needs_you(case_id)
    # The steps a Ready to close item answers inside it are decided as any other.
    nested = [
        step
        for item in found["items"]
        for step in (item.get("ready_to_close") or {}).get("steps") or []
    ]
    add_decision_answers(
        found["items"] + nested,
        current_user.user_id,
        getattr(current_user, "principal_id", None) or current_user.user_id,
    )
    await _know_approvals(request, found["items"] + nested)
    return found


# Versioned, not frozen: the contract snapshot skips x-vigil-beta.
@router.get(
    "/approvals/containments",
    response_model=ContainmentListResponse,
    openapi_extra={"x-vigil-beta": True},
)
@covered(hides=True)
async def list_containments(
    request: Request,
    which: Literal["in_force", "alone"] = Query(
        default="in_force",
        alias="list",
        description=(
            "in_force: containment in force across cases, closed cases included, "
            "with no period. alone: containment carried out in the period."
        ),
    ),
    state: Literal["in_force", "cant_tell", "due"] = Query(
        default="in_force",
        description="in_force list: those Vigil last confirmed, those it can't tell, or those due for review and unanswered (either of the first two).",
    ),
    who: Literal["alone", "person", "unrecorded"] = Query(
        default="alone",
        description="alone list: Vigil alone (the ceiling or a run's direct call), a person ran it (dev mode's local account included), or the row does not say.",
    ),
    period: Optional[Literal["24h", "7d", "30d"]] = Query(
        default=None, description="alone list: back from now, default 7 days."
    ),
    since: Optional[date] = None,
    until: Optional[date] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    """One row per containment, from the approval rows' own readings (#7184).

    Whether an act holds is ``standing_of``'s answer; nothing is asked of a vendor.
    The ``alone`` list goes by ``executed_at`` in ``period`` or ``since``..``until``
    (UTC dates). Restricted cases' rows are left out and counted in ``left_out``.
    A database failure is an error, never an empty list. No figure by person.
    """
    from core.cases.disagreements import period_bounds
    from core.response.containment_list import listing

    def day(value: Optional[date]) -> Optional[datetime]:
        return value and datetime(
            value.year, value.month, value.day, tzinfo=timezone.utc
        )

    start = end = None
    if which == "alone":
        start, end = period_bounds(period, day(since), day(until))
    found = await asyncio.to_thread(
        listing,
        which,
        state=state,
        who=who,
        start=start,
        end=end,
        limit=limit,
        offset=offset,
    )
    await _know_approvals(
        request,
        [
            {"parameters": {"case_ids": [c["case_id"] for c in r["cases"]]}}
            for r in found["rows"]
        ],
    )
    return found


@router.post(
    "/approvals/{action_id}/dealt-with",
    dependencies=_DECIDE,
    response_model=DealtWithResponse,
    responses={
        403: {
            "description": "Not a person in the console: an agent or MCP client cannot answer."
        },
        409: {"description": "Not a step waiting on a person."},
        422: {"description": "No reason, or which closed case to reopen was not said."},
    },
)
async def mark_dealt_with(
    action_id: str,
    request: DealtWithRequest,
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
):
    """A person marks a failed step dealt with, with a reason (#7013).

    Appends who, when and why to the action's own answers and leaves its result as
    it was: a failed step still reads failed. The first answer stands: a second
    one is not recorded and returns the first, with ``recorded`` false. Only a
    person signed in to the console answers; an agent or MCP client reads the item.
    When every case it is on is closed, the answer reopens one (``reopen_case_id``
    when there are several) in the same request, through the one reopen path, with
    the same reason; a refused answer leaves the case closed (#7353).
    """
    from core.cases.agent_closure import closer_is_person

    if not closer_is_person():
        raise HTTPException(
            status_code=403,
            detail="Only a person signed in to the console marks a step dealt with",
        )
    why = request.why.strip()
    if not why:
        raise HTTPException(status_code=422, detail="Say why: an answer needs a reason")
    try:
        answer = await asyncio.to_thread(
            deal_with_step,
            action_id,
            current_user.username,
            why,
            request.reopen_case_id,
        )
    except StepAnswered as first:
        return {"answer": first.answer, "recorded": False}
    except ActionNotFound:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    except NotAFailedStep as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ClosedAnswerRefused as e:
        raise HTTPException(status_code=422, detail=str(e))
    except OwnerNotCurrent as e:
        raise HTTPException(status_code=409, detail=str(e))
    await _settle(await asyncio.to_thread(service.get_action, action_id))
    return {"answer": answer, "recorded": True}


@router.post(
    "/approvals/{action_id}/released-outside",
    dependencies=_DECIDE,
    response_model=OutsideAnswerResponse,
    responses={
        403: {
            "description": "Not a person in the console: an agent or MCP client cannot answer."
        },
        409: {
            "description": "Not a released-outside item waiting on a person, or a proposal to contain it again already waits."
        },
        422: {"description": "No reason, or which closed case to reopen was not said."},
    },
)
async def answer_released_outside(
    action_id: str,
    request: OutsideAnswerRequest,
    current_user: User = Depends(get_current_user),
):
    """A person answers a containment released outside Vigil (#7014).

    ``leave_released`` appends who, when and why to the action's own answers, ends the
    item and leaves the act no longer in force. ``contain_again`` proposes the same act
    on the same target as the person's own ask: it waits for approval like any
    proposal, and the item ends when the target is contained again. Only a person
    signed in to the console answers. On a closed case either answer needs a reason
    and reopens a case first (``reopen_case_id`` when its cases are several) with it,
    in the same request (#7353).
    """
    from core.cases.agent_closure import closer_is_person

    if not closer_is_person():
        raise HTTPException(
            status_code=403,
            detail="Only a person signed in to the console answers this",
        )
    why = request.why.strip()
    if request.answer == "leave_released" and not why:
        raise HTTPException(
            status_code=422, detail="Say why: leaving it released needs a reason"
        )
    kind = "left_released" if request.answer == "leave_released" else "contain_again"
    try:
        answer = await asyncio.to_thread(
            answer_outside,
            action_id,
            current_user.username,
            getattr(current_user, "principal_id", None) or current_user.user_id,
            kind,
            why,
            request.reopen_case_id,
        )
    except StepAnswered as first:
        return {"answer": first.answer, "recorded": False}
    except ActionNotFound:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    except NotOutside as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ClosedAnswerRefused as e:
        raise HTTPException(status_code=422, detail=str(e))
    except OwnerNotCurrent as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"answer": answer, "recorded": True}


@router.get("/approvals/{action_id}", response_model=PendingActionResponse)
@covered(hides=True)
async def get_approval(
    action_id: str,
    request: Request,
    service: ApprovalService = Depends(provide_approvals),
    registry: MCPRegistry = Depends(provide_mcp_registry),
):
    """Fetch a single approval action, resolving or re-reading a containment."""
    action = await containment.on_read(
        service.get_action(action_id), await containment.live_registry(registry)
    )
    action = screen_action(action)
    if action is None:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    row = asdict(action)
    await _know_approvals(request, [row])
    return row


@router.post(
    "/approvals/{action_id}/approve",
    dependencies=_DECIDE,
    response_model=ApprovalActionResult,
)
async def approve_action(
    action_id: str,
    request: ApproveRequest,
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
    registry: MCPRegistry = Depends(provide_mcp_registry),
):
    """Approve a pending action.

    If the action is linked to a paused workflow run, the run resumes
    automatically and the resume result is included in the response. An
    isolation or account disable names a resolved candidate (``candidate``);
    its call runs at once, as the approver, and the action returned says what
    the vendor answered. A failed one may be approved again.

    A step Vigil cannot carry out (``can_carry_out`` false) is refused with 409
    unless ``record_only`` is set, which records it as accepted: nothing runs.
    """
    from core.workflows.run_resume import resume_run

    action = service.get_action(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")

    # The body field is kept for the frozen contract; the record names the session user.
    approved_by = current_user.username
    principal_id = getattr(current_user, "principal_id", None) or getattr(
        current_user, "user_id", None
    )
    if (action.parameters or {}).get("undoes"):
        # A lift is run again with Release or Enable, which re-checks the original.
        raise HTTPException(
            status_code=409,
            detail=f"{action_id} undoes {action.parameters['undoes']}: use its undo",
        )
    call = None
    # Pending, failed, or approved with a run claim that outlived its process.
    # Resolved first even to record: the carrier state is read after it.
    if action.action_type in CONTAINMENT_TYPES and action.status in (
        "pending",
        "failed",
        "approved",
    ):
        if screen_action(action).restricted:
            raise HTTPException(
                status_code=404, detail=f"Approval not found: {action_id}"
            )
        registry = await containment.live_registry(registry)
        action = await containment.resolve(action, registry)
        if not request.record_only:
            try:
                call = containment.choose(action, request.candidate)
            except containment.Unapprovable as e:
                raise HTTPException(status_code=409, detail=str(e))
    # A person in the console who gave a reason on a closed case: the approval
    # reopens it in its own transaction, so a refused one leaves it closed (#7353).
    from core.cases.agent_closure import closer_is_person

    reopen = (
        reopen_before(
            action_id, request.reopen_reason, approved_by, request.reopen_case_id
        )
        if request.reopen_reason is not None and closer_is_person()
        else None
    )
    # Checked again under the row lock: a carrier can be bound or lost between.
    try:
        updated = service.approve_action(
            action_id,
            approved_by=approved_by,
            approved_by_principal_id=principal_id,
            call=call,
            record_only=request.record_only,
            before=reopen,
        )
    except (ClosedAnswerRefused, NotAFailedStep) as e:
        raise HTTPException(status_code=422, detail=str(e))
    except OwnerNotCurrent as e:
        raise HTTPException(status_code=409, detail=str(e))
    except (AlreadyDecided, CarrierMismatch) as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ActionNotFound:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    except FourEyesRefused as e:
        raise HTTPException(status_code=403, detail=str(e))
    if updated is None:
        raise HTTPException(status_code=500, detail="Failed to approve action")
    record_decision(
        updated,
        approved_by,
        again=action.attempt if (action.attempt or {}).get("interrupted") else None,
    )
    await rollout_decided(updated, approved_by)
    updated = await fix_decided(updated, approved_by)
    if call is not None:
        updated = await containment.carry_out(updated, _person(current_user), registry)

    response: Dict[str, Any] = {
        "action": asdict(updated),
        "resume_result": None,
    }

    if updated.workflow_run_id:
        response["resume_result"] = await resume_run(
            updated.workflow_run_id, action_id, approved_by
        )

    return response


@router.post(
    "/approvals/{action_id}/undo",
    dependencies=_DECIDE,
    response_model=ApprovalActionResult,
)
async def undo_action(
    action_id: str,
    request: Optional[UndoRequest] = Body(default=None),
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
    registry: MCPRegistry = Depends(provide_mcp_registry),
):
    """Release an executed isolation, or enable an executed account disable.

    Inserts a row linked by ``parameters.undoes``, approved by the caller, that
    carries the vendor's undo tool on the same vendor ID, and runs it at once as
    the caller; a stop holds it. Four-eyes does not apply: no proposal is
    involved. The action returned is that row. The original records ``released``
    or ``enabled`` once the vendor reports it. 409 when the original is not
    executed and contained or disabled, or a lift of it is still open. An
    optional ``reason`` goes on the row, and into an analyst note on the target
    once the vendor confirms the undo, never before (#6884); a refused, failed,
    held or unconfirmed undo writes none. The undo holds that act there for runs
    no person started, from the decision (#5273).
    """
    action = service.get_action(action_id)
    if action is None or screen_action(action).restricted:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    # A person in the console who gave a reason on a closed case: the release
    # reopens it in its own transaction, so a refused release leaves it closed (#7353).
    from core.cases.agent_closure import closer_is_person

    again = (
        reopen_before(
            action_id,
            request.reopen_reason,
            current_user.username,
            request.reopen_case_id,
        )
        if request is not None
        and request.reopen_reason is not None
        and closer_is_person()
        else None
    )
    try:
        undone = await containment.undo(
            action_id,
            _person(current_user),
            registry,
            request.reason if request else None,
            again,
        )
    except (ClosedAnswerRefused, NotAFailedStep) as e:
        raise HTTPException(status_code=422, detail=str(e))
    except OwnerNotCurrent as e:
        raise HTTPException(status_code=409, detail=str(e))
    except NotUndoable as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ActionNotFound:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    return {"action": asdict(undone), "resume_result": None}


@router.post(
    "/approvals/{action_id}/review",
    dependencies=_DECIDE,
    response_model=ReviewAnswerResult,
)
async def answer_containment_review(
    action_id: str,
    request: ReviewAnswerRequest,
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
    registry: MCPRegistry = Depends(provide_mcp_registry),
):
    """Answer a containment's review (#7015): keep it with a later review date, give
    it an end time (the existing end-time mechanism releases it when due), or release
    it through the undo path. A reason is required and kept, with who and when and the
    date it replaced, beside every earlier answer. The first answer to a review stands:
    a second returns it with ``answered`` false and changes nothing. 409 when the
    containment is not waiting on this review. On a closed case the answer reopens a case first (``reopen_case_id`` when its
    cases are several) with the same reason, in the same request (#7353)."""
    from core.cases.agent_closure import closer_is_person

    action = service.get_action(action_id)
    if action is None or screen_action(action).restricted:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    reason = request.reason.strip()
    if not reason:
        raise HTTPException(status_code=422, detail="A reason is required")
    now = datetime.now(timezone.utc)
    entry: Dict[str, Any] = {
        "who": current_user.username,
        "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "answer": request.answer,
        "reason": reason,
    }
    params: Dict[str, Any] = {}
    if request.answer == "keep":
        try:
            later = datetime.fromisoformat(
                str(request.date).strip().replace("Z", "+00:00")
            )
        except ValueError:
            raise HTTPException(status_code=422, detail="A new review date is required")
        later = later if later.tzinfo else later.replace(tzinfo=timezone.utc)
        if later < now:
            raise HTTPException(
                status_code=422, detail="The review date has already passed"
            )
        params["review_at"] = entry["set"] = later.astimezone(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    elif request.answer == "end_time":
        until, why = check_until(action.action_type, request.date)
        if why:
            raise HTTPException(status_code=422, detail=why)
        params["until"] = entry["set"] = until
    try:
        first = await asyncio.to_thread(
            answer_review,
            action_id,
            request.review_at,
            entry,
            params,
            request.reopen_case_id,
            # A release reopens in its own undo's transaction, below.
            request.answer != "release",
            closer_is_person(),
        )
    except ActionNotFound:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    except ReviewNotDue as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ClosedAnswerRefused as e:
        raise HTTPException(status_code=422, detail=str(e))
    except OwnerNotCurrent as e:
        raise HTTPException(status_code=409, detail=str(e))
    if first is not None:
        return {"answered": False, "answer": first}
    result: Dict[str, Any] = {
        "answered": True,
        "answer": {**entry, "replaced": request.review_at},
    }
    if request.answer == "release":
        try:
            undone = await containment.undo(
                action_id,
                _person(current_user),
                registry,
                reason,
                reopen_before(
                    action_id, reason, current_user.username, request.reopen_case_id
                ),
            )
        except (
            NotUndoable,
            ActionNotFound,
            OwnerNotCurrent,
            ClosedAnswerRefused,
            NotFoundError,
        ) as e:
            # Nothing was released or reopened: the review stays open for another answer.
            await asyncio.to_thread(
                withdraw_review_answer, action_id, request.review_at
            )
            raise HTTPException(status_code=409, detail=str(e))
        if undone.status == "failed":
            # The vendor refused it: still in force, so the review stays open.
            await asyncio.to_thread(
                withdraw_review_answer, action_id, request.review_at
            )
            said = (undone.execution_result or {}).get("error") or "the tool refused it"
            raise HTTPException(status_code=409, detail=f"The release failed: {said}")
        result["action"] = asdict(undone)
    await _settle(await asyncio.to_thread(service.get_action, action_id))
    return result


@router.post(
    "/approvals/{action_id}/test-keep",
    dependencies=_DECIDE,
    response_model=TestKeepResult,
)
async def keep_failed_containment_test(
    action_id: str,
    request: TestKeepRequest,
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
):
    """Keep a contain_workload whose test failed in force (#7678): the reason, who
    and when are written as ``answered`` inside its ``parameters.outcome``, and it
    leaves Needs you. The policy's hold on unattended enforcement stays until a
    later test holds or a person approves one. The first answer stands. 409 when
    the act is not waiting on that failed test. On a closed case it reopens a case
    first with the same reason."""
    from core.cases.agent_closure import closer_is_person

    action = service.get_action(action_id)
    if action is None or screen_action(action).restricted:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    reason = request.reason.strip()
    if not reason:
        raise HTTPException(status_code=422, detail="A reason is required")
    entry = {
        "who": current_user.username,
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reason": reason,
    }
    try:
        first = await asyncio.to_thread(
            keep_failed_test,
            action_id,
            request.run_id,
            entry,
            request.reopen_case_id,
            closer_is_person(),
        )
    except ActionNotFound:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    except TestNotFailed as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ClosedAnswerRefused as e:
        raise HTTPException(status_code=422, detail=str(e))
    if first is not None:
        return {"answered": False, "answer": first}
    return {"answered": True, "answer": entry}


@router.get(
    "/approvals/{action_id}/responsible",
    dependencies=_DECIDE,
    response_model=ResponsibleChoices,
)
async def list_responsible(
    action_id: str,
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
):
    """Who may answer for a containment (#7462, D13): active person accounts that
    hold ``ai_decisions.approve`` and read every case it is on, the caller first."""
    action = service.get_action(action_id)
    if action is None or screen_action(action).restricted:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    try:
        people = await asyncio.to_thread(responsible_choices, action_id)
    except ActionNotFound:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    people.sort(key=lambda u: u.username != current_user.username)
    return {
        "people": [
            {
                "username": u.username,
                "display_name": (u.full_name or "").strip() or None,
            }
            for u in people
        ]
    }


@router.post(
    "/approvals/{action_id}/responsible",
    dependencies=_DECIDE,
    response_model=ResponsibleResult,
    responses={
        403: {
            "description": "Not a person in the console: an agent or MCP client cannot name one."
        },
        409: {
            "description": "Not a carried-out containment in force with no end time, or the case owner is not a current account."
        },
        422: {
            "description": "The date is not ahead, that person may not answer for it, or every case it is on is closed and the reopen reason is missing (`reason_required`) or the case to reopen is not picked (`pick_case`, with `cases`)."
        },
    },
)
async def name_responsible_person(
    action_id: str,
    request: ResponsibleRequest = Body(default_factory=ResponsibleRequest),
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
):
    """Name who answers for a containment with no end time, and when it comes back
    for review (#7462): the caller and 7 days on by default. A close held only on it
    goes ahead. Someone other than the caller gets a bell notice. Only a person
    signed in to the console names one (D12). On a closed case it reopens one with
    ``reopen_reason`` in the same request (#7489)."""
    from core.cases.agent_closure import closer_is_person

    if not closer_is_person():
        raise HTTPException(
            status_code=403,
            detail="Only a person signed in to the console names who answers for this",
        )
    action = service.get_action(action_id)
    if action is None or screen_action(action).restricted:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    now = datetime.now(timezone.utc)
    later = now + timedelta(days=7)
    if request.review_at is not None:
        try:
            later = datetime.fromisoformat(
                str(request.review_at).strip().replace("Z", "+00:00")
            )
        except ValueError:
            raise HTTPException(status_code=422, detail="Not a review date")
        later = later if later.tzinfo else later.replace(tzinfo=timezone.utc)
        if later <= now:
            raise HTTPException(
                status_code=422, detail="The review date has already passed"
            )
    review_at = later.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    who = (request.username or "").strip() or current_user.username
    try:
        updated = await asyncio.to_thread(
            name_responsible,
            action_id,
            who,
            current_user.username,
            getattr(current_user, "principal_id", None) or current_user.user_id,
            review_at,
            request.reopen_reason,
            request.reopen_case_id,
        )
    except ActionNotFound:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    except (ReviewNotDue, OwnerNotCurrent) as e:
        raise HTTPException(status_code=409, detail=str(e))
    except NotEligible as e:
        raise HTTPException(status_code=422, detail=str(e))
    # ClosedAnswerRefused (422 with code and cases) and NotFoundError (404) go to
    # the API's error handler.
    await _settle(updated)
    return {
        **updated.parameters["responsible"],
        "review_at": review_at,
        "action": asdict(updated),
    }


@router.post(
    "/approvals/{action_id}/reject",
    dependencies=_DECIDE,
    response_model=ApprovalActionResult,
)
async def reject_action(
    action_id: str,
    request: RejectRequest,
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
):
    """Reject a pending action.

    If the action is linked to a paused workflow run, the run is
    cancelled with the supplied reason.
    """
    try:
        decided = await decide_reject(
            service,
            action_id,
            request.reason,
            current_user.username,
            getattr(current_user, "principal_id", None)
            or getattr(current_user, "user_id", None),
        )
    except AlreadyDecided as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ActionNotFound:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    if decided is None:
        raise HTTPException(status_code=500, detail="Failed to reject action")
    updated, resume_result = decided
    await _settle(updated)
    return {"action": asdict(updated), "resume_result": resume_result}


async def _settle(action: Any) -> None:
    """A waiting close may have stood on this step alone (#7152): its cases look
    again, in a fresh context so the close is not the caller's (close_channel)."""
    if action is None:
        return
    try:
        import contextvars

        from core.workflows.run_bridge_router import settle_on_receipt

        await asyncio.to_thread(contextvars.Context().run, settle_on_receipt, action)
    except Exception:  # noqa: BLE001 - the daemon's tick looks again
        logger.exception("waiting closes of %s not looked at again", action.action_id)
