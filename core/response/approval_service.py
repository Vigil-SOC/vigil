"""Approval service for managing pending autonomous actions.

Actions are persisted in the ``approval_actions`` table (#128). Prior
to that migration, pending actions lived in ``data/pending_actions.json``
— fine for the daemon's single-process loop but invisible to the API
and with no FK into workflow runs. The DB move gives us a queryable,
joinable surface that links workflow phase approvals back to the run
they paused.

Public API (``create_action``, ``approve_action``, ``reject_action``,
``release_action``, ``mark_executed``, ``mark_failed``, ``list_actions``,
``get_action``)
is intentionally preserved so ``daemon/orchestrator.py`` (and any
other existing callers) keep working.
"""

import logging
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from opentelemetry.metrics import Observation
from sqlalchemy import (
    String,
    and_,
    bindparam,
    func,
    literal,
    or_,
    select,
    text,
    union_all,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from core.cases import agent_closure, case_trail
from core.cases.case_status import CLOSED
from core.cases.closure import CLOSE_CHOICES
from core.exceptions import SOCError
from core.response.ceiling import (
    CEILING_KEY,
    CONTAINMENT_KINDS,
    IRREVERSIBLE,
    RESUMED,
    REVERSIBLE,
    STOPPED,
    environment_locks_act,
    locked_flags,
    target_named_stamp,
)
from core.response.config import (
    ResponseConfig,
    approval_requirement,
    decision_rule,
    split_decision_rule,
)
from core.response.proposal_targets import (
    DEFAULT_HOURS,
    DONE_STATE,
    UNDONE_STATE,
    undone,
    with_default_until,
)
from core.shared_facts import RUN_OUTCOMES
from core.storage import case_merges as merges
from core.storage.case_merges import naive as _naive
from core.storage.connection import get_db_manager
from core.storage.ip_address import normalize_ip
from core.storage.models import ApprovalAction as ApprovalActionRow
from core.storage.models import (
    Case,
    CaseClosureInfo,
    Finding,
    Investigation,
    User,
    WorkflowRun,
    case_findings,
)
from core.storage.schemas.base import _iso_utc
from core.storage.schemas.workflow import WorkflowRunSchema
from core.telemetry import get_meter
from core.time import utcnow
from core.workflows.run_cancel import EMERGENCY_STOP_MARK
from core.workflows.run_status import LIVE_RUN_STATUSES

logger = logging.getLogger(__name__)

_pending_gauge: Any = None

# Rollout acts on these once approved (rollout_approval).
ROLLOUT_ACTION_TYPES = frozenset({"promote_rule", "deploy_rule", "switch_off_rule"})
# A drafted cloud fix (#6587): Vigil opens its PR or ticket once approved, with no
# carrier (core/response/open_fix.py). Not containment: it has no done state.
OPEN_FIX = "open_fix"
# The tool a fix drafted before ``parameters.fix.tool`` was recorded read (#6714):
# Security Hub's, through Vigil's own tool.
FIX_TOOL_BEFORE = "read_failing_controls"
# Kinds the backend carries out on approval through a vendor's tool (#5059): each
# with state words, whether or not a carrier is bound for it (#5313). One with
# none bound is still resolved, and stays a proposal.
CONTAINMENT_TYPES = frozenset(DONE_STATE)
# execution_result.state while the call is out: claimed, so it runs once.
RUNNING = "running"
# execution_result.state of an act on practice data, recorded and not run (#7216).
PRACTICE = "practice"
PRACTICE_WORDS = "not carried out: practice data"
# A claim this old outlived its process: the row may be approved again.
_STALE_RUN = timedelta(minutes=15)
# Failed-step items (#7013): a release owed this long, and an act the tool never
# confirmed this long, come back to a person in Needs you.
RELEASE_OWED_AFTER = timedelta(hours=1)
UNCONFIRMED_AFTER = timedelta(hours=24)
# Keys the new code writes, so a row from before is never listed: execution_result
# ``failed_at`` and ``requested_at``; parameters ``watched_since`` (approved to be
# sent by Vigil), ``release_blocked_since`` (an end-time release first not done) and
# ``dealt_with`` (a person's answers, append-only).
WATCHED = "watched_since"
RELEASE_BLOCKED = "release_blocked_since"
DEALT_WITH = "dealt_with"
# Released outside Vigil (#7014): a person's answers (parameters, append-only), and what
# the checks write on the act's execution_result: ``released_outside`` ({at, back_at}),
# ``gone_since``, ``unreachable_since``/``unreachable_why`` and ``checked_at``.
# Found in place by a reading of an act with no answer (#7355): on its execution_result,
# ``found_in_place`` ({at}). Vigil can't tell whose call it was, so it never releases it.
FOUND_IN_PLACE = "found_in_place"
OUTSIDE_ANSWERS = "outside_answers"
LEFT_RELEASED = "left_released"
CONTAIN_AGAIN = "contain_again"


# Why a running mark has no answer, kept on the mark (``why``): the tool did not
# answer within the act timeout (#7169). Nothing else is written there.
TIMED_OUT = "timed_out"


def _stale_run(row: ApprovalActionRow) -> bool:
    result = row.execution_result if isinstance(row.execution_result, dict) else {}
    if result.get("state") != RUNNING:
        return False
    try:
        started = datetime.fromisoformat(result.get("started_at") or "")
    except ValueError:
        return True
    return utcnow() - started >= _STALE_RUN


def _at(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(value or "")
    except (TypeError, ValueError):
        return None


def unanswered_start(result: Any) -> Optional[Dict[str, Any]]:
    """The newest attempt Vigil marked running and never recorded an answer for:
    the running mark itself, else the one a later attempt carried forward."""
    result = result if isinstance(result, dict) else {}
    if result.get("state") == RUNNING:
        why = {"why": result["why"]} if result.get("why") else {}
        return {"started_at": result.get("started_at"), "by": result.get("by"), **why}
    earlier = result.get("unanswered")
    return earlier if isinstance(earlier, dict) else None


def _carried(old: Any, new: Dict[str, Any], action_type: str) -> Dict[str, Any]:
    """``new``, an answer to the claim now standing, as an act's next result, with
    the earlier unanswered start it carried kept until a later attempt is confirmed
    done: ``requested`` does not clear it. Merged, never replaced (#6977)."""
    old = old if isinstance(old, dict) else {}
    # A capture asked for after the act (#7656) outlives every later answer.
    if old.get("capture") and "capture" not in new:
        new = {**new, "capture": old["capture"]}
    earlier = old.get("unanswered")
    if not isinstance(earlier, dict) or new.get("state") == DONE_STATE.get(action_type):
        return new
    return {**new, "unanswered": earlier}


def is_act(row: Any) -> bool:
    """A containment Vigil's backend sends to a tool: not an undo, not a checkpoint."""
    params = row.parameters if isinstance(row.parameters, dict) else {}
    return (
        row.action_type in CONTAINMENT_TYPES
        and not params.get("undoes")
        and runs_here(params)
    )


def attempt_of(row: Any) -> Optional[Dict[str, Any]]:
    """What is known of an act's attempts, computed at each read from facts on the
    row; nothing marks an act interrupted and its status stays ``approved``.

    ``interrupted``: approved, not held, and 15 minutes past the latest of its
    start, its release from a stop and its approval, with no recorded outcome. A
    release does not restart the clock of an act with an unanswered start.
    ``started``: an attempt was marked running and has no recorded answer
    (``unanswered_at``, ``unanswered_by``); ``timed_out`` when its call got no
    answer within the act timeout. ``carried_by`` says who sends it: Vigil,
    the run that asked (a checkpoint), or nobody (no tool). None for what is no
    containment, an undo, or an act with nothing to say."""
    params = row.parameters if isinstance(row.parameters, dict) else {}
    if row.action_type not in CONTAINMENT_TYPES or params.get("undoes"):
        return None
    if not runs_here(params):
        if row.status != ActionStatus.APPROVED.value:
            return None
        return {
            "carried_by": "run" if params.get("checkpoint_id") else "nobody",
            "interrupted": False,
            "started": False,
        }
    result = row.execution_result if isinstance(row.execution_result, dict) else {}
    unanswered = unanswered_start(result)
    approved = row.status == ActionStatus.APPROVED.value
    if not approved and unanswered is None:
        return None
    reading: Dict[str, Any] = {
        "carried_by": "vigil",
        "interrupted": False,
        "started": unanswered is not None,
        "unanswered_at": unanswered.get("started_at") if unanswered else None,
        "unanswered_by": unanswered.get("by") if unanswered else None,
        "timed_out": (unanswered or {}).get("why") == TIMED_OUT,
        "set_going_at": None,
    }
    if approved:
        stamps = [
            _at(row.approved_at),
            _at(result.get("started_at")) if result.get("state") == RUNNING else None,
            None if unanswered else _at(params.get("released_at")),
        ]
        # An unreadable start reads as long ago, as ``_stale_run`` does.
        going = max((t for t in stamps if t), default=datetime.min)
        if result.get("state") == RUNNING and stamps[1] is None:
            going = datetime.min
        reading["set_going_at"] = _iso_utc(going) if going > datetime.min else None
        reading["interrupted"] = not row.held and utcnow() - going >= _STALE_RUN
    return reading


def read_ready(result: Any, reading: Optional[Dict[str, Any]]) -> bool:
    """Whether an act's unanswered start may be read from its tool (#7355): it timed
    out or is interrupted. A fresh running mark with no reason is a call that may
    still be out, and so is a new attempt that carried an earlier timeout forward."""
    if not reading or not reading["started"]:
        return False
    if isinstance(result, dict) and result.get("state") == RUNNING:
        return bool(result.get("why") or reading["interrupted"])
    return bool(reading["interrupted"] or reading["timed_out"])


def _interruption_note(row: Any, _now: datetime) -> str:
    """The trail's words for an interrupted act a person runs again."""
    reading = attempt_of(row) or {}
    if reading.get("started"):
        return (
            f"{row.title}: the attempt set going at {reading['unanswered_at']}"
            f" by {reading.get('unanswered_by') or 'unknown'}"
            f"{' timed out and' if reading.get('timed_out') else ''} has no recorded"
            " answer; Vigil cannot tell whether it took effect"
        )
    return (
        f"{row.title}: set going at {reading.get('set_going_at')}"
        f" (approved by {row.approved_by}) and never sent"
    )


def runs_here(params: Any) -> bool:
    """A row the backend runs once approved: it carries a tool and is no run's
    checkpoint, which its own run calls when it resumes."""
    params = params if isinstance(params, dict) else {}
    tool = params.get("tool")
    return isinstance(tool, str) and bool(tool) and not params.get("checkpoint_id")


# runs_here, as a query filter: what a stop holds (#5059).
def _runs_here_clause():
    params = ApprovalActionRow.parameters
    return (func.coalesce(params["tool"].astext, "") != "") & (
        func.coalesce(params["checkpoint_id"].astext, "") == ""
    )


class AlreadyDecided(Exception):
    """The row was not pending.

    Raised after the decision transaction commits. ``session_scope`` logs
    every exception as a database failure, and a second decision is not one.
    """

    def __init__(self, action_id: str, status: str):
        super().__init__(f"Action {action_id} is already {status}")


FOUR_EYES_REFUSAL = (
    "Four-eyes is on: someone other than who proposed this action, or the "
    "person its run acted for, must approve it"
)


class ActionNotFound(LookupError):
    """No such action, or one on a restricted case the caller can't read (#4359)."""


class NotHeld(Exception):
    """The row is not an approved action a stop is holding."""

    def __init__(self, action_id: str):
        super().__init__(f"Action {action_id} is not held")
        self.action_id = action_id


class NotUndoable(Exception):
    """The row is not an executed containment in its done state, or a lift of
    it is still open (#5060)."""


class OpenLift(NotUndoable):
    """A row undoing it is still open: not a release that cannot be done."""


def _open_lift(session, action_id: str) -> Optional[str]:
    """Why ``action_id`` can't be lifted again: a row undoing it is still open."""
    rows = session.execute(
        select(ApprovalActionRow)
        .where(ApprovalActionRow.parameters["undoes"].astext == action_id)
        .where(
            or_(
                ApprovalActionRow.status == ActionStatus.APPROVED.value,
                (ApprovalActionRow.status == ActionStatus.EXECUTED.value)
                & (ApprovalActionRow.execution_result["state"].astext == "requested"),
            )
        )
    ).scalars()
    # A claim that outlived its process does not hold the way back shut.
    open_id = next((r.action_id for r in rows if not _stale_run(r)), None)
    return f"{open_id} is already undoing {action_id}" if open_id else None


class CarrierMismatch(Exception):
    """The Accept expected a carrier state the step is not in (#6481).

    Raised after the check, under the row lock; the row stays pending. The
    message names the current state.
    """

    def __init__(self, action_id: str, state: str):
        super().__init__(state)
        self.action_id = action_id


def carrier_state(action: "PendingAction") -> str:
    """Whether Vigil can carry the step out, in words, from ``_kind_for_action``."""
    if action.can_carry_out:
        return "Vigil can carry this step out: a carrier is bound for it"
    params = action.parameters if isinstance(action.parameters, dict) else {}
    missing = (params.get("containment") or {}).get("missing")
    return "Vigil cannot carry this step out: no carrier is bound for it" + (
        f" ({missing})" if missing else ""
    )


class FourEyesRefused(Exception):
    """The approver proposed the action, or its run acted for them (#2932).

    Raised after the refusal's trail entry commits; the row stays pending.
    """

    def __init__(self, action_id: str):
        super().__init__(FOUR_EYES_REFUSAL)
        self.action_id = action_id


def register_pending_gauge(service: "ApprovalService") -> None:
    """Export the approval queue depth as an observable gauge, once per process.

    Not in ``__init__``: the service is constructed in many places and each
    registration would stack another callback onto the same instrument. The
    caller that owns the process-wide instance (API boot) calls this.
    """
    global _pending_gauge
    if _pending_gauge is not None:
        return

    def _observe(_options: Any) -> Iterable[Observation]:
        try:
            return [Observation(len(service.list_pending_approvals()))]
        except Exception as e:  # a DB outage drops the sample, not the process
            logger.debug("approvals.pending observation failed: %s", e)
            return []

    _pending_gauge = get_meter("vigil.response.approvals").create_observable_gauge(
        "vigil.approvals.pending",
        callbacks=[_observe],
        description="Actions awaiting approval",
        unit="1",
    )


class ActionType(Enum):
    """Types of actions that can be approved."""

    ISOLATE_HOST = "isolate_host"
    BLOCK_IP = "block_ip"
    BLOCK_DOMAIN = "block_domain"
    QUARANTINE_FILE = "quarantine_file"
    DISABLE_USER = "disable_user"
    REVOKE_SESSION = "revoke_session"  # end an account's sessions (#5234)
    BLOCK_AGENT = "block_agent"  # deny an agent at agentgateway (#5815)
    SLOW_AGENT = "slow_agent"  # slow an agent at agentgateway (#6359)
    BLOCK_TOOL = "block_tool"  # deny one MCP tool or server (#6229)
    REVOKE_GRANT = "revoke_grant"  # remove one grant an app identity holds (#6585)
    # Block requests to one listed application, as a WAF rule's expression (#7385).
    BLOCK_REQUEST = "block_request"
    # One Kubernetes workload enforced under one named sensor policy (#7554).
    CONTAIN_WORKLOAD = "contain_workload"
    # One address on the site's own list for quiet handling (#7597).
    MARK_IP = "mark_ip"
    EXECUTE_SPL_QUERY = "execute_spl_query"
    WORKFLOW_PHASE = "workflow_phase"  # #128 — phase with approval_required=True
    PROMOTE_RULE = "promote_rule"  # shadow -> live under Assist (#4068)
    DEPLOY_RULE = "deploy_rule"  # open a live rule's deploy PR under Assist (#4068)
    SWITCH_OFF_RULE = "switch_off_rule"  # a copy with no evidence, or covered (#6785)
    OPEN_FIX = "open_fix"  # a cloud fix's PR or ticket (#6587)
    WAF_BLOCK = "waf_block"  # Cloudflare WAF IP Access Rule
    GATEWAY_BLOCK = "gateway_block"  # Cloudflare Zero Trust Gateway DNS/HTTP rule
    ACCESS_REVOKE = "access_revoke"  # Cloudflare Zero Trust Access session revoke
    CUSTOM = "custom"


class ActionStatus(Enum):
    """Status of pending actions."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    FAILED = "failed"
    # A person recorded the step as accepted; nothing ran and nothing will.
    ACCEPTED = "accepted"
    # Still proposed when its case closed, or filed after that (#6482, #6509).
    NOT_TAKEN = "not_taken"


# The one reading of a row's outcome. ``ended`` is a legacy ``rejected`` row nobody
# rejected whose reason is unknown: read the stored reason beside it.
PROPOSED, ACCEPTED, REJECTED, NOT_TAKEN, ENDED = (
    "proposed",
    "accepted",
    "rejected",
    "not_taken",
    "ended",
)
_ENDED_BY_VIGIL = ("system", "agent")
_NOT_TAKEN_REASONS = ("settled:", "expired:")


def disposition_of(row: Any) -> str:
    """Proposed, accepted, rejected, not_taken, or ended, for a row or a
    ``PendingAction``. Stored history is read, not rewritten: a ``rejected`` row is
    Rejected only when a person or an agent's reject tool decided it; a close or the
    expiry sweep wrote ``system`` rows that are Not taken, and any other ``system``
    or ``agent`` row (a run withdrawing its asks) is ended, reason unknown."""
    status = row.status
    if status == ActionStatus.PENDING.value:
        return PROPOSED
    if status == ActionStatus.NOT_TAKEN.value:
        return NOT_TAKEN
    if status != ActionStatus.REJECTED.value:
        return ACCEPTED  # approved, executed, failed, accepted
    if row.approved_by not in _ENDED_BY_VIGIL:
        return REJECTED
    reason = (row.rejection_reason or "").lstrip()
    if row.approved_by == "system" and reason.startswith(_NOT_TAKEN_REASONS):
        return NOT_TAKEN
    return ENDED


def stored_reversibility(effect_class: Optional[str]) -> str:
    """``approval_actions.reversibility``, which the console's undo fuse reads.

    Two-valued: irreversible for an irreversible or unclassified tool.
    """
    return IRREVERSIBLE if effect_class in (IRREVERSIBLE, None) else REVERSIBLE


# Address acts whose case read carries the findings naming the address since (#7600).
AFTER_ACT_TYPES = frozenset({"block_ip", "mark_ip"})


@dataclass
class PendingAction:
    """Represents a pending action awaiting approval.

    Kept as a dataclass for API-stable serialisation; populated from
    ``ApprovalAction`` ORM rows by ``_row_to_pending``.
    """

    action_id: str
    action_type: str  # ActionType value
    title: str
    description: str
    target: str  # IP, hostname, username, etc.
    # The step score's value (#5278), None for a row without one. The stored
    # column held the proposer's claim and is no longer read.
    confidence: Optional[float]
    reason: str
    evidence: List[str]
    created_at: str
    created_by: str
    requires_approval: bool
    status: str  # ActionStatus value
    approved_at: Optional[str] = None
    approved_by: Optional[str] = None
    executed_at: Optional[str] = None
    execution_result: Optional[Dict] = None
    rejection_reason: Optional[str] = None
    parameters: Optional[Dict] = None
    # #128 — workflow phase approvals link back here.
    workflow_run_id: Optional[str] = None
    workflow_phase_id: Optional[str] = None
    # "reversible" or "irreversible": the console's undo fuse reads it.
    reversibility: str = REVERSIBLE
    idempotency_key: Optional[str] = None
    # Set while a stop holds this approved outside action.
    held: bool = False
    # Set at read (#4359): a placeholder for a non-reader, or why it waits.
    restricted: bool = False
    waiting: Optional[str] = None
    # ``disposition_of`` and whether Vigil can carry the step out, set at read.
    disposition: str = PROPOSED
    can_carry_out: bool = True
    # ``attempt_of``, set at read: interrupted, and what is known of its attempts.
    attempt: Optional[Dict[str, Any]] = None
    # Set at read (#7012), never stored: whether the act holds now (``standing_of``:
    # state, words, at, by) and what permitted it, in words. None on a placeholder.
    in_force: Optional[Dict[str, Any]] = None
    permitted_by: Optional[str] = None
    # How the calls behind this request were reviewed, set at read. None on a
    # placeholder: a restricted case carries none of this.
    review: Optional[Dict[str, Any]] = None
    # Set at read (#7504), never stored, null/False on a placeholder: who answers for
    # a carried-out act and whether they still qualify, whether the caller's naming
    # someone else is allowed (``can_name_responsible``), and, when every case the act
    # is on is closed, the ones one of which an answer reopens.
    responsible: Optional[str] = None
    responsible_state: Optional[str] = None
    can_change_responsible: bool = False
    reopen_cases: Optional[List[str]] = None
    # Set on a case's read only (#7600), never stored: for a carried-out address
    # act, the findings naming its address since (``count``, ``last_at``).
    after: Optional[Dict[str, Any]] = None
    # Set on a case's read only (#7658), never stored: an isolation's host capture as
    # ``capture.reading`` words it. None when the act has no capture key.
    capture: Optional[Dict[str, Any]] = None
    # Set at read (#7677), never stored: a carried-out contain_workload's test
    # state while it has no result (``containment_tests.attach``): state, reason.
    test: Optional[Dict[str, Any]] = None


def _proposers(session, row: ApprovalActionRow) -> set[str]:
    """The creator's principal and the proposing run's person, when known.

    Hunt proposals keep ``workflow_run_id`` null and name the run in
    ``parameters["run_id"]``.
    """
    found = {row.created_by_principal_id}
    params = row.parameters if isinstance(row.parameters, dict) else {}
    run_id = row.workflow_run_id or _text_id(params.get("run_id"))
    if run_id:
        found.add(
            session.execute(
                select(WorkflowRun.triggered_by_principal_id).where(
                    WorkflowRun.run_id == run_id
                )
            ).scalar_one_or_none()
        )
    found.discard(None)
    return found


def four_eyes_refuses(
    session, run_id: str, checkpoint_id: Any, principal_id: Optional[str]
) -> bool:
    """Whether four-eyes refuses ``principal_id`` an approval of the run's checkpoint.

    The run's directive inbox answers the same pending row the Approvals screen
    does, so it is held to approve_action's rule. With no such row (not written
    yet, withdrawn, or a hunt's own checkpoint) the run's person still proposed
    it, so they are refused as they would be on the row.
    """
    from core.response.ceiling import read_ceiling

    if principal_id is None or not read_ceiling().four_eyes:
        return False
    rows = session.execute(
        select(ApprovalActionRow)
        .where(ApprovalActionRow.status == ActionStatus.PENDING.value)
        .where(ApprovalActionRow.workflow_run_id == run_id)
    ).scalars()
    for row in rows:
        params = row.parameters if isinstance(row.parameters, dict) else {}
        if params.get("checkpoint_id") == checkpoint_id:
            return principal_id in _proposers(session, row)
    started_by = session.execute(
        select(WorkflowRun.triggered_by_principal_id).where(
            WorkflowRun.run_id == run_id
        )
    ).scalar_one_or_none()
    return started_by == principal_id


def _step_value(parameters: Any) -> Optional[float]:
    """``parameters.step_score.value``, or None for a row without a score."""
    score = parameters.get("step_score") if isinstance(parameters, dict) else None
    value = score.get("value") if isinstance(score, dict) else None
    return float(value) if isinstance(value, (int, float)) else None


def _decider_score(parameters: Any) -> Optional[Dict[str, Any]]:
    """What the person deciding sees: the quote plus the raise line and factors."""
    from core.response.step_confidence import quote

    score = parameters.get("step_score") if isinstance(parameters, dict) else None
    if not isinstance(score, dict) or not score:
        return None
    return {
        **quote(score),
        "raise": score.get("raise"),
        "factors": score.get("factors"),
    }


TARGET_NAMED = "target_named"


def _stamp_target(
    action_type: str, target: str, params: Optional[Dict]
) -> Optional[Dict]:
    """``params`` with whether a containment's target is named in its first case's
    telemetry findings (#7711), stamped by Vigil, never taken from the caller. A
    person's contain-again and an undo are not checked. Holds nothing."""
    if action_type not in CONTAINMENT_KINDS:
        return params
    params = {k: v for k, v in (params or {}).items() if k != TARGET_NAMED}
    if params.get("contains_again") or params.get("undoes"):
        return params
    cases = proposal_case_ids(params)
    params[TARGET_NAMED] = target_named_stamp(
        action_type, target, cases[0] if cases else None
    )
    return params


def _row_to_pending(row: ApprovalActionRow) -> PendingAction:
    action = PendingAction(
        action_id=row.action_id,
        action_type=row.action_type,
        title=row.title,
        description=row.description,
        target=row.target,
        confidence=_step_value(row.parameters),
        reason=row.reason,
        evidence=list(row.evidence or []),
        created_at=_iso_utc(row.created_at) if row.created_at else "",
        created_by=row.created_by,
        requires_approval=bool(row.requires_approval),
        status=row.status,
        approved_at=_iso_utc(row.approved_at) if row.approved_at else None,
        approved_by=row.approved_by,
        executed_at=_iso_utc(row.executed_at) if row.executed_at else None,
        execution_result=row.execution_result,
        rejection_reason=row.rejection_reason,
        parameters=dict(row.parameters or {}),
        workflow_run_id=row.workflow_run_id,
        workflow_phase_id=row.workflow_phase_id,
        reversibility=row.reversibility or REVERSIBLE,
        idempotency_key=row.idempotency_key,
        held=bool(row.held),
        disposition=disposition_of(row),
        attempt=attempt_of(row),
    )
    if action.attempt and action.attempt["started"]:
        from core.response.containment import reads_back

        action.attempt["read_back"] = reads_back(row.action_type, action.parameters)
    action.can_carry_out = _kind_for_action(action) != "recommendation"
    from core.response.containment import standing_of

    action.in_force = standing_of(action)
    action.permitted_by = _permitted_by(row)
    return action


NOT_RECORDED = "not recorded"
_UNDECIDED = (
    ActionStatus.PENDING.value,
    ActionStatus.REJECTED.value,
    ActionStatus.NOT_TAKEN.value,
)


def accepted_by(name: Optional[str]) -> Dict[str, str]:
    """What a person's acceptance records as the permission (#7012)."""
    return {"text": f"{name or 'a person'}'s acceptance"}


def _permitted_by(row: ApprovalActionRow) -> Optional[str]:
    """What permitted the act, as recorded when it was accepted or carried out;
    None before a decision permits anything, ``not recorded`` on an older row."""
    if row.status in _UNDECIDED:
        return None
    for source in (row.execution_result, row.parameters):
        permitted = source.get("permitted") if isinstance(source, dict) else None
        if isinstance(permitted, dict) and permitted.get("text"):
            return str(permitted["text"])
    return NOT_RECORDED


def _nonfailed_by_key(session, key: str) -> Optional[ApprovalActionRow]:
    """The live row for ``key``, if any. Failed rows are excluded so they can retry."""
    return session.execute(
        select(ApprovalActionRow)
        .where(ApprovalActionRow.idempotency_key == key)
        .where(ApprovalActionRow.status != ActionStatus.FAILED.value)
        .limit(1)
    ).scalar_one_or_none()


def after_key(key: str, action_id: str) -> str:
    """The key a run's proposal is filed again under once its act ``action_id``,
    filed under ``key``, ended on its own: the base key stays live on that row."""
    return f"{key}:after:{action_id}"


def ended_on_its_own(row: Any) -> bool:
    """An executed act that is never open-ended (a mark), since undone by the
    system at its end time or on its cases' close: its run may ask it again
    (#7599). A person's undo is the reversal hold's to answer; one done outside
    Vigil, or any other act's end, leaves the run's row as it was."""
    result = row.execution_result or {}
    return (
        row.action_type in DEFAULT_HOURS
        and row.status == ActionStatus.EXECUTED.value
        and undone(row.action_type, result)
        and result.get("undone_who") == "system"
    )


def _host_names(*names: Optional[str]) -> List[str]:
    """A host's IP and hostname, folded for comparison, without the "unknown" an
    IP-less finding carries in place of its IP."""
    folded = {n.strip().lower() for n in names if isinstance(n, str) and n.strip()}
    folded.discard("unknown")
    return sorted(folded)


def _asks():
    """Rows that ask for an act, whoever filed them: a run, a person, a playbook or
    the retired daemon responder. An undo row (``undoes``) asks for the way back,
    and a run's question (``workflow_run_id``) is answered by resuming that run, so
    neither is an ask for the act itself."""
    return (
        select(ApprovalActionRow)
        .where(ApprovalActionRow.parameters["undoes"].astext.is_(None))
        .where(ApprovalActionRow.workflow_run_id.is_(None))
    )


def _isolations_of(names: Sequence[str]):
    """Asks to isolate a host named by any of ``names``: by its IP or its hostname,
    as the retired responder keyed on either and a run names the host as the model
    did."""
    target = func.lower(func.trim(ApprovalActionRow.target))
    hostname = func.lower(func.trim(ApprovalActionRow.parameters["hostname"].astext))
    return (
        _asks()
        .where(ApprovalActionRow.action_type == ActionType.ISOLATE_HOST.value)
        .where(or_(target.in_(names), hostname.in_(names)))
    )


def _same_ask(action_type: str, target: str):
    """Asks for ``action_type`` on ``target``, any status, whoever filed them; for
    an isolation, any isolation of that host."""
    if action_type == ActionType.ISOLATE_HOST.value:
        return _isolations_of(_host_names(target))
    return (
        _asks()
        .where(ApprovalActionRow.action_type == action_type)
        .where(
            func.lower(func.trim(ApprovalActionRow.target)) == target.strip().lower()
        )
    )


def _hold_hosts(session, names: Sequence[str]) -> None:
    """Hold these host names until the transaction ends, so two alerts about one
    host, one carrying its IP and one not, cannot each find no isolation and file
    their own. PostgreSQL only; other dialects skip the lock."""
    bind = session.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return
    for name in sorted(names):
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
            {"key": f"vigil-isolate:{name}"},
        )


class ApprovalService:
    """Service for managing approval workflow for autonomous actions."""

    def __init__(self, config: Optional[ResponseConfig] = None):
        """
        Initialize approval service.

        Args:
            config: the confidence band; read from Settings when omitted so
                the no-arg form callers use still honours env (#916).
        """
        # None reads the band live (env plus an applied INTENT.md revision).
        self._config = config

    @property
    def config(self) -> ResponseConfig:
        return self._config or ResponseConfig.from_settings()

    # ------------------------------------------------------------------
    # CRUD — DB-backed
    # ------------------------------------------------------------------

    def create_action(
        self,
        action_type: ActionType,
        title: str,
        description: str,
        target: str,
        reason: str,
        evidence: List[str],
        created_by: str = "system",
        created_by_principal_id: Optional[str] = None,
        parameters: Optional[Dict] = None,
        workflow_run_id: Optional[str] = None,
        workflow_phase_id: Optional[str] = None,
        effect_class: Optional[str] = REVERSIBLE,
        idempotency_key: Optional[str] = None,
        human_only: bool = False,
        annotate_rule: bool = True,
    ) -> PendingAction:
        """Create a new pending action.

        Workflow phase approvals pass ``workflow_run_id`` and
        ``workflow_phase_id`` so the approvals UI / resume endpoint can
        link back to the paused run.

        ``effect_class`` is the called tool's stored class, None when it is
        unclassified; a row that names no outside tool stays ``reversible``.
        Every row requires approval. ``human_only`` records that the row is
        a person's call whatever the ceiling allows (an agent's ask, a model's
        reading of alert text). A second call with the same
        ``idempotency_key`` returns the existing non-failed row.
        ``annotate_rule=False`` keeps the deciding rule off ``reason`` for rows
        whose reason is read by an analyst.
        """
        action, _inserted = self._put_action(
            action_type=action_type,
            title=title,
            description=description,
            target=target,
            reason=reason,
            evidence=evidence,
            created_by=created_by,
            created_by_principal_id=created_by_principal_id,
            parameters=parameters,
            workflow_run_id=workflow_run_id,
            workflow_phase_id=workflow_phase_id,
            effect_class=effect_class,
            idempotency_key=idempotency_key,
            human_only=human_only,
            annotate_rule=annotate_rule,
        )
        return action

    def _put_action(
        self,
        action_type: ActionType,
        title: str,
        description: str,
        target: str,
        reason: str,
        evidence: List[str],
        created_by: str = "system",
        created_by_principal_id: Optional[str] = None,
        parameters: Optional[Dict] = None,
        workflow_run_id: Optional[str] = None,
        workflow_phase_id: Optional[str] = None,
        effect_class: Optional[str] = REVERSIBLE,
        idempotency_key: Optional[str] = None,
        human_only: bool = False,
        annotate_rule: bool = True,
        same_host: Sequence[Optional[str]] = (),
    ) -> tuple[PendingAction, bool]:
        """Insert an approval row, or return the existing non-failed one.

        The bool is True when this call inserted. Isolation uses it so a
        reused approved/pending row is not executed again. ``same_host`` is an
        isolation's IP and hostname: an isolation of that host under either
        name, asked for by anyone and in any status but failed (a rejected one
        included), is the existing row whatever its key.
        """
        key = idempotency_key or None
        # Every route that files a proposal comes here: a run, the decoy rule, a
        # person at the console or over /mcp. A mark gets its default end time.
        parameters = with_default_until(action_type.value, parameters)
        parameters = _stamp_target(action_type.value, target, parameters)

        # The branch that set requires_approval is appended to the caller's
        # narrative so the row records the rule it was decided by (#917).
        forced = human_only or environment_locks_act()
        requires_approval, rule = approval_requirement(
            forced, effect_class, self.config
        )
        if human_only:
            rule = decision_rule("approval.human_only", True)
        if annotate_rule:
            reason = f"{reason}; {rule}" if reason else rule

        action_id = f"action-{utcnow().strftime('%Y%m%d-%H%M%S-%f')}"
        status = (
            ActionStatus.PENDING.value
            if requires_approval
            else ActionStatus.APPROVED.value
        )

        try:
            db = get_db_manager()
            with db.session_scope() as session:
                names = _host_names(*same_host)
                if names:
                    _hold_hosts(session, names)
                    existing = session.execute(
                        _isolations_of(names)
                        .where(ApprovalActionRow.status != ActionStatus.FAILED.value)
                        .order_by(ApprovalActionRow.created_at.desc())
                        .limit(1)
                    ).scalar_one_or_none()
                    if existing is not None:
                        return _row_to_pending(existing), False
                if key:
                    existing = _nonfailed_by_key(session, key)
                    if existing is not None:
                        return _row_to_pending(existing), False
                if created_by_principal_id is None and created_by == "system":
                    created_by_principal_id = "system"
                row = ApprovalActionRow(
                    action_id=action_id,
                    action_type=action_type.value,
                    title=title,
                    description=description,
                    target=target,
                    reason=reason,
                    evidence=list(evidence or []),
                    created_at=utcnow(),
                    created_by=created_by,
                    created_by_principal_id=created_by_principal_id,
                    requires_approval=requires_approval,
                    status=status,
                    parameters=dict(parameters or {}),
                    workflow_run_id=workflow_run_id,
                    workflow_phase_id=workflow_phase_id,
                    reversibility=stored_reversibility(effect_class),
                    idempotency_key=key,
                )
                # Lock the cases before the insert commits. A close holds the case
                # row from its status flush until it settles, so this either
                # commits while the case is still open (and the close settles
                # the row) or waits and reads closed.
                late = None
                if status == ActionStatus.PENDING.value and not _not_the_cases_ask(row):
                    late = _late_on_closed(session, row)
                session.add(row)
                session.flush()
                if late is not None:
                    _mark_arrived_after_close(session, row, late)
                    status = row.status
                pending = _row_to_pending(row)
                if status == ActionStatus.PENDING.value:
                    _trail_request(session, row, effect_class)
            logger.info("Created action %s: %s", action_id, title)
            return pending, True
        except IntegrityError:
            if not key:
                raise
            db = get_db_manager()
            with db.session_scope() as session:
                existing = _nonfailed_by_key(session, key)
            if existing is None:
                raise
            return _row_to_pending(existing), False
        except SQLAlchemyError as e:
            logger.error("DB error creating action: %s", e)
            raise

    def get_action(self, action_id: str) -> Optional[PendingAction]:
        """Get a specific action by ID."""
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                row = session.get(ApprovalActionRow, action_id)
                action = _row_to_pending(row) if row else None
            if action is not None:
                attach_reviews([action])
            return action
        except SQLAlchemyError as e:
            logger.error("DB error fetching action %s: %s", action_id, e)
            return None

    def list_actions(
        self,
        status: Optional[ActionStatus] = None,
        action_type: Optional[ActionType] = None,
        requires_approval: Optional[bool] = None,
        workflow_run_id: Optional[str] = None,
        held: Optional[bool] = None,
        limit: int = 500,
        control_id: Optional[str] = None,
        tool: Optional[str] = None,
        weakness: Optional[str] = None,
    ) -> List[PendingAction]:
        """List actions with optional filters, newest first. ``control_id``
        keeps the cloud fixes (``parameters.fix.control_id``) for that control;
        ``tool`` those whose control a tool reads (``parameters.fix.tool``; a fix
        with none was Security Hub's, ``FIX_TOOL_BEFORE``); ``weakness`` the
        acts proposed for that stored weakness (``parameters.weakness``)."""
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                stmt = select(ApprovalActionRow)
                if status:
                    stmt = stmt.where(ApprovalActionRow.status == status.value)
                if action_type:
                    stmt = stmt.where(
                        ApprovalActionRow.action_type == action_type.value
                    )
                if requires_approval is not None:
                    stmt = stmt.where(
                        ApprovalActionRow.requires_approval == requires_approval
                    )
                if workflow_run_id:
                    stmt = stmt.where(
                        ApprovalActionRow.workflow_run_id == workflow_run_id
                    )
                if held is not None:
                    stmt = stmt.where(ApprovalActionRow.held.is_(held))
                if control_id:
                    stmt = stmt.where(
                        ApprovalActionRow.parameters["fix"]["control_id"].astext
                        == control_id
                    )
                if tool:
                    fix = ApprovalActionRow.parameters["fix"]
                    stmt = stmt.where(
                        fix.isnot(None),
                        fix["control_id"].astext.isnot(None),  # not a weakness's
                        func.coalesce(fix["tool"].astext, FIX_TOOL_BEFORE) == tool,
                    )
                if weakness:
                    stmt = stmt.where(
                        ApprovalActionRow.parameters["weakness"].astext == weakness
                    )
                stmt = stmt.order_by(ApprovalActionRow.created_at.desc()).limit(limit)
                rows = session.execute(stmt).scalars().all()
                actions = [_row_to_pending(r) for r in rows]
            attach_reviews(actions)
            return actions
        except SQLAlchemyError as e:
            logger.error("DB error listing actions: %s", e)
            return []

    def list_on_case(
        self,
        case_id: str,
        statuses: Optional[Sequence[ActionStatus]] = None,
        workflow_run_id: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[PendingAction]:
        """The actions on ``case_id``, newest first, as the caller may see them.

        Which actions are on a case is ``_case_ids_for_action``'s rule, as
        ``needs_you`` applies it. SQL keeps the rows that could link to the case
        by any of its links, and the rule decides among them in Python. The
        case, the other filters and the caller's visibility all apply before
        ``limit``, which counts returned actions only. A database error raises:
        unlike ``list_actions``, an unreadable list is not an empty one.
        """
        stmt = select(ApprovalActionRow)
        if statuses:
            stmt = stmt.where(ApprovalActionRow.status.in_([s.value for s in statuses]))
        if workflow_run_id:
            stmt = stmt.where(ApprovalActionRow.workflow_run_id == workflow_run_id)
        stmt = stmt.where(_may_name_case(case_id)).order_by(
            ApprovalActionRow.created_at.desc()
        )
        with get_db_manager().session_scope() as session:
            candidates = [
                _row_to_pending(r) for r in session.execute(stmt).scalars().all()
            ]
        actions = on_case(candidates, case_id)
        # Asked by case, a case the caller can't read has nothing to show.
        actions = [a for a in screen_actions(actions) if not a.restricted]
        return actions[:limit] if limit else actions

    def attach_after(self, actions: Sequence[PendingAction]) -> None:
        """Set ``after`` on each carried-out address act in ``actions``: how many
        findings, from anywhere, name its address with a time after it was carried
        out, and the newest one's time. One query for all of them. Call it only on
        rows the caller may read: a case's read, after visibility."""
        keyed: Dict[Tuple[str, datetime], List[PendingAction]] = {}
        for a in actions:
            address = normalize_ip(a.target)
            if (
                a.action_type in AFTER_ACT_TYPES
                and a.status == ActionStatus.EXECUTED.value
                and a.executed_at
                and address
                and not (a.parameters or {}).get("undoes")
            ):
                # findings.timestamp is naive UTC.
                at = datetime.fromisoformat(a.executed_at.replace("Z", "+00:00"))
                at = at.astimezone(timezone.utc).replace(tzinfo=None)
                keyed.setdefault((address, at), []).append(a)
        if not keyed:
            return
        keys = list(keyed)
        stmt = union_all(
            *(
                select(
                    literal(i).label("k"),
                    func.count().label("n"),
                    func.max(Finding.timestamp).label("last"),
                ).where(
                    Finding.ip_addresses.contains([address]),
                    Finding.timestamp > at,
                )
                for i, (address, at) in enumerate(keys)
            )
        )
        with get_db_manager().session_scope() as session:
            for k, n, last in session.execute(stmt).all():
                for a in keyed[keys[k]]:
                    a.after = {
                        "count": n,
                        "last_at": _iso_utc(last) if last else None,
                    }

    def list_stale_pending(self, cutoff: datetime) -> List[str]:
        """Ids of pending actions created before ``cutoff``, oldest first.

        Deliberately not expressed as ``list_actions(...)`` filtered in Python:
        that orders newest-first and caps at 500, so once the queue is larger
        than the cap it hides the oldest rows — the exact ones a sweep is for.
        Ids rather than ``PendingAction`` because the caller only rejects them,
        and because ``PendingAction.created_at`` is a serialized string, not a
        datetime to compare against.
        """
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                stmt = (
                    select(ApprovalActionRow.action_id)
                    .where(ApprovalActionRow.status == ActionStatus.PENDING.value)
                    .where(ApprovalActionRow.created_at < cutoff)
                    .order_by(ApprovalActionRow.created_at.asc())
                )
                return list(session.execute(stmt).scalars().all())
        except SQLAlchemyError as e:
            logger.error("DB error listing stale pending actions: %s", e)
            return []

    def expire_action(self, action_id: str, reason: str) -> Optional[PendingAction]:
        """End a pending ask the sweep found unanswered: Not taken, by ``system``,
        with ``reason``. A run's question or a rollout is rejected as it was, as
        those runs read ``rejected``. Raises ``AlreadyDecided``."""
        try:
            with get_db_manager().session_scope() as session:
                row = session.get(ApprovalActionRow, action_id, with_for_update=True)
                if row is None:
                    return None
                _refuse_unreadable(row)
                if row.status != ActionStatus.PENDING.value:
                    raise AlreadyDecided(action_id, row.status)
                if not _not_the_cases_ask(row):
                    row.status = ActionStatus.NOT_TAKEN.value
                    row.rejection_reason = reason
                    row.approved_by = row.approved_by_principal_id = SETTLED_BY
                    row.approved_at = utcnow()
                    session.flush()
                    case_trail.append_approval(
                        session,
                        action=case_trail.NOT_TAKEN,
                        principal_id=SETTLED_BY,
                        action_id=action_id,
                        username=SETTLED_BY,
                        operator_text=f"not taken: {reason}",
                    )
                    return _row_to_pending(row)
        except SQLAlchemyError as e:
            logger.error("DB error expiring action %s: %s", action_id, e)
            return None
        return self.reject_action(action_id, reason, rejected_by="system")

    def approve_action(
        self,
        action_id: str,
        approved_by: str = "analyst",
        approved_by_principal_id: Optional[str] = None,
        call: Optional[tuple[str, str]] = None,
        record_only: bool = False,
        permitted: Optional[Dict[str, Any]] = None,
        before: Optional[Callable[[Any], None]] = None,
    ) -> Optional[PendingAction]:
        """Approve a pending action. Raises ``AlreadyDecided`` if it is not pending.
        ``before(session)`` runs in the approval's own transaction, only once nothing
        refuses it (a reopen, #7353).

        The carrier state is checked under the row lock. A pending step Vigil
        cannot carry out is refused (``CarrierMismatch``) unless ``record_only``,
        which sets ``accepted`` and nothing else: no tool runs, and four-eyes and a
        stop's hold do not apply, as nothing is run. ``record_only`` on a step with
        a carrier is refused, and applies to pending rows only.

        A failed containment may be approved again. ``call`` is the tool and
        JSON arguments the approval runs, set on the row as it is approved.
        With the ceiling's ``four_eyes`` on, raises ``FourEyesRefused`` when the
        approver created the action or is the person its run acted for. Checked
        here, at approve time, so rows already pending are covered. An approval
        while stopped holds a row the backend would run. ``permitted`` is what lets
        it go (#7012): the ceiling's reading for a release, else the approver's acceptance.
        """
        try:
            db = get_db_manager()
            decided: Optional[str] = None
            refused = False
            mismatch: Optional[str] = None
            pending: Optional[PendingAction] = None
            with db.session_scope() as session:
                # Ceiling first, then the action row: stop locks them in that order.
                stopped, four_eyes = locked_flags(session)
                row = session.get(ApprovalActionRow, action_id, with_for_update=True)
                if row is None:
                    logger.warning("Action %s not found", action_id)
                    return None
                _refuse_unreadable(row)
                retry = (
                    not record_only
                    and (
                        row.action_type in CONTAINMENT_TYPES
                        or row.action_type == OPEN_FIX
                    )
                    and (
                        row.status == ActionStatus.FAILED.value
                        or (
                            row.status == ActionStatus.APPROVED.value
                            and (
                                (attempt_of(row) or {}).get("interrupted")
                                if is_act(row)
                                else _stale_run(row)
                            )
                        )
                    )
                )
                # What a re-approval overwrites on the row, kept in the trail.
                again = (
                    _interruption_note(row, utcnow())
                    if retry and row.status == ActionStatus.APPROVED.value
                    else None
                )
                if row.status == ActionStatus.PENDING.value:
                    now = _row_to_pending(row)
                    if now.can_carry_out == record_only:
                        mismatch = carrier_state(now)
                if row.status != ActionStatus.PENDING.value and not retry:
                    decided = row.status
                elif mismatch is not None:
                    pass  # the row stays pending
                elif record_only:
                    row.status = ActionStatus.ACCEPTED.value
                    row.approved_at = utcnow()
                    row.approved_by = approved_by
                    row.approved_by_principal_id = approved_by_principal_id
                    row.parameters = {
                        **(row.parameters or {}),
                        "permitted": permitted or accepted_by(approved_by),
                    }
                    session.flush()
                    case_trail.append_approval(
                        session,
                        action=case_trail.ACCEPT,
                        principal_id=approved_by_principal_id,
                        action_id=action_id,
                        username=approved_by,
                        operator_text=(
                            f"{row.title} accepted by {approved_by}, "
                            "not carried out by Vigil"
                        ),
                    )
                    pending = _row_to_pending(row)
                elif (
                    four_eyes
                    and approved_by_principal_id is not None
                    and approved_by_principal_id in _proposers(session, row)
                ):
                    refused = True
                    _trail_refusal(session, action_id, approved_by_principal_id)
                else:
                    if before is not None:
                        before(session)
                    row.status = ActionStatus.APPROVED.value
                    row.approved_at = utcnow()
                    row.approved_by = approved_by
                    row.approved_by_principal_id = (
                        approved_by_principal_id
                        if approved_by_principal_id is not None
                        else ("system" if approved_by == "system" else None)
                    )
                    # A new dict: an in-place change to a JSON column is not flushed.
                    row.parameters = {
                        **(row.parameters or {}),
                        **({"tool": call[0], "args": call[1]} if call else {}),
                        "permitted": permitted or accepted_by(approved_by),
                    }
                    if row.action_type in CONTAINMENT_TYPES and runs_here(
                        row.parameters
                    ):
                        # What lists an act that is never sent or never answered (#7013).
                        row.parameters = {
                            **(row.parameters or {}),
                            WATCHED: utcnow().isoformat(),
                        }
                    if stopped and runs_here(row.parameters):
                        row.held = True
                    session.flush()
                    if again:
                        case_trail.append_approval(
                            session,
                            action=case_trail.INTERRUPTED,
                            principal_id=row.approved_by_principal_id,
                            action_id=action_id,
                            username=approved_by,
                            operator_text=again,
                        )
                    case_trail.append_approval(
                        session,
                        action=case_trail.APPROVE,
                        principal_id=row.approved_by_principal_id,
                        action_id=action_id,
                        username=approved_by,
                        operator_text=(
                            f"{row.title} run again by {approved_by}" if again else None
                        ),
                    )
                    pending = _row_to_pending(row)
            if decided is not None:
                logger.warning(
                    "Action %s is not pending (status: %s)",
                    action_id,
                    decided,
                )
                raise AlreadyDecided(action_id, decided)
            if mismatch is not None:
                logger.warning(
                    "Action %s: carrier state differs: %s", action_id, mismatch
                )
                raise CarrierMismatch(action_id, mismatch)
            if refused:
                logger.warning(
                    "Action %s: four-eyes refused %s", action_id, approved_by
                )
                raise FourEyesRefused(action_id)
            logger.info("Action %s approved by %s", action_id, approved_by)
            record_response(pending)  # committed above: a person's answer, or a release
            return pending
        except SQLAlchemyError as e:
            logger.error("DB error approving action %s: %s", action_id, e)
            return None

    def reject_action(
        self,
        action_id: str,
        reason: str,
        rejected_by: str = "analyst",
        approved_by_principal_id: Optional[str] = None,
        via: Optional[str] = None,
    ) -> Optional[PendingAction]:
        """Reject a pending action, or an approved one a stop is holding.

        ``via`` is the channel the decision came through (``chat``), recorded on
        the trail; a caller sets it, never a model's arguments.

        Raises ``AlreadyDecided`` when the row is neither.
        """
        try:
            db = get_db_manager()
            decided: Optional[str] = None
            pending: Optional[PendingAction] = None
            with db.session_scope() as session:
                row = session.get(ApprovalActionRow, action_id, with_for_update=True)
                if row is None:
                    logger.warning("Action %s not found", action_id)
                    return None
                _refuse_unreadable(row)
                held_approved = row.status == ActionStatus.APPROVED.value and row.held
                if row.status != ActionStatus.PENDING.value and not held_approved:
                    decided = row.status
                else:
                    row.status = ActionStatus.REJECTED.value
                    row.rejection_reason = reason
                    row.approved_by = rejected_by
                    row.approved_by_principal_id = (
                        approved_by_principal_id
                        if approved_by_principal_id is not None
                        else ("system" if rejected_by == "system" else None)
                    )
                    row.approved_at = utcnow()
                    session.flush()
                    case_trail.append_approval(
                        session,
                        action=case_trail.REJECT,
                        principal_id=row.approved_by_principal_id,
                        action_id=action_id,
                        username=rejected_by,
                        operator_text=reason,
                        via=via,
                    )
                    if practice_action(_row_to_pending(row), session):
                        # Stamped as decided: the SQL test reads it (#7216).
                        row.parameters = {**(row.parameters or {}), "practice": True}
                    elif row.action_type in CONTAINMENT_TYPES:
                        from core.response.reversals import write_reversal_note

                        # A person's rejection is remembered and holds the target (#5273).
                        write_reversal_note(
                            session,
                            row,
                            by=rejected_by,
                            principal_id=row.approved_by_principal_id,
                            reason=reason,
                        )
                    pending = _row_to_pending(row)
            if decided is not None:
                logger.warning(
                    "Action %s is not pending (status: %s)",
                    action_id,
                    decided,
                )
                raise AlreadyDecided(action_id, decided)
            logger.info(
                "Action %s rejected by %s: %s",
                action_id,
                rejected_by,
                reason,
            )
            return pending
        except SQLAlchemyError as e:
            logger.error("DB error rejecting action %s: %s", action_id, e)
            return None

    def release_action(
        self,
        action_id: str,
        released_by: str,
        principal_id: Optional[str] = None,
    ) -> Optional[PendingAction]:
        """Clear the stop's hold. The row stays approved. Raises ``NotHeld``.

        The caller runs it (core/response/containment.py).
        """
        db = get_db_manager()
        not_held = False
        pending: Optional[PendingAction] = None
        with db.session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if row is None:
                logger.warning("Action %s not found", action_id)
                return None
            _refuse_unreadable(row)
            if row.status != ActionStatus.APPROVED.value or not row.held:
                not_held = True
            else:
                _unhold(
                    session, row, released_by, _release_actor(principal_id, released_by)
                )
                pending = _row_to_pending(row)
        if not_held:
            raise NotHeld(action_id)
        logger.info("Action %s released by %s", action_id, released_by)
        return pending

    def release_held(
        self, released_by: str, principal_id: Optional[str] = None
    ) -> List[PendingAction]:
        """Clear the hold on every held row this caller may decide.

        One trail entry per row. A row on a restricted case they can't read
        stays held.
        """
        db = get_db_manager()
        released: List[PendingAction] = []
        actor = _release_actor(principal_id, released_by)
        with db.session_scope() as session:
            rows = (
                session.execute(
                    select(ApprovalActionRow)
                    .where(ApprovalActionRow.status == ActionStatus.APPROVED.value)
                    .where(ApprovalActionRow.held.is_(True))
                    .where(_runs_here_clause())
                    .order_by(ApprovalActionRow.created_at.asc())
                    .with_for_update()
                )
                .scalars()
                .all()
            )
            for row in rows:
                if not may_decide(_row_to_pending(row)):
                    continue
                _unhold(session, row, released_by, actor)
                released.append(_row_to_pending(row))
        return released

    def mark_executed(
        self,
        action_id: str,
        result: Dict,
    ) -> Optional[PendingAction]:
        """Mark an action as executed."""
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                row = session.get(ApprovalActionRow, action_id)
                if row is None:
                    return None
                if row.status != ActionStatus.APPROVED.value:
                    logger.warning(
                        "Action %s is not approved (status: %s)",
                        action_id,
                        row.status,
                    )
                    return _row_to_pending(row)
                row.status = ActionStatus.EXECUTED.value
                row.executed_at = utcnow()
                row.execution_result = _carried(
                    row.execution_result, result, row.action_type
                )
                params = row.parameters or {}
                # A containment with no end time comes back for review (#7015). A
                # new dict: an in-place change to a JSON column is not flushed.
                if (
                    row.action_type in UNDONE_STATE
                    and not params.get("undoes")
                    and not params.get("until")
                    and not params.get("review_at")
                ):
                    row.parameters = {
                        **params,
                        "review_at": _review_stamp(
                            utcnow() + timedelta(days=REVIEW_DAYS)
                        ),
                    }
                session.flush()
                return _row_to_pending(row)
        except SQLAlchemyError as e:
            logger.error("DB error marking action %s executed: %s", action_id, e)
            return None

    def mark_practice(self, action_id: str, result: Dict) -> Optional[PendingAction]:
        """End an approved act on practice data as accepted, nothing run (#7216):
        ``result`` says what Vigil would have run. Accepted keeps it out of every
        confirm, re-check, review and undo sweep, which read executed rows."""
        db = get_db_manager()
        with db.session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if row is None or row.status != ActionStatus.APPROVED.value:
                return None
            row.status = ActionStatus.ACCEPTED.value
            row.executed_at = utcnow()
            row.execution_result = {**result, "state": PRACTICE}
            session.flush()
            return _row_to_pending(row)

    def mark_failed(
        self,
        action_id: str,
        error: str,
        result: Optional[Dict] = None,
    ) -> Optional[PendingAction]:
        """Mark an action as failed. ``result`` is recorded beside the error."""
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                row = session.get(ApprovalActionRow, action_id)
                if row is None:
                    return None
                row.status = ActionStatus.FAILED.value
                row.executed_at = utcnow()
                # failed_at is what lists a failure in Needs you (#7013): a row
                # without it, from before, shows on its case only.
                row.execution_result = _carried(
                    row.execution_result,
                    {
                        **(result or {}),
                        "error": error,
                        "failed_at": utcnow().isoformat(),
                    },
                    row.action_type,
                )
                session.flush()
                logger.error("Action %s failed: %s", action_id, error)
                return _row_to_pending(row)
        except SQLAlchemyError as e:
            logger.error("DB error marking action %s failed: %s", action_id, e)
            return None

    def update_row(
        self,
        action_id: str,
        status: str,
        parameters: Optional[Dict] = None,
        execution_result: Optional[Dict] = None,
        held: Optional[bool] = None,
        reversibility: Optional[str] = None,
    ) -> Optional[PendingAction]:
        """Merge into a row's parameters or execution result, or set its hold or
        reversibility, if it is still in ``status``. None when it is not (#5059)."""
        db = get_db_manager()
        with db.session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if row is None or row.status != status:
                return None
            if parameters:
                row.parameters = {**(row.parameters or {}), **parameters}
            if execution_result:
                row.execution_result = {
                    **(row.execution_result or {}),
                    **execution_result,
                }
            if held is not None:
                row.held = held
            if reversibility is not None:
                row.reversibility = reversibility
            session.flush()
            return _row_to_pending(row)

    def create_undo(
        self,
        action_id: str,
        build: Callable[[PendingAction], Union[str, tuple[str, Dict[str, Any]]]],
        approved_by: str,
        approved_by_principal_id: Optional[str],
        reason: Optional[str] = None,
        before: Optional[Callable[[Any], None]] = None,
    ) -> PendingAction:
        """Insert the row that undoes an executed containment, approved by the
        caller (#5060), with their ``reason`` on it. ``before(session)`` runs in the
        same transaction once nothing refuses it, so a refused undo leaves what it
        wrote undone (a reopen, #7353). The note waits for the tool's confirmation
        (``confirm_undo``, #6884). ``build`` turns the original into the row's title and
        parameters, or says why it can't. No proposal is involved, so four-eyes
        does not apply.

        Raises ``NotUndoable`` unless the original is executed and in its done
        state with no lift of it still open; ``ActionNotFound`` as approving does.
        """

        found = self.get_action(action_id)
        if found is None:
            raise ActionNotFound(action_id)
        case_ids = case_ids_for(found)
        refusal: Optional[str] = None
        open_lift = False
        pending: Optional[PendingAction] = None
        db = get_db_manager()
        # A refusal is raised after the transaction: session_scope logs any
        # exception inside it as a database failure.
        with db.session_scope() as session:
            stopped, _four_eyes = locked_flags(session)
            # The original's lock serialises lifts: a double click inserts one.
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if row is None:
                raise ActionNotFound(action_id)
            _refuse_unreadable(row)
            original = _row_to_pending(row)
            state = (original.execution_result or {}).get("state")
            done = DONE_STATE.get(original.action_type)
            built = None
            if done is None or (original.parameters or {}).get("undoes"):
                refusal = f"{action_id} is not a containment Vigil can undo"
            elif original.status != ActionStatus.EXECUTED.value or state != done:
                refusal = (
                    f"{action_id} is {state or original.status}, not {done}: "
                    "there is nothing to undo"
                )
            else:
                refusal = _open_lift(session, action_id)
                open_lift = refusal is not None
            if refusal is None:
                built = build(original)
                if isinstance(built, str):
                    refusal = built
            if refusal is None and isinstance(built, tuple):
                title, parameters = built
                if before is not None:
                    before(session)
                now = utcnow()
                undo = ApprovalActionRow(
                    action_id=f"action-{now.strftime('%Y%m%d-%H%M%S-%f')}",
                    action_type=original.action_type,
                    title=title,
                    description=f"Undoes {action_id}: {original.title}",
                    target=original.target,
                    reason=f"{approved_by} undid {action_id}"
                    + (f": {reason.strip()}" if (reason or "").strip() else ""),
                    evidence=list(original.evidence or []),
                    created_at=now,
                    created_by=approved_by,
                    created_by_principal_id=approved_by_principal_id,
                    requires_approval=True,
                    status=ActionStatus.APPROVED.value,
                    approved_at=now,
                    approved_by=approved_by,
                    approved_by_principal_id=approved_by_principal_id,
                    # The original's cases, named outright: readers and the trail follow them.
                    parameters={
                        **parameters,
                        "undoes": action_id,
                        "case_ids": case_ids,
                        "permitted": (
                            {
                                "text": f"Vigil's own undo: {reason or 'no reason recorded'}"
                            }
                            if approved_by == "system"
                            else accepted_by(approved_by)
                        ),
                    },
                    reversibility=row.reversibility,
                    # A stop holds it, as it holds any approval that carries a call.
                    held=stopped,
                )
                session.add(undo)
                session.flush()
                case_trail.append_approval(
                    session,
                    action=case_trail.APPROVE,
                    principal_id=approved_by_principal_id,
                    action_id=undo.action_id,
                    username=approved_by,
                )
                pending = _row_to_pending(undo)
        if refusal is not None or pending is None:
            raise (OpenLift if open_lift else NotUndoable)(
                refusal or f"{action_id} could not be undone"
            )
        logger.info(
            "Action %s undoes %s, by %s", pending.action_id, action_id, approved_by
        )
        return pending

    def create_direct(
        self,
        action_type: str,
        title: str,
        target: str,
        reason: str,
        run_id: str,
        case_ids: List[str],
        parameters: Dict[str, Any],
        by: str,
        principal_id: str,
        reversibility: str,
    ) -> PendingAction:
        """Insert the row of a call a run no person started makes straight to a
        tool, approved by that run and already marked running: written before the
        call, so a call whose row cannot be written is not made (#7016). No
        proposal is involved. ``parameters["undoes"]`` makes it the way back
        of that executed act, raising ``NotUndoable`` when a lift of it is open."""
        now = utcnow()
        undoes = parameters.get("undoes")
        parameters = with_default_until(action_type, parameters) or {}
        if not undoes:
            parameters = _stamp_target(
                action_type, target, {**parameters, "case_ids": case_ids}
            )
        refusal: Optional[str] = None
        pending: Optional[PendingAction] = None
        # A refusal is raised after the transaction, as ``create_undo`` does.
        with get_db_manager().session_scope() as session:
            refusal = None
            if undoes:
                # Locked as ``create_undo`` locks it: two lifts insert one row.
                original = session.get(ApprovalActionRow, undoes, with_for_update=True)
                if (
                    original is None
                    or original.status != ActionStatus.EXECUTED.value
                    or (original.execution_result or {}).get("state")
                    != DONE_STATE.get(original.action_type)
                ):
                    refusal = (
                        f"{undoes} is no longer in force: there is nothing to undo"
                    )
                else:
                    refusal = _open_lift(session, undoes)
            if refusal is None:
                row = ApprovalActionRow(
                    action_id=f"action-{now.strftime('%Y%m%d-%H%M%S-%f')}",
                    action_type=action_type,
                    title=title,
                    description=f"{by} called {parameters['tool']} directly",
                    target=target,
                    reason=reason,
                    evidence=[run_id],
                    created_at=now,
                    created_by="agent",
                    created_by_principal_id=principal_id,
                    requires_approval=True,
                    status=ActionStatus.APPROVED.value,
                    approved_at=now,
                    approved_by=by,
                    approved_by_principal_id=principal_id,
                    parameters={**parameters, "case_ids": case_ids, "run_id": run_id},
                    workflow_run_id=run_id,
                    reversibility=reversibility,
                    execution_result={
                        "state": RUNNING,
                        "by": by,
                        "started_at": now.isoformat(),
                    },
                )
                session.add(row)
                session.flush()
                case_trail.append_approval(
                    session,
                    action=case_trail.APPROVE,
                    principal_id=principal_id,
                    action_id=row.action_id,
                    username=by,
                    operator_text=f"{title} called directly by {by}",
                )
                pending = _row_to_pending(row)
        if pending is None:
            raise NotUndoable(refusal or "the action could not be recorded")
        record_response(pending)  # released under the ceiling without asking
        return pending

    def confirm_undo(
        self, action_id: str, result: Dict[str, Any], was: str
    ) -> Optional[PendingAction]:
        """An undo row the tool has confirmed (#6884): its record (from ``was``,
        approved or executed), the original's change to its undone state and the
        person's note, in one transaction, once. None when the row is no longer
        ``was`` or another reader already confirmed it."""
        from core.response.reversals import write_undo_note

        db = get_db_manager()
        with db.session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if row is None or row.status != was:
                return None
            state = UNDONE_STATE.get(row.action_type)
            if (row.execution_result or {}).get("state") == state:
                return None
            now = utcnow()
            if was == ActionStatus.APPROVED.value:
                row.status = ActionStatus.EXECUTED.value
                row.executed_at = now
                row.execution_result = result
            else:
                row.execution_result = {**(row.execution_result or {}), **result}
            original = session.get(
                ApprovalActionRow,
                (row.parameters or {}).get("undoes"),
                with_for_update=True,
            )
            if original is not None and original.status == ActionStatus.EXECUTED.value:
                # One note per confirmed undo row (its own state, locked above);
                # the original keeps the first undo that marked it.
                if not (original.execution_result or {}).get("undone_by"):
                    original.execution_result = {
                        **(original.execution_result or {}),
                        "state": state,
                        "undone_by": action_id,
                        "undone_who": row.approved_by,
                        "undone_at": now.isoformat(),
                    }
                session.flush()
                write_undo_note(session, original, row, now)
            session.flush()
            return _row_to_pending(row)

    def note_release_blocked(self, action_id: str) -> None:
        """Record, once, when an end-time release first could not be done (#7013).
        Needs you lists it once it has been owed for an hour."""
        with get_db_manager().session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if (
                row is None
                or row.status != ActionStatus.EXECUTED.value
                or (row.parameters or {}).get(RELEASE_BLOCKED)
            ):
                return
            row.parameters = {
                **(row.parameters or {}),
                RELEASE_BLOCKED: utcnow().isoformat(),
            }

    def confirmed_containments(self) -> List[PendingAction]:
        """Every executed containment confirmed in place, or found released outside
        and not since found held (#7014), and every approved one that may have no
        answer to read (#7355), oldest first. Not capped as ``list_actions``
        is: an old act is read as often as a new one."""
        result = ApprovalActionRow.execution_result
        with get_db_manager().session_scope() as session:
            rows = session.execute(
                select(ApprovalActionRow)
                .where(ApprovalActionRow.action_type.in_(list(CONTAINMENT_TYPES)))
                .where(
                    or_(
                        (ApprovalActionRow.status == ActionStatus.EXECUTED.value)
                        & or_(
                            result["state"].astext.in_(list(set(DONE_STATE.values()))),
                            result["released_outside"].astext.isnot(None),
                        ),
                        # An approved act with no answer is read too (#7355).
                        (ApprovalActionRow.status == ActionStatus.APPROVED.value)
                        & ApprovalActionRow.held.is_(False),
                    )
                )
                .order_by(ApprovalActionRow.created_at.asc())
            ).scalars()
            return [_row_to_pending(row) for row in rows]

    def record_check(
        self,
        action_id: str,
        verdict: str,
        error: Optional[str] = None,
        seen: Any = None,
    ) -> tuple[Optional[PendingAction], List[str]]:
        """Record one check of a confirmed containment against the tool (#7014), under
        the row's lock. ``verdict``: ``held`` (the tool shows it in place), ``released``
        (shows it released), ``gone`` (asked by its ID, the tool no longer has it),
        ``cant_tell`` (it answered nothing that decides) or ``unreachable`` (the call
        failed, ``error`` why). Returns the row and the changes worth a timeline entry
        (released_outside, gone, in_force_again, checks_failing, checks_working): only
        a change names one, so a check that finds nothing new names none.

        A release found is Vigil's own when a lift of it is open or any undo of the same
        act on the same target was made since: that ends the act as the undo does.
        Never reverts a released act: a later ``held`` only marks the item over."""
        from core.response.proposal_targets import UNDONE_STATE

        now = utcnow().isoformat()
        with get_db_manager().session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if row is None or row.status != ActionStatus.EXECUTED.value:
                return None, []
            kind, params = row.action_type, row.parameters or {}
            result = dict(row.execution_result or {})
            done, undone_word = DONE_STATE.get(kind), UNDONE_STATE.get(kind)
            out = result.get("released_outside")
            out = out if isinstance(out, dict) else None
            open_item = out is not None and not out.get("back_at")
            if (
                done is None
                or params.get("undoes")
                or result.get("undone_by")
                or not (result.get("state") == done or open_item)
            ):
                return None, []
            events: List[str] = []
            result["checked_at"] = now
            if verdict == "unreachable":
                if not result.get("unreachable_since"):
                    result["unreachable_since"] = now
                    events.append("checks_failing")
                result["unreachable_why"] = " ".join((error or "no answer").split())[
                    :300
                ]
            else:
                if result.pop("unreachable_since", None):
                    events.append("checks_working")
                result.pop("unreachable_why", None)
            if verdict == "held":
                result["read_at"] = now
                if result.pop("gone_since", None) or open_item:
                    events.append("in_force_again")
                if open_item:
                    result["released_outside"] = {**out, "back_at": now}
            elif verdict in ("gone", "released") and result.get("state") == done:
                # An undo of this act on this target, made since, is Vigil's own release.
                undoing = (
                    session.execute(
                        select(ApprovalActionRow)
                        .where(ApprovalActionRow.action_type == kind)
                        .where(ApprovalActionRow.target == row.target)
                        .where(ApprovalActionRow.created_at > row.created_at)
                        .where(
                            ApprovalActionRow.parameters["undoes"].astext.isnot(None)
                        )
                        .where(
                            ApprovalActionRow.status.in_(
                                (
                                    ActionStatus.APPROVED.value,
                                    ActionStatus.EXECUTED.value,
                                )
                            )
                        )
                        .order_by(ApprovalActionRow.created_at.desc())
                    )
                    .scalars()
                    .first()
                )
                if _open_lift(session, action_id) is not None:
                    pass  # Vigil's own release is on its way: its confirmation ends the act
                elif verdict == "gone":
                    if undoing is None and not result.get("gone_since"):
                        result["gone_since"] = now
                        events.append("gone")
                elif undoing is not None:
                    result.pop("gone_since", None)
                    result.update(
                        state=undone_word,
                        undone_by=undoing.action_id,
                        undone_who=undoing.approved_by,
                        undone_at=now,
                    )
                else:
                    result.pop("gone_since", None)
                    result.update(
                        state=undone_word,
                        undone_at=now,
                        undone_who=None,
                        released_outside={"at": now, "seen": seen},
                    )
                    events.append("released_outside")
            row.execution_result = result
            session.flush()
            return _row_to_pending(row), events

    def record_unanswered_check(
        self,
        action_id: str,
        verdict: str,
        error: Optional[str] = None,
        seen: Any = None,
    ) -> tuple[Optional[PendingAction], List[str]]:
        """Record one read of an act whose start has no recorded answer (#7355), under
        the row's lock. Only ``held`` changes the act: the tool shows the target in
        place, so the row becomes executed in its done state with ``found_in_place``
        (when) saying a reading found it and Vigil can't tell whose call did it.
        ``unreachable`` keeps when and why beside the running mark; anything else
        only stamps ``checked_at``. Dropped (None) when the row is no longer approved,
        unheld and unanswered: a Run again or a late answer won. Never a release."""
        now = utcnow().isoformat()
        with get_db_manager().session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            reading = attempt_of(row) if row is not None else None
            if (
                row is None
                or row.status != ActionStatus.APPROVED.value
                or row.held
                or not is_act(row)
                or not read_ready(row.execution_result, reading)
            ):
                return None, []
            kind, params = row.action_type, row.parameters or {}
            result = dict(row.execution_result or {})
            events: List[str] = []
            if verdict == "held":
                from core.response.containment import _vendor_of

                vendor, vendor_id = _vendor_of(params)
                row.status = ActionStatus.EXECUTED.value
                row.executed_at = utcnow()
                result = {
                    "state": DONE_STATE[kind],
                    "vendor": vendor,
                    "vendor_id": vendor_id,
                    "tool": params.get("tool"),
                    "read": seen,
                    "read_at": now,
                    "checked_at": now,
                    "unanswered": None,
                    FOUND_IN_PLACE: {"at": now},
                    **({"capture": result["capture"]} if result.get("capture") else {}),
                }
                events.append("found_in_place")
            else:
                result["checked_at"] = now
                if verdict == "unreachable":
                    result.setdefault("unreachable_since", now)
                    result["unreachable_why"] = " ".join(
                        (error or "no answer").split()
                    )[:300]
                else:
                    result.pop("unreachable_since", None)
                    result.pop("unreachable_why", None)
            row.execution_result = result
            session.flush()
            return _row_to_pending(row), events

    def note_capture(self, action_id: str, capture: Dict[str, Any]) -> None:
        """``execution_result.capture`` (#7656), merged under the row's lock: the
        act's own record and status are left as they are."""
        with get_db_manager().session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if row is not None:
                row.execution_result = {
                    **(row.execution_result or {}),
                    "capture": capture,
                }

    def claim_run(self, action_id: str, by: str) -> Optional[PendingAction]:
        """Mark an approved, unheld row running, once. None when it is not one,
        or another call already holds it. An act whose mark is past 15 minutes
        may be claimed again, under the lock: the old start is kept as unanswered."""
        db = get_db_manager()
        with db.session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if row is None or row.status != ActionStatus.APPROVED.value or row.held:
                return None
            old = row.execution_result
            running = (old or {}).get("state") == RUNNING
            # An undo or a drafted fix shares the mark but never repeats a call.
            if running and not (is_act(row) and _stale_run(row)):
                return None
            earlier = unanswered_start(old)
            row.execution_result = {
                "state": RUNNING,
                "by": by,
                "started_at": utcnow().isoformat(),
                **({"unanswered": earlier} if earlier else {}),
            }
            session.flush()
            return _row_to_pending(row)

    def mark_unanswered(self, action_id: str, why: str) -> Optional[PendingAction]:
        """Note on a row's running mark why it has no answer, leaving it approved
        and running, so it reads started and then interrupted (#7169). None when
        the row is no longer approved and running."""
        db = get_db_manager()
        with db.session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            old = row.execution_result if row is not None else None
            if (
                row is None
                or row.status != ActionStatus.APPROVED.value
                or not isinstance(old, dict)
                or old.get("state") != RUNNING
            ):
                return None
            row.execution_result = {**old, "why": why}
            session.flush()
            return _row_to_pending(row)

    def unclaim_run(self, action_id: str, held: bool) -> Optional[PendingAction]:
        """Drop a running claim on a row still approved, holding it if ``held``.
        An unanswered start from before the claim stays on record."""
        db = get_db_manager()
        with db.session_scope() as session:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            if row is None or row.status != ActionStatus.APPROVED.value:
                return None
            earlier = (row.execution_result or {}).get("unanswered")
            row.execution_result = {"unanswered": earlier} if earlier else None
            row.held = held
            session.flush()
            return _row_to_pending(row)

    def get_stats(self) -> Dict:
        """Get statistics about actions."""
        actions = self.list_actions()
        return {
            "total": len(actions),
            "pending": len(
                [a for a in actions if a.status == ActionStatus.PENDING.value]
            ),
            "approved": len(
                [a for a in actions if a.status == ActionStatus.APPROVED.value]
            ),
            "rejected": len(
                [a for a in actions if a.status == ActionStatus.REJECTED.value]
            ),
            "executed": len(
                [a for a in actions if a.status == ActionStatus.EXECUTED.value]
            ),
            "failed": len(
                [a for a in actions if a.status == ActionStatus.FAILED.value]
            ),
            # Recorded acceptances, which nothing ran, and steps still proposed at close.
            "accepted": len(
                [a for a in actions if a.status == ActionStatus.ACCEPTED.value]
            ),
            "not_taken": len(
                [a for a in actions if a.status == ActionStatus.NOT_TAKEN.value]
            ),
            "by_disposition": self._count_by_disposition(actions),
            "requires_approval": len([a for a in actions if a.requires_approval]),
            "by_type": self._count_by_type(actions),
        }

    def _count_by_disposition(self, actions: List[PendingAction]) -> Dict[str, int]:
        """Count actions by ``disposition_of``, the one reader of an outcome."""
        counts: Dict[str, int] = {}
        for action in actions:
            counts[action.disposition] = counts.get(action.disposition, 0) + 1
        return counts

    def _count_by_type(self, actions: List[PendingAction]) -> Dict[str, int]:
        """Count actions by type."""
        counts: Dict[str, int] = {}
        for action in actions:
            counts[action.action_type] = counts.get(action.action_type, 0) + 1
        return counts

    def list_pending_approvals(self) -> List[PendingAction]:
        """List all pending actions requiring approval."""
        return self.list_actions(status=ActionStatus.PENDING, requires_approval=True)

    def run_proposal_match(
        self, key: str, action_type: str, target: str
    ) -> Optional[PendingAction]:
        """The row a run's proposal would repeat: its own (by ``key``) first, else
        the newest live ask (pending, approved or executed) for the same action on
        the same target, else the newest of any status, whoever filed it: another
        run, a person, or the retired responder. An isolation matches the host by
        IP or by hostname."""
        db = get_db_manager()
        with db.session_scope() as session:
            own = _nonfailed_by_key(session, key)
            # An act of this run's that ended on its own was asked again under
            # ``after_key``: the newest of that chain is the run's own (#7599).
            while own is not None and ended_on_its_own(own):
                again = _nonfailed_by_key(session, after_key(key, own.action_id))
                if again is None:
                    break
                own = again
            if own is not None:
                return _row_to_pending(own)
            # A live ask first: a newer rejected or failed one does not hide it.
            live = ApprovalActionRow.status.in_(_LIVE)
            row = session.execute(
                _same_ask(action_type, target)
                .order_by(live.desc(), ApprovalActionRow.created_at.desc())
                .limit(1)
            ).scalar_one_or_none()
            return _row_to_pending(row) if row else None

    def add_proposal_case(
        self, action_id: str, case_id: str
    ) -> Optional[PendingAction]:
        """List ``case_id`` on a pending proposal, once. None when it is not pending.

        A row that names no case of its own, a retired responder's, first lists the
        case its alerts resolve to, so joining it does not take it off that case."""
        db = get_db_manager()
        with db.session_scope() as session:
            row = session.execute(
                select(ApprovalActionRow)
                .where(ApprovalActionRow.action_id == action_id)
                .with_for_update()
            ).scalar_one_or_none()
            if row is None or row.status != ActionStatus.PENDING.value:
                return None
            params = dict(row.parameters or {})
            named = proposal_case_ids(params)
            listed = named or case_ids_for(_row_to_pending(row))
            if case_id not in listed or not named:
                params.pop("case_id", None)
                params["case_ids"] = list(dict.fromkeys([*listed, case_id]))
                # A new dict: an in-place change to a JSON column is not flushed.
                row.parameters = params
                session.flush()
            return _row_to_pending(row)


def _release_actor(principal_id: Optional[str], username: str) -> Optional[str]:
    if principal_id is not None:
        return principal_id
    return "system" if username == "system" else None


def _unhold(session, row: ApprovalActionRow, released_by: str, actor: Optional[str]):
    """Clear a stop's hold and keep when it was released: it restarts the clock of
    an act with no unanswered start. One with an unanswered start is not sent."""
    # A new dict: an in-place change to a JSON column is not flushed.
    row.parameters = {**(row.parameters or {}), "released_at": utcnow().isoformat()}
    row.held = False
    session.flush()
    case_trail.append_approval(
        session,
        action=case_trail.RELEASE,
        principal_id=actor,
        action_id=row.action_id,
        username=released_by,
        operator_text=(
            "not sent: an earlier attempt has no recorded answer"
            if unanswered_start(row.execution_result)
            else None
        ),
    )


def sent_on_release(action: PendingAction) -> Tuple[bool, str]:
    """Whether releasing ``action`` sends it, and why not: an act with an
    unanswered start may already be in force, so it is not sent a second time."""
    if unanswered_start(action.execution_result):
        return False, (
            "an earlier attempt has no recorded answer and may have taken effect; "
            "run it again from its case"
        )
    return True, ""


def stamp_held_approvals(session) -> None:
    """Mark approved rows the backend runs held, in the caller's transaction."""
    session.execute(
        update(ApprovalActionRow)
        .where(ApprovalActionRow.status == ActionStatus.APPROVED.value)
        .where(_runs_here_clause())
        .values(held=True)
    )


def held_for_ceiling() -> List[dict]:
    """Approved outside actions a stop is still holding, as the ceiling read shows them."""
    db = get_db_manager()
    with db.session_scope() as session:
        rows = (
            session.execute(
                select(ApprovalActionRow)
                .where(ApprovalActionRow.status == ActionStatus.APPROVED.value)
                .where(ApprovalActionRow.held.is_(True))
                .where(_runs_here_clause())
                .order_by(
                    ApprovalActionRow.approved_at.asc().nulls_last(),
                    ApprovalActionRow.created_at.asc(),
                )
            )
            .scalars()
            .all()
        )
        actions = [_row_to_pending(row) for row in rows]
    return [_held_payload(action) for action in screen_actions(actions)]


def _held_payload(action: PendingAction) -> dict:
    if action.restricted:
        return {
            "action_id": action.action_id,
            "action_type": "",
            "title": action.title,
            "target": "",
            "approved_by": None,
            "approved_at": None,
            "restricted": True,
        }
    return {
        "action_id": action.action_id,
        "action_type": action.action_type,
        "title": action.title,
        "target": action.target,
        "approved_by": action.approved_by,
        "approved_at": action.approved_at,
        "restricted": False,
        # An earlier attempt with no recorded answer: a release will not send it.
        "unanswered_at": (action.attempt or {}).get("unanswered_at"),
    }


def _trail_refusal(session, action_id: str, approver: str) -> None:
    """One entry per refusal, in the decision's transaction."""
    from core.agents.attribution import append_here
    from core.audit import trail

    append_here(
        session,
        {
            trail.ACTION: "approval.approve",
            trail.ACTOR: approver,
            trail.OBJECT: action_id,
            trail.OUTCOME: trail.OUTCOME_DENIED,
            "reason": "four_eyes",
        },
    )


def _trail_request(
    session, row: ApprovalActionRow, effect_class: Optional[str]
) -> None:
    """The pending row as an entry, in its insert's transaction. A run's row is
    the run parking on it."""
    from core.audit import trail

    if not trail.in_use(session):
        return
    case_ids = proposal_case_ids(row.parameters)
    if not case_ids and row.workflow_run_id:
        run = session.get(WorkflowRun, row.workflow_run_id)
        ctx = run.trigger_context if run is not None else None
        from_run = _text_id(ctx.get("case_id")) if isinstance(ctx, dict) else None
        case_ids = [from_run] if from_run else []
    payload: Dict[str, Any] = {
        trail.ACTION: "approval.request",
        trail.ACTOR: row.created_by_principal_id or trail.SYSTEM,
        trail.OBJECT: row.action_id,
        "action_id": row.action_id,
        "action_type": row.action_type,
        "effect_class": effect_class,
    }
    if row.workflow_run_id:
        payload["run_id"] = row.workflow_run_id
    if case_ids:
        payload["case_id"] = case_ids[0]
    trail.append(session, payload)


def _text_id(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def proposal_case_ids(params: Any) -> List[str]:
    """The cases a row names itself: ``case_ids`` in order, else the one ``case_id``
    rows filed before a proposal could be shared."""
    params = params if isinstance(params, dict) else {}
    listed = params.get("case_ids")
    if isinstance(listed, list):
        ids = [one for one in map(_text_id, listed) if one]
        if ids:
            return list(dict.fromkeys(ids))
    direct = _text_id(params.get("case_id"))
    return [direct] if direct else []


def _may_name_case(case_id: str):
    """The SQL clause for the rows that could link to ``case_id`` by any of its
    links: its own case list, a case, the run's, the investigation's, or an alert.
    ``_case_ids_for_action`` decides among them in Python."""
    params = ApprovalActionRow.parameters
    return or_(
        params["case_ids"].contains([case_id]),
        params["case_id"].astext == case_id,
        ApprovalActionRow.workflow_run_id.in_(
            select(WorkflowRun.run_id).where(
                WorkflowRun.trigger_context["case_id"].astext == case_id
            )
        ),
        params["investigation_id"].astext.in_(
            select(Investigation.investigation_id).where(
                Investigation.case_id == case_id
            )
        ),
        # An alert of the action's is on this case.
        text(
            "EXISTS (SELECT 1 FROM jsonb_array_elements_text("
            "CASE WHEN jsonb_typeof(approval_actions.evidence) = 'array' "
            "THEN approval_actions.evidence ELSE '[]'::jsonb END) AS e(v) "
            "JOIN case_findings cf ON cf.finding_id = e.v "
            "WHERE cf.case_id = :case_id)"
        ).bindparams(case_id=case_id),
    )


def _case_ids_for_action(
    action: PendingAction,
    runs: Dict[str, Any],
    investigations: Dict[str, Optional[str]],
    evidence_cases: Optional[Dict[str, str]] = None,
    edges: Optional[merges.Edges] = None,
) -> List[str]:
    """The action's cases, first the one that asked, in the order #1301 settled.
    Later sources fill a gap only, and name one case. With ``edges`` (``needs_you``),
    a run's case is the one its wait now belongs to after any merge (#7080);
    other readers keep the case the run named."""
    params = action.parameters if isinstance(action.parameters, dict) else {}
    direct = proposal_case_ids(params)
    if direct:
        return direct
    if action.workflow_run_id:
        ctx = runs.get(action.workflow_run_id) or {}
        from_run = _text_id(ctx.get("case_id")) if isinstance(ctx, dict) else None
        if from_run:
            if edges and ctx.get("_started_at"):
                return [merges.follow(edges, from_run, ctx["_started_at"])[1]]
            return [from_run]
    investigation_id = _text_id(params.get("investigation_id"))
    if investigation_id:
        from_investigation = _text_id(investigations.get(investigation_id))
        if from_investigation:
            return [from_investigation]
    # An approval that names only alert ids (a retired responder's, or one from
    # the create_approval_action tool) has no case link but the alerts' own.
    for finding_id in _evidence_ids(action):
        found = (evidence_cases or {}).get(finding_id)
        if found:
            return [found]
    return []


def case_ids_for(action: PendingAction) -> List[str]:
    """One action's cases, resolved as ``needs_you`` resolves them."""
    lookups = _case_lookups([action])
    return _case_ids_for_action(action, *lookups[:3])


def record_response(action: PendingAction) -> None:
    """A decision on ``action`` is the first response of each case it is on now (#7488).

    Called once the decision has committed, each case in its own transaction, so no
    case lock is taken under the row's and a failure never undoes the decision. Only
    a person's or agent's decision or a release under the ceiling calls this, never
    Vigil's own endings (expiry, a withdrawal with its run, a settlement by close).
    """
    from core.cases.case_sla_service import CaseSLAService

    try:
        case_ids = case_ids_for(action)
    except Exception:  # noqa: BLE001
        logger.exception("could not resolve the cases of %s", action.action_id)
        return
    for case_id in case_ids:
        try:
            CaseSLAService().mark_response_complete(case_id)
        except Exception:  # noqa: BLE001
            logger.exception(
                "could not record the response of case %s for %s",
                case_id,
                action.action_id,
            )


def practice_action(action: PendingAction, session: Any = None) -> bool:
    """Whether ``action`` is on practice data (#7216): decided as any act, never
    carried out, and its decision teaches nothing. Reads in ``session`` when given."""
    from core.ingestion.sample_alerts import is_practice_action

    scope = (
        nullcontext(session)
        if session is not None
        else get_db_manager().session_scope()
    )
    params = action.parameters if isinstance(action.parameters, dict) else {}
    run_id = action.workflow_run_id or _text_id(params.get("run_id"))
    with scope as session:
        runs, investigations, evidence_cases = _case_lookups([action], session)[:3]
        cases = _case_ids_for_action(action, runs, investigations, evidence_cases)
        run = session.get(WorkflowRun, run_id) if run_id else None
        return is_practice_action(session, cases, run.trigger_context if run else None)


def on_case(actions: List[PendingAction], case_id: str) -> List[PendingAction]:
    """Of ``actions``, those on ``case_id``, resolved as ``needs_you`` resolves them."""
    lookups = _case_lookups(actions)
    return [a for a in actions if case_id in _case_ids_for_action(a, *lookups[:3])]


def _evidence_ids(action: PendingAction) -> List[str]:
    return [one for one in map(_text_id, action.evidence or []) if one]


def _case_lookups(
    actions: List[PendingAction],
    session: Any = None,
) -> tuple[
    Dict[str, Any], Dict[str, Optional[str]], Dict[str, str], set[str], Dict[str, str]
]:
    """What those actions can name: run trigger contexts, investigation case ids,
    the newest case of each stored alert in their evidence, those alerts, and the
    status of every case any of them names. Reads in ``session`` when given, so
    a caller's own uncommitted writes are seen."""
    run_ids = {action.workflow_run_id for action in actions if action.workflow_run_id}
    investigation_ids: set[str] = set()
    case_ids: set[str] = set()
    for action in actions:
        params = action.parameters if isinstance(action.parameters, dict) else {}
        investigation_id = _text_id(params.get("investigation_id"))
        if investigation_id:
            investigation_ids.add(investigation_id)
        case_ids.update(proposal_case_ids(params))
    evidence_ids = {one for action in actions for one in _evidence_ids(action)}
    runs: Dict[str, Any] = {}
    investigations: Dict[str, Optional[str]] = {}
    evidence_cases: Dict[str, str] = {}
    stored: set[str] = set()
    statuses: Dict[str, str] = {}
    if not run_ids and not investigation_ids and not evidence_ids and not case_ids:
        return runs, investigations, evidence_cases, stored, statuses
    scope = (
        nullcontext(session)
        if session is not None
        else get_db_manager().session_scope()
    )
    with scope as session:
        if run_ids:
            rows = session.query(WorkflowRun).filter(WorkflowRun.run_id.in_(run_ids))
            for row in rows:
                ctx = row.trigger_context
                # Its start, for where a merge sends it (``merges.follow``).
                runs[row.run_id] = {
                    **(ctx if isinstance(ctx, dict) else {}),
                    "_started_at": _naive(row.started_at) or datetime.min,
                }
                from_run = _text_id(runs[row.run_id].get("case_id"))
                if from_run:
                    case_ids.add(from_run)
        if investigation_ids:
            rows = session.query(Investigation).filter(
                Investigation.investigation_id.in_(investigation_ids)
            )
            for row in rows:
                investigations[row.investigation_id] = row.case_id
                if _text_id(row.case_id):
                    case_ids.add(_text_id(row.case_id))
        if evidence_ids:
            stored = {
                fid
                for (fid,) in session.query(Finding.finding_id).filter(
                    Finding.finding_id.in_(evidence_ids)
                )
            }
            rows = (
                session.query(case_findings.c.finding_id, Case.case_id, Case.updated_at)
                .join(Case, Case.case_id == case_findings.c.case_id)
                .filter(case_findings.c.finding_id.in_(evidence_ids))
                .all()
            )
            # The newest case, as alert_outcomes._cases_for picks it.
            newest: Dict[str, tuple] = {}
            for finding_id, linked, updated_at in rows:
                key = (updated_at, linked)
                if finding_id not in newest or key > newest[finding_id]:
                    newest[finding_id] = key
            evidence_cases = {fid: key[1] for fid, key in newest.items()}
            case_ids.update(evidence_cases.values())
        if case_ids:
            statuses = dict(
                session.query(Case.case_id, Case.status).filter(
                    Case.case_id.in_(case_ids)
                )
            )
    return runs, investigations, evidence_cases, stored, statuses


# ---- Restricted cases (#4359) ----------------------------------------------
# An action is on the cases case_ids_for resolves. One the caller can't read is
# a placeholder on every read and not found on a decision. A reader is told
# when no reader of its case can decide it: it waits for one.

RESTRICTED_TITLE = "An action on a restricted case"
WAITING_FOR_READER = (
    "Waiting: no one who can read its case can approve it. "
    "Add a reader who holds approval rights."
)
DECIDE_PERMISSION = "ai_decisions.approve"


def _restricted_cases(case_ids: set[str]) -> tuple[set[str], Dict[str, List[str]]]:
    """Of ``case_ids``: the ones the caller can't read, and each restricted
    case's readers: the named principals and the members of named teams."""
    if not case_ids:
        return set(), {}
    from core.auth.permissions import case_read_clause, case_restricted
    from core.storage.models import TeamMembership

    with get_db_manager().session_scope() as session:
        hidden = {
            cid
            for (cid,) in session.query(Case.case_id).filter(
                Case.case_id.in_(case_ids), ~case_read_clause()
            )
        }
        rows = [
            row
            for row in session.query(
                Case.case_id, Case.reader_principal_ids, Case.reader_team_ids
            ).filter(Case.case_id.in_(case_ids - hidden))
            if case_restricted(row)
        ]
        team_ids = {team for row in rows for team in row.reader_team_ids or []}
        members: Dict[str, List[str]] = {}
        if team_ids:
            for team, principal in session.query(
                TeamMembership.team_id, TeamMembership.principal_id
            ).filter(TeamMembership.team_id.in_(team_ids)):
                members.setdefault(team, []).append(principal)
        readers = {
            row.case_id: list(row.reader_principal_ids or [])
            + [p for team in row.reader_team_ids or [] for p in members.get(team, [])]
            for row in rows
        }
    return hidden, readers


def _deciders(principal_ids: set[str]) -> set[str]:
    """Those principals that are active accounts holding the decide permission."""
    if not principal_ids:
        return set()
    from core.auth.permissions import missing_permission
    from core.storage.models import User

    with get_db_manager().session_scope() as session:
        return {
            principal
            for user_id, principal in session.query(
                User.user_id, User.principal_id
            ).filter(User.principal_id.in_(principal_ids), User.is_active.is_(True))
            if missing_permission(user_id, DECIDE_PERMISSION, session) is None
        }


def _placeholder(action: PendingAction) -> PendingAction:
    """What a non-reader sees: that an action exists, and its state."""
    return PendingAction(
        action_id=action.action_id,
        action_type="",
        title=RESTRICTED_TITLE,
        description="",
        target="",
        confidence=None,
        reason="",
        evidence=[],
        created_at=action.created_at,
        created_by="",
        requires_approval=action.requires_approval,
        status=action.status,
        approved_at=action.approved_at,
        parameters={},
        reversibility=action.reversibility,
        held=action.held,
        restricted=True,
        disposition=action.disposition,
        can_carry_out=action.can_carry_out,
    )


def screen_actions(
    actions: List[PendingAction],
    resolved: Optional[Dict[str, List[str]]] = None,
) -> List[PendingAction]:
    """``actions`` as the caller may see them; ``resolved`` is each action's
    cases when already worked out."""
    if resolved is None:
        lookups = _case_lookups(actions)
        resolved = {a.action_id: _case_ids_for_action(a, *lookups[:3]) for a in actions}
    attach_reviews(actions, resolved)
    hidden, readers = _restricted_cases(
        {cid for ids in resolved.values() for cid in ids}
    )
    pending = {
        a.action_id: a
        for a in actions
        if a.status == ActionStatus.PENDING.value
        and not hidden.intersection(resolved.get(a.action_id, []))
    }
    able = _deciders(
        {
            p
            for a in pending.values()
            for cid in resolved.get(a.action_id, [])
            for p in readers.get(cid, [])
        }
    )
    attach_answerers(
        [a for a in actions if not hidden.intersection(resolved.get(a.action_id, []))],
        resolved,
    )
    shown = []
    for action in actions:
        cases = resolved.get(action.action_id, [])
        if hidden.intersection(cases):
            shown.append(_placeholder(action))
            continue
        if action.action_id in pending and any(
            cid in readers and not able.intersection(readers[cid]) for cid in cases
        ):
            action.waiting = WAITING_FOR_READER
        shown.append(action)
    return shown


def screen_action(action: Optional[PendingAction]) -> Optional[PendingAction]:
    return None if action is None else screen_actions([action])[0]


def may_decide(action: PendingAction) -> bool:
    """Whether the caller may read every case the action is on."""
    hidden, _readers = _restricted_cases(set(case_ids_for(action)))
    return not hidden


def _refuse_unreadable(row: ApprovalActionRow) -> None:
    if not may_decide(_row_to_pending(row)):
        logger.warning("Action %s is on a restricted case: refused", row.action_id)
        raise ActionNotFound(row.action_id)


def _kind_for_action(action: PendingAction) -> str:
    params = action.parameters if isinstance(action.parameters, dict) else {}
    checkpoint = params.get("checkpoint_id")
    if isinstance(checkpoint, str):
        checkpoint = checkpoint.strip()
    if checkpoint:
        return "checkpoint"
    # Approving it runs a tool: it carries one, or a containment resolved to one.
    containment = params.get("containment")
    runs = runs_here(params) or (
        isinstance(containment, dict) and bool(containment.get("candidates"))
    )
    # Nothing executes it once approved, so it is advice, not a decision.
    if (
        not action.workflow_run_id
        and not runs
        and action.action_type not in ROLLOUT_ACTION_TYPES
        and action.action_type != OPEN_FIX
    ):
        return "recommendation"
    return "approval"


def _checkpoint_fields(action: PendingAction) -> Dict[str, Any]:
    """What a checkpoint's decision block shows beyond its title.

    The checkpoint id ties the item to the run's own open checkpoint, so a page
    reading both can tell the question it is showing has been answered. For a
    hypothesis approval, the explanations being approved, each with where it came
    from: the benign one is the claim the others are tested against.
    """
    params = action.parameters if isinstance(action.parameters, dict) else {}
    checkpoint = params.get("checkpoint_id")
    tool, args = params.get("tool"), params.get("args")
    fields: Dict[str, Any] = {
        "checkpoint_id": checkpoint if isinstance(checkpoint, str) else None,
        "checkpoint_class": params.get("checkpoint_class") or None,
        "hypotheses": [],
        # A gated call's tool and the exact arguments approving it releases: the
        # invoke door runs only these, so the card must show them.
        "tool": tool if isinstance(tool, str) and tool else None,
        "args": args if isinstance(args, str) else None,
    }
    listed = params.get("hypotheses")
    if isinstance(listed, list):
        fields["hypotheses"] = [
            {
                "hypothesis_id": str(one.get("hypothesis_id") or ""),
                "statement": str(one.get("statement") or ""),
                "provenance": str(one.get("provenance") or ""),
            }
            for one in listed
            if isinstance(one, dict) and one.get("statement")
        ]
    return fields


# How a hunt says it is waiting on a checkpoint rather than stopped at a limit: the
# reason its worker posts (services/agent plugins/hunt book.ts suspendedBecause and
# its "awaiting " park reason). A checkpoint wait is already an approval row.
_CHECKPOINT_WAITS = ("waiting for your approval", "awaiting ")

# Kinds whose run parks at its own limits and takes Keep going (an extend directive).
_EXTENDABLE_KINDS = ("hunt", "adjudicate")

PARKED_TITLE = "Keep the hunt going?"


# A blocked run waits on something only a person can change, so it sits after the
# alarms and asks and before a run that did not settle (_KIND_RANK not_settled = 5).
_BLOCKED_RANK = 4.5
BLOCKED_TITLE = "Run blocked: {tool} was refused"
# The recorded refusal's own words, as the failed call's result carries them.
_REFUSAL = r"failed: denied -- ([^\n]*)"
_STOP_ON = "Stop is on, so Vigil is taking no action until it is lifted"


def _home_case(
    edges: merges.Edges, case_id: Optional[str], started: Optional[datetime]
) -> Optional[str]:
    """The case a run's wait belongs to: the one it ran on, or where merges sent it."""
    if not case_id:
        return None
    return merges.follow(edges, case_id, _naive(started) or datetime.min)[1]


def _blocked_runs(
    pending_runs: set[str], edges: merges.Edges
) -> Dict[str, Dict[str, Any]]:
    """Live runs whose last recorded call was refused, by run id.

    Read off the ledger, not the row: a run that gets past the block stops being
    listed at its next call that is not refused, whatever its row still says. One
    refused again on a recheck is the same run, so it is listed once. Nothing
    records when it was first blocked at this step, so no wait is shown. A run on
    a closed or deleted case, or with a pending approval, is not listed. A run
    whose case was merged is listed under the case it ended up on (#7080).
    """
    stmt = text(
        "SELECT r.run_id, r.trigger_context->>'case_id', r.trigger_context->>'run_kind',"
        "  r.started_at, c.payload->>'tool', substring(c.payload->>'result' from :refusal) "
        "FROM workflow_runs r "
        "JOIN LATERAL (SELECT e.seq, e.payload FROM agent_events e "
        "  WHERE e.run_id = CASE WHEN r.run_id ~ '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' "
        "    THEN CAST(r.run_id AS uuid) END AND e.kind = 'call' "
        "  ORDER BY e.seq DESC LIMIT 1) c ON c.payload->>'failure' = 'denied' "
        "  AND NOT EXISTS (SELECT 1 FROM agent_events k WHERE k.kind = 'checkpoint' "
        "    AND k.seq > c.seq AND k.run_id = CASE WHEN r.run_id ~ "
        "'^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' THEN CAST(r.run_id AS uuid) END) "
        "WHERE r.deleted_at IS NULL AND r.status = ANY(:live) "
        "AND NOT EXISTS (SELECT 1 FROM agent_events t WHERE t.kind = 'terminal' "
        "  AND t.run_id = CASE WHEN r.run_id ~ '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' "
        "    THEN CAST(r.run_id AS uuid) END) "
        "ORDER BY r.started_at"
    ).bindparams(bindparam("live", type_=ARRAY(String())))
    db = get_db_manager()
    with db.session_scope() as session:
        rows = session.execute(
            stmt, {"live": list(LIVE_RUN_STATUSES), "refusal": _REFUSAL}
        ).all()
        homes = {
            run_id: _home_case(edges, _text_id(raw_case), started)
            for run_id, raw_case, _kind, started, *_rest in rows
        }
        cases = set(homes.values()) - {None}
        # Only a case that is there and open takes a run.
        open_cases = (
            {
                case_id
                for (case_id,) in session.query(Case.case_id).filter(
                    Case.case_id.in_(sorted(cases)), Case.status != CLOSED
                )
            }
            if cases
            else set()
        )
    found: Dict[str, Dict[str, Any]] = {}
    for run_id, raw_case, _kind, started, tool, detail in rows:
        case_id = homes[run_id]
        if run_id in pending_runs or (case_id and case_id not in open_cases):
            continue
        found[run_id] = {
            "run_id": run_id,
            "case_id": case_id,
            "tool": (tool or "").strip() or "a tool call",
            "detail": (detail or "").strip(),
            "started": _iso_utc(started) if started else "",
        }
    return found


def _capital(text_: str) -> str:
    """Capitalised, unless it opens on a tool's own name (``isolate_host is ...``)."""
    return text_ if "_" in text_.split(" ", 1)[0] else text_[:1].upper() + text_[1:]


def _blocked_item(one: Dict[str, Any]) -> Dict[str, Any]:
    detail = one["detail"]
    if detail == STOPPED:
        detail = _STOP_ON
    case_id = one["case_id"]
    return {
        "kind": "blocked",
        "source_id": one["run_id"],
        "title": BLOCKED_TITLE.format(tool=one["tool"]),
        "reason": _capital(detail) if detail else "No reason was recorded.",
        # Nothing records when it was first blocked at this step, and the latest
        # recheck is not that.
        "created_at": "",
        "reversibility": REVERSIBLE,
        "case_id": case_id,
        "case_ids": [case_id] if case_id else [],
        "finding_id": None,
        "run_id": one["run_id"],
        "checkpoint_id": None,
        "checkpoint_class": None,
        "hypotheses": [],
        "_started": one["started"],
        "_rank": _BLOCKED_RANK,
    }


def _parked_runs(
    pending_runs: set[str], blocked: Dict[str, Dict[str, Any]], edges: merges.Edges
) -> List[Dict[str, Any]]:
    """Hunts stopped at a limit -- turns, time or budget -- and waiting on a person,
    and every blocked run.

    Nothing else asks for them: there is no approval row behind a parked hunt, so
    the case read "Needs you 0" while it sat there. A run with a pending approval
    is that approval's, and a run waiting on a checkpoint is not at a limit. A
    blocked hunt is shown as blocked: Keep going cannot lift a refusal. A hunt on
    a merged case is listed under the case it ended up on (#7080).
    """
    db = get_db_manager()
    with db.session_scope() as session:
        rows = (
            session.query(WorkflowRun)
            .filter(WorkflowRun.status == "paused")
            .filter(WorkflowRun.deleted_at.is_(None))
            .order_by(WorkflowRun.started_at.asc())
            .all()
        )
        found = []
        for row in rows:
            ctx = row.trigger_context if isinstance(row.trigger_context, dict) else {}
            reason = (row.reason or "").strip()
            if row.run_id in pending_runs or not reason or row.run_id in blocked:
                continue
            if ctx.get("run_kind") not in _EXTENDABLE_KINDS:
                continue
            if reason.lower().startswith(_CHECKPOINT_WAITS):
                continue
            case_id = _home_case(edges, _text_id(ctx.get("case_id")), row.started_at)
            found.append(
                {
                    "kind": "parked",
                    "source_id": row.run_id,
                    "title": PARKED_TITLE,
                    "reason": reason[:1].upper() + reason[1:],
                    # Nothing records when it parked, and its start is not that.
                    "created_at": "",
                    "reversibility": REVERSIBLE,
                    "case_id": case_id,
                    "case_ids": [case_id] if case_id else [],
                    "finding_id": None,
                    "run_id": row.run_id,
                    "checkpoint_id": None,
                    "checkpoint_class": None,
                    "hypotheses": [],
                    # The start is not when it parked; it only orders the ask.
                    "_started": _iso_utc(row.started_at) if row.started_at else "",
                }
            )
    return found + [_blocked_item(one) for one in blocked.values()]


def _restricted_item(action: PendingAction, kind: str) -> Dict[str, Any]:
    return {
        "kind": kind,
        "source_id": action.action_id,
        "title": RESTRICTED_TITLE,
        "reason": "",
        "created_at": action.created_at,
        "reversibility": action.reversibility,
        "case_id": None,
        "case_ids": [],
        "finding_id": None,
        "run_id": None,
        "checkpoint_id": None,
        "checkpoint_class": None,
        "hypotheses": [],
        "tool": None,
        "args": None,
        "restricted": True,
    }


# Asks sit after alarms and before a run that did not settle (#6504). Within a
# kind the oldest finish comes first, so a later run of the same kind never buries it.
_ASK_RANK = 4
# Words the review can ask for (services/agent/contracts/events.ts DISPOSITIONS).
# Any other asked word is a held alarm whose call could not be read.
_KNOWN_ASKED = frozenset(
    {
        "malicious",
        "suspicious",
        "benign",
        "false_positive",
        "blocked_attempt",
        "inconclusive",
        "needs_review",
    }
)
_ALARM_CALLS = frozenset({"malicious", "suspicious"})
_DISMISSAL_CALLS = frozenset({"benign", "false_positive", "blocked_attempt"})
_HELD_CHECKS = frozenset(
    {
        "held",
        "held_by_cap",
        "held_by_bar",
        "held_by_merge",
        # A person's conclusion a merge brought, unchosen (#7168).
        "held_by_merged_conclusion",
    }
)
# Group 2, every declared outcome except a run that completed.
_NOT_SETTLED = frozenset(outcome for outcome in RUN_OUTCOMES if outcome != "completed")
# sign_in_runs stops a run as this actor. It is not a person, even if a username matches.
_SYSTEM_STOP = "system"
_INVESTIGATE = "investigate"
# Held alarm whose asked word is not a known call: ahead of a held call we can name,
# still behind an upheld one. The backfill stores that word as "unknown".
_KIND_RANK = {
    "alarm_upheld": 0,
    "alarm_held_unknown": 1,
    "alarm_held_malicious": 2,
    "alarm_held_suspicious": 3,
    # A proven hypothesis (#7022): first of the unsettled, behind an interrupted run.
    "hypothesis_proven": 4.9,
    "not_settled": 5,
    "held_benign": 6,
    "held_blocked": 7,
    # An agent's waiting close, one decision for a person (#7152).
    "ready_to_close": 7.5,
    "held_close": 8,
    # A containment whose test failed (#7678), ahead of a review.
    "containment_test_failed": 8.9,
    # A containment with no end time, due for a person's review (#7015): last.
    "containment_review": 9,
}
# A not_settled run the emergency Stop interrupted, ahead of the rest of that group.
_INTERRUPTED_RANK = 4
# Set on a hunt's or adjudication's ending at delivery when its record proved a
# hypothesis and handed none off (completion_notice._hypothesis_outcome, #7022). A
# run delivered before that has none, so it is never listed.
PROVEN_MARK = "hypothesis_proven"
PROVEN_LEAD = "A hypothesis was proven"
_HYPOTHESIS_KINDS = ("hunt", "adjudicate")
# The kinds that tell the case's owner or team once (#7022). An upheld malicious
# call is the confirmed attack's own alarm (case_alarm.confirm), not one of these.
LESSER_KINDS = frozenset(
    {
        "alarm_upheld",
        "alarm_held_malicious",
        "alarm_held_suspicious",
        "hypothesis_proven",
    }
)


def _ending_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()


def _sentence(lead: str, detail: str) -> str:
    """The group in plain words, then the run's own reason."""
    detail = detail.strip()
    if not detail:
        return lead
    return f"{lead}{'; ' if ':' in lead else ': '}{detail}"


def _call_word(word: str) -> str:
    if word == "false_positive":
        return "a false positive"
    if word == "blocked_attempt":
        return "a blocked attempt"
    return word


def _outcome_lead(outcome: str) -> str:
    """The group in plain words for a declared outcome that did not complete."""
    if outcome == "failed":
        return "Run failed"
    if outcome == "aborted":
        return "Run aborted"
    if outcome == "data_starved":
        return "The run could not see its data"
    if outcome == "budget_exhausted":
        return "The run ran out of budget"
    if outcome == "abandoned":
        return "The run was abandoned"
    return "Run failed"


def _row_outcome(status: str, outcome: Optional[str]) -> Optional[str]:
    """How the row says the run ended, when that is a group-2 outcome.

    A cancelled run with no outcome was aborted. A failed status with none was
    a failure before the run started.
    """
    if outcome in _NOT_SETTLED:
        return outcome
    if status == "failed":
        return "failed"
    if status == "cancelled":
        return "aborted"
    return None


def review_of_run(row: Optional[Any]) -> str:
    """How a stored run's review stands: held, upheld, none, running, or unreadable.

    ``row`` is the run's stored row (status, run_kind or trigger_context, ending)
    or nothing. A missing row, or an ending that is not a dict, is unreadable
    and never upheld. Held is an ending that stored ``asked``. Upheld is
    ``review == "upheld"``, or an investigate run stored before that word with
    disposition malicious or suspicious and no ``asked``.
    """
    if row is None:
        return "unreadable"
    if not isinstance(row, dict):
        row = {
            "status": getattr(row, "status", None),
            "outcome": getattr(row, "outcome", None),
            "run_kind": getattr(row, "run_kind", None),
            "ending": getattr(row, "ending", None),
            "trigger_context": getattr(row, "trigger_context", None),
        }
    status = row.get("status") or ""
    if status in LIVE_RUN_STATUSES:
        return "running"
    ending = row.get("ending")
    if not isinstance(ending, dict):
        return "unreadable"
    if _ending_text(ending.get("asked")):
        return "held"
    if _ending_text(ending.get("review")).lower() == "upheld":
        return "upheld"
    kind = row.get("run_kind") or (row.get("trigger_context") or {}).get("run_kind")
    disposition = _ending_text(ending.get("disposition")).lower()
    if kind == _INVESTIGATE and disposition in _ALARM_CALLS:
        return "upheld"
    return "none"


def review_of_run_id(run_id: str) -> str:
    """``review_of_run`` of the stored row named by ``run_id``."""
    from core.workflows.workflow_run_service import WorkflowRunService

    try:
        return review_of_run(WorkflowRunService().get_run(run_id))
    except Exception:  # noqa: BLE001 — unread is never upheld
        logger.exception("could not read the review of run %s", run_id)
        return "unreadable"


def _filer_run_id(action: PendingAction) -> Optional[str]:
    """The run that filed this request: the checkpoint column, else the proposal's run."""
    params = action.parameters if isinstance(action.parameters, dict) else {}
    return action.workflow_run_id or _text_id(params.get("run_id"))


def _held_fields(row: Any) -> Dict[str, Any]:
    """asked, because, and contradicted from a held run's stored ending."""
    ending = (
        row.get("ending") if isinstance(row, dict) else getattr(row, "ending", None)
    )
    ending = ending if isinstance(ending, dict) else {}
    because = _ending_text(ending.get("held_because"))
    return {
        "asked": _ending_text(ending.get("asked")) or None,
        "because": because or None,
        "contradicted": because.startswith("the review was overturn"),
    }


def _join_run_ids(
    action_id: str, case_ids: List[str], activities: Dict[str, List[Any]]
) -> List[str]:
    """Runs that joined this request: ``_note_shared`` notes with this action_id."""
    found: List[str] = []
    seen: set[str] = set()
    for case_id in case_ids:
        for activity in activities.get(case_id) or []:
            if not isinstance(activity, dict):
                continue
            if activity.get("activity_type") != "action_already_requested":
                continue
            details = (
                activity.get("details")
                if isinstance(activity.get("details"), dict)
                else {}
            )
            if details.get("action_id") != action_id:
                continue
            run_id = _text_id(details.get("run_id"))
            if run_id and run_id not in seen:
                seen.add(run_id)
                found.append(run_id)
    return found


def _review_of_action(
    action: PendingAction,
    runs: Dict[str, Any],
    join_ids: List[str],
) -> Dict[str, Any]:
    """The review a person reads on this request: filer, then any joining run."""
    filer_id = _filer_run_id(action)
    filer = runs.get(filer_id) if filer_id else None
    filer_state = review_of_run(filer) if filer_id else "none"
    held = _held_fields(filer) if filer_state == "held" else {}
    upheld_id = filer_id if filer_state == "upheld" else None
    if upheld_id is None:
        for run_id in join_ids:
            if run_id == filer_id:
                continue
            if review_of_run(runs.get(run_id)) == "upheld":
                upheld_id = run_id
                break
    if upheld_id:
        return {"state": "upheld", "run_id": upheld_id, **held}
    packed: Dict[str, Any] = {"state": filer_state}
    packed.update(held)
    return packed


def attach_reviews(
    actions: List[PendingAction],
    resolved: Optional[Dict[str, List[str]]] = None,
) -> None:
    """Set ``review`` on each action from the filer run and joining notes."""
    if not actions:
        return
    if resolved is None:
        lookups = _case_lookups(actions)
        resolved = {
            action.action_id: _case_ids_for_action(action, *lookups[:3])
            for action in actions
        }
    case_ids = {cid for ids in resolved.values() for cid in ids}
    activities: Dict[str, List[Any]] = {}
    if case_ids:
        with get_db_manager().session_scope() as session:
            for case_id, rows in session.execute(
                select(Case.case_id, Case.activities).where(Case.case_id.in_(case_ids))
            ):
                activities[case_id] = list(rows or [])
    join_of = {
        action.action_id: _join_run_ids(
            action.action_id, resolved.get(action.action_id, []), activities
        )
        for action in actions
    }
    run_ids = {
        run_id
        for action in actions
        for run_id in [_filer_run_id(action), *join_of[action.action_id]]
        if run_id
    }
    runs: Dict[str, Any] = {}
    if run_ids:
        with get_db_manager().session_scope() as session:
            for row in session.execute(
                select(WorkflowRun).where(WorkflowRun.run_id.in_(run_ids))
            ).scalars():
                runs[row.run_id] = WorkflowRunSchema.dump(row)
    for action in actions:
        action.review = _review_of_action(action, runs, join_of[action.action_id])


def review_words(review: Optional[Dict[str, Any]]) -> str:
    """The same words the console shows for a review object."""
    if not isinstance(review, dict):
        return ""
    state = review.get("state")
    asked = _ending_text(review.get("asked"))
    because = _ending_text(review.get("because"))
    held_bits = []
    if asked or because or review.get("contradicted"):
        held_bits.append(f"Held: asked {asked}" if asked else "Held")
        if because:
            held_bits.append(because)
        if review.get("contradicted"):
            held_bits.append("The review contradicted it")
    held = ". ".join(held_bits)
    if state == "held":
        return held or "Held"
    if state == "upheld":
        run_id = _ending_text(review.get("run_id"))
        named = f"Upheld, run {run_id}" if run_id else "Upheld"
        return f"{named}. {held}" if held else named
    if state == "none":
        return "No review"
    if state == "running":
        return "The run is still running"
    if state == "unreadable":
        return "Ending unreadable"
    return ""


def _classify_run(run: "_GroupedRun", people: set[str]) -> Optional[Dict[str, Any]]:
    """The one group this finished run puts its case in, or none.

    A person who stopped it left no wait. A hunt, forensic or chat run says
    nothing by its disposition; a failure on the row still does. Only an
    investigate run declares a disposition.
    """
    ending = run.ending if isinstance(run.ending, dict) else {}
    asked = _ending_text(ending.get("asked")).lower()
    disposition = _ending_text(ending.get("disposition")).lower()
    if _person_stop(run, people):
        return None
    held_because = _ending_text(ending.get("held_because"))
    score = run.step_score if isinstance(run.step_score, dict) else {}
    check = score.get("check") if isinstance(score.get("check"), str) else ""
    score_reason = score.get("reason")
    stored = score_reason.strip() if isinstance(score_reason, str) else ""
    if not stored and score_reason not in (None, ""):
        stored = str(score_reason).strip()
    investigate = run.run_kind == _INVESTIGATE
    # A waiting close is its case's Ready to close item, or nothing yet (#7152).
    from core.workflows.run_bridge_router import KEPT_OPEN, _waiting

    if _waiting(score):
        return None
    # A close a person answered with Keep open is not asked about again.
    if check == "dropped" and stored == KEPT_OPEN:
        return None

    def pack(kind: str, group: str, lead: str, detail: str) -> Dict[str, Any]:
        return {
            "kind": kind,
            "group": group,
            "reason": _sentence(lead, detail),
            "lead": lead,
            "rank": _KIND_RANK[kind],
        }

    if (
        run.run_kind in _HYPOTHESIS_KINDS
        and _ending_text(ending.get(PROVEN_MARK)) == "true"
    ):
        return pack("hypothesis_proven", "not_settled", PROVEN_LEAD, run.reason)
    if _emergency_stop(run) and not asked:
        # The emergency Stop interrupted it (#7021): it waits to be started again,
        # ahead of the case's other unsettled runs, which it was meant to settle.
        who = _ending_text(ending.get("stopped_by")) or "someone"
        at = run.finished_at.strftime("%Y-%m-%d %H:%M UTC") if run.finished_at else ""
        # Short: Home clamps the reason to two lines, and who and when must show.
        said = pack("not_settled", "not_settled", f"Emergency Stop by {who}", at)
        said["interrupted"], said["rank"] = True, _INTERRUPTED_RANK
        return said
    if investigate and asked:
        if asked == "malicious":
            return pack(
                "alarm_held_malicious",
                "alarm",
                "Held: the agent concluded malicious",
                held_because,
            )
        if asked == "suspicious":
            return pack(
                "alarm_held_suspicious",
                "alarm",
                "Held: the agent concluded suspicious",
                held_because,
            )
        if asked not in _KNOWN_ASKED:
            return pack(
                "alarm_held_unknown",
                "alarm",
                "Held: the word the agent asked for could not be read",
                held_because,
            )
        if asked in ("benign", "false_positive"):
            return pack(
                "held_benign",
                "held_dismissal",
                f"Held: the agent concluded {_call_word(asked)}",
                held_because,
            )
        if asked == "blocked_attempt":
            return pack(
                "held_blocked",
                "held_dismissal",
                "Held: the agent concluded a blocked attempt",
                held_because,
            )
        if asked == "inconclusive":
            return pack("not_settled", "not_settled", "Run inconclusive", held_because)
        if asked == "needs_review":
            return pack("not_settled", "not_settled", "Needs review", held_because)
    if investigate and disposition in _ALARM_CALLS and review_of_run(run) == "upheld":
        return pack(
            "alarm_upheld",
            "alarm",
            f"Upheld: the agent concluded {_call_word(disposition)}",
            run.reason,
        )
    if investigate and disposition == "inconclusive":
        return pack("not_settled", "not_settled", "Run inconclusive", run.reason)
    if investigate and disposition == "needs_review":
        return pack("not_settled", "not_settled", "Needs review", run.reason)
    if investigate and disposition in _DISMISSAL_CALLS:
        # A stored close ended outside every group. A held check is the close
        # that was left for a person; no check at all is a dismissal still open.
        if check == "closed":
            return None
        if check == "held_by_merged_conclusion" and stored:
            # Names both conclusions (#7168).
            return pack("held_close", "held_dismissal", "Held", stored)
        if check in _HELD_CHECKS:
            return pack(
                "held_close", "held_dismissal", "Close held", stored or run.reason
            )
        said = pack("held_close", "held_dismissal", "Close left open", run.reason)
        said["bare"] = True  # no check stored: nothing was decided but the close
        return said
    if investigate and disposition:
        # A word this read does not know still waits. Dropping it would hide the case.
        return pack("not_settled", "not_settled", "Needs review", run.reason)
    outcome = _row_outcome(run.status, run.outcome)
    if outcome:
        return pack("not_settled", "not_settled", _outcome_lead(outcome), run.reason)
    if (
        investigate
        and not disposition
        and (run.status == "completed" or run.outcome == "completed")
    ):
        return pack(
            "not_settled",
            "not_settled",
            "The run completed with no disposition",
            run.reason,
        )
    return None


def lesser_need(run_id: str) -> Optional[tuple[str, str]]:
    """``(kind, lead)`` when this ended run puts its case in Needs you as a lesser
    alarm, by ``_classify_run``'s own rule; else None."""
    with get_db_manager().session_scope() as session:
        row = session.get(WorkflowRun, run_id)
        if row is None:
            return None
        ctx = row.trigger_context if isinstance(row.trigger_context, dict) else {}
        run = _GroupedRun(
            run_id=row.run_id,
            case_id=_text_id(ctx.get("case_id")) or "",
            title="",
            status=row.status,
            outcome=row.outcome,
            reason=row.reason or "",
            run_kind=ctx.get("run_kind") or "",
            ending=row.ending,
            step_score=row.step_score,
            started_at=_naive(row.started_at),
            finished_at=_naive(row.finished_at),
            closed_at=None,
        )
    said = _classify_run(run, _person_names([run]))
    if said is None or said["kind"] not in LESSER_KINDS:
        return None
    ending = run.ending if isinstance(run.ending, dict) else {}
    if (
        said["kind"] == "alarm_upheld"
        and _ending_text(ending.get("disposition")).lower() == "malicious"
    ):
        return None
    return said["kind"], said["lead"]


def _proven_caseless() -> List[Dict[str, Any]]:
    """Hunts and adjudications with no case whose record proved a hypothesis (#7022):
    one line each, built like ``_parked_runs``'s, and no case is opened."""
    case_key = WorkflowRun.trigger_context["case_id"].astext
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                WorkflowRun.run_id,
                WorkflowRun.workflow_name,
                WorkflowRun.finished_at,
            )
            .where(WorkflowRun.deleted_at.is_(None))
            .where(WorkflowRun.status == "completed")
            .where(or_(case_key.is_(None), case_key == ""))
            .where(WorkflowRun.ending[PROVEN_MARK].astext == "true")
            .where(
                WorkflowRun.trigger_context["run_kind"].astext.in_(_HYPOTHESIS_KINDS)
            )
            .where(
                or_(WorkflowRun.delivery.is_(None), WorkflowRun.delivery != "pending")
            )
        ).all()
    found = []
    for run_id, name, finished in rows:
        created = _iso_utc(finished) if finished else ""
        found.append(
            {
                "kind": "open_case",
                "group": "not_settled",
                "source_id": run_id,
                "title": name or "Hunt",
                "reason": PROVEN_LEAD,
                "created_at": created,
                "reversibility": REVERSIBLE,
                "case_id": None,
                "case_ids": [],
                "finding_id": None,
                "run_id": run_id,
                "checkpoint_id": None,
                "checkpoint_class": None,
                "hypotheses": [],
                "_ord": (_KIND_RANK["hypothesis_proven"], created or "\uffff", run_id),
            }
        )
    return found


def _emergency_stop(run: Any) -> bool:
    """The emergency Stop ended the run, as its ending records (#7021)."""
    ending = run.ending if isinstance(run.ending, dict) else {}
    return _ending_text(ending.get(EMERGENCY_STOP_MARK)) == "true"


def _person_stop(run: "_GroupedRun", people: set[str]) -> bool:
    """A person stopped this one run. A run the emergency Stop ended is not that."""
    ending = run.ending if isinstance(run.ending, dict) else {}
    stopped_by = _ending_text(ending.get("stopped_by"))
    if _emergency_stop(run):
        return False
    return bool(stopped_by and stopped_by != _SYSTEM_STOP and stopped_by in people)


def _listed_alarm(state: Optional[str]) -> bool:
    from core.cases import case_alarm

    return case_alarm.listed(state)


def _clears_case(run: "_GroupedRun", people: set[str]) -> bool:
    """A newer investigate run moves the case on when it completes with a
    disposition and closes the case, or ends outside every group.

    A person stopping it is not that. The stop is omitted from the list, and
    it does not clear an older run that still waits.
    """
    if run.run_kind != _INVESTIGATE or _person_stop(run, people):
        return False
    if run.status != "completed" and run.outcome != "completed":
        return False
    ending = run.ending if isinstance(run.ending, dict) else {}
    if not _ending_text(ending.get("disposition")):
        return False
    score = run.step_score if isinstance(run.step_score, dict) else {}
    if score.get("check") == "closed":
        return True
    return _classify_run(run, people) is None


@dataclass
class _GroupedRun:
    run_id: str
    case_id: str
    title: str
    status: str
    outcome: Optional[str]
    reason: str
    run_kind: str
    ending: Any
    step_score: Any
    started_at: Optional[datetime]
    finished_at: Optional[datetime]
    closed_at: Optional[datetime]
    assignee: Optional[str] = None
    investigation_id: Optional[str] = None
    # Set when a merge moved the run's wait onto ``case_id``: the case it ran
    # on, whether that case is gone, the merges it followed as
    # (case, entered, left, assignee), and the dates of the first and last.
    origin: Optional[str] = None
    origin_gone: bool = False
    hops: tuple = ()
    first_merge: Optional[datetime] = None
    merged_at: Optional[datetime] = None


def _case_runs(
    wanted: Optional[str], edges: Optional[merges.Edges] = None
) -> List[_GroupedRun]:
    """Finished and live runs on open cases, one query, each filed under the
    open case its wait now belongs to.

    A run goes with the first merge of its case made after it started, then
    with each later merge of the case it is on: ``case_id`` is where it ends
    up, ``origin`` the case it ran on. A closed or deleted source is read too.

    ``delivery`` pending is still being closed, so it is not an ending yet.
    Null delivery was written before that column and is already delivered.
    ``idx_workflow_runs_case_id`` is the case lookup.
    """
    if edges is None:
        with get_db_manager().session_scope() as session:
            edges = merges.edges(session)
    case_key = WorkflowRun.trigger_context["case_id"].astext
    kind_key = WorkflowRun.trigger_context["run_kind"].astext
    stmt = (
        select(
            WorkflowRun.run_id,
            WorkflowRun.status,
            WorkflowRun.outcome,
            WorkflowRun.reason,
            WorkflowRun.ending,
            WorkflowRun.step_score,
            WorkflowRun.started_at,
            WorkflowRun.finished_at,
            case_key.label("case_id"),
            kind_key.label("run_kind"),
            WorkflowRun.trigger_context["investigation_id"].astext.label(
                "investigation_id"
            ),
            Case.title,
            Case.status.label("case_status"),
            Case.assignee,
            CaseClosureInfo.closed_at,
        )
        .outerjoin(Case, Case.case_id == case_key)
        .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
        .where(WorkflowRun.deleted_at.is_(None))
        .where(or_(Case.status != CLOSED, case_key.in_(set(edges))))
        .where(or_(WorkflowRun.delivery.is_(None), WorkflowRun.delivery != "pending"))
    )
    if wanted:
        # Every case whose runs could end up on it, by any date.
        feeders = merges.merged_into(edges, wanted) | {wanted}
        stmt = stmt.where(case_key.in_(feeders))
    db = get_db_manager()
    with db.session_scope() as session:
        rows = session.execute(stmt).all()
        moved = []
        for row in rows:
            start, case_id = _naive(row.started_at) or datetime.min, _text_id(
                row.case_id
            )
            hops, current = merges.follow(edges, case_id or "", start)
            moved.append((hops, current))
        # The cases a merge touched: where each run ended up, and every one on the way.
        touched = {c for hops, _ in moved for c, _s, _l in hops} | {
            cur for hops, cur in moved if hops
        }
        known = {
            c.case_id: (c, closed)
            for c, closed in session.query(Case, CaseClosureInfo.closed_at)
            .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
            .filter(Case.case_id.in_(touched))
        }
        facts = {
            cid: (c.title, c.status, (c.assignee or "").strip() or None, _naive(closed))
            for cid, (c, closed) in known.items()
        }
    found = []
    for row, (hops, home) in zip(rows, moved):
        case_id = _text_id(row.case_id)
        if not case_id:
            continue
        title, assignee, closed_at = row.title, row.assignee, row.closed_at
        extra: Dict[str, Any] = {}
        if hops:
            if home not in facts or facts[home][1] == CLOSED:
                continue
            title, _status, assignee, closed_at = facts[home]
            extra = {
                "origin": case_id,
                "origin_gone": case_id not in facts,
                "hops": tuple(
                    (c, entered, left, (facts.get(c) or (0, 0, None))[2])
                    for c, entered, left in hops
                ),
                "first_merge": hops[0][2],
                "merged_at": hops[-1][2],
            }
            case_id = home
        elif row.case_status in (None, CLOSED):
            continue  # a merged-away case's later run, on a case that is closed
        if wanted and case_id != wanted:
            continue
        found.append(
            _GroupedRun(
                run_id=row.run_id,
                case_id=case_id,
                title=(title or case_id),
                status=row.status,
                outcome=row.outcome,
                reason=(row.reason or "").strip(),
                run_kind=row.run_kind or "",
                ending=row.ending,
                step_score=row.step_score,
                started_at=_naive(row.started_at),
                finished_at=_naive(row.finished_at),
                closed_at=_naive(closed_at),
                assignee=(assignee or "").strip() or None,
                investigation_id=row.investigation_id or None,
                **extra,
            )
        )
    return found


def _trail_dates(
    case_ids: set[str],
) -> tuple[Dict[str, List[datetime]], Dict[str, List[datetime]]]:
    """Dated trail entries by case: ``(took, closed)``.

    Took is an assign, a claim, and an edit that changes the assignee, not
    ``case.sla.assign`` or the handoff notice: those do not take the case.
    Closed is ``case.close``; a merge's own close is not on the trail.
    """
    if not case_ids:
        return {}, {}
    stmt = text(
        "SELECT payload->>'case_id' AS case_id, payload->>'action', occurred_at"
        " FROM public.audit_trail"
        " WHERE payload->>'case_id' = ANY(:ids)"
        " AND (payload->>'action' IN (:assign, :claim, :close)"
        " OR (payload->>'action' = :edit"
        " AND jsonb_exists(payload->'changed', 'assignee')))"
    ).bindparams(bindparam("ids", type_=ARRAY(String())))
    db = get_db_manager()
    with db.session_scope() as session:
        rows = session.execute(
            stmt,
            {
                "ids": list(case_ids),
                "assign": case_trail.ASSIGN,
                "claim": case_trail.CLAIM,
                "edit": case_trail.EDIT,
                "close": agent_closure.CLOSE_ACTION,
            },
        ).all()
    took: Dict[str, List[datetime]] = {}
    closed: Dict[str, List[datetime]] = {}
    for case_id, action, occurred in rows:
        when = _naive(occurred)
        if case_id and when is not None:
            kept = closed if action == agent_closure.CLOSE_ACTION else took
            kept.setdefault(case_id, []).append(when)
    return took, closed


def _person_names(runs: List[_GroupedRun]) -> set[str]:
    """Usernames a stop can name. Empty when no run recorded who stopped it."""
    if not any(
        isinstance(run.ending, dict) and _ending_text(run.ending.get("stopped_by"))
        for run in runs
    ):
        return set()
    db = get_db_manager()
    with db.session_scope() as session:
        return {name for (name,) in session.query(User.username)}


def _alarms(wanted: Optional[str]) -> Dict[str, Dict[str, Any]]:
    """Open cases with a live stored alarm (#7019): its record, state and title."""
    from core.cases import case_alarm

    with get_db_manager().session_scope() as session:
        query = session.query(Case).filter(
            Case.alarm.isnot(None), Case.status != CLOSED
        )
        if wanted:
            query = query.filter(Case.case_id == wanted)
        found = {}
        for case in query:
            alarm = case_alarm.live(case.alarm)
            if alarm is None:
                continue
            found[case.case_id] = {
                "alarm": alarm,
                "state": case_alarm.alarm_state(
                    session, alarm, case.assignee, case.status, case.team_id
                ),
                "title": case.title or case.case_id,
                "owner": (case.assignee or "").strip() or None,
            }
    return found


def _alarm_opened(alarm: Dict[str, Any]) -> Optional[datetime]:
    try:
        return _naive(datetime.fromisoformat(str(alarm.get("opened_at"))))
    except ValueError:
        return None


def _clears_alarm(run: "_GroupedRun", alarm: Dict[str, Any], people: set[str]) -> bool:
    """A run started after the alarm opened, not one it rests on, that clears the case."""
    opened = _alarm_opened(alarm)
    return (
        run.run_id not in (alarm.get("runs") or [])
        and opened is not None
        and run.started_at is not None
        and run.started_at > opened
        and _clears_case(run, people)
    )


def cleared_by(case_id: str, run_id: str, alarm: Dict[str, Any]) -> bool:
    """Whether ``run_id`` on ``case_id`` is a later investigation that clears its alarm."""
    runs = [run for run in _case_runs(case_id) if run.run_id == run_id]
    return bool(runs) and _clears_alarm(runs[0], alarm, _person_names(runs))


def _alarm_reason(record: Dict[str, Any]) -> str:
    alarm, state = record["alarm"], record["state"]
    lead = f"Confirmed attack. {alarm.get('conclusion') or 'An attack was confirmed'}"
    owes = alarm.get("owes")
    if state == "owed" and owes == record["owner"]:
        return f"{lead}. Waiting for {owes} to acknowledge it"
    return f"{lead}. Nobody has claimed it"


def _group_entries(
    outstanding: set[str],
    wanted: Optional[str],
    blocked: Iterable[str] = (),
    every: Optional[List["_GroupedRun"]] = None,
) -> tuple[List[Dict[str, Any]], set[str]]:
    """One open_case item per open case, the most urgent run since it moved on.

    A live run on the case hides that item, unless it is blocked: that waits on
    a person and has its own entry beside this one. An upheld alarm is hidden
    while response work is still open, because the ask already shows. A case
    the caller can't read adds no item; its id is returned so the count keeps
    one placeholder. What a run left on a case since merged into this one
    counts here, answered only by what came after both the merge and the run's
    end.
    """
    blocked = set(blocked)
    alarms = _alarms(wanted)
    # Runs a stored alarm rests on make no derived entry of their own (#7019).
    resting = {one for record in alarms.values() for one in record["alarm"]["runs"]}
    every = _case_runs(wanted) if every is None else every
    runs = [
        run for run in every if run.run_id not in blocked and run.run_id not in resting
    ]
    if not runs and not alarms:
        return [], set()
    by_case: Dict[str, List[_GroupedRun]] = {}
    for run in runs:
        by_case.setdefault(run.case_id, []).append(run)
    people = _person_names(every)
    seen = set(by_case) | {c for run in runs for c, *_ in run.hops} | set(alarms)
    took, closed = _trail_dates(seen)
    hidden, _readers = _restricted_cases(seen)
    items: List[Dict[str, Any]] = []
    unreadable: set[str] = set()
    for case_id, record in alarms.items():
        # A confirmed attack stays listed while a run works or an action waits,
        # until a current person has it or a later investigation clears it.
        if not _listed_alarm(record["state"]) or any(
            _clears_alarm(run, record["alarm"], people)
            for run in every
            if run.case_id == case_id
        ):
            continue
        by_case.pop(case_id, None)
        if case_id in hidden:
            unreadable.add(case_id)
            continue
        opened = _alarm_opened(record["alarm"])
        created = _iso_utc(opened) if opened else ""
        items.append(
            {
                "kind": "open_case",
                "group": "alarm",
                "source_id": case_id,
                "title": record["title"],
                "reason": _alarm_reason(record),
                "created_at": created,
                "reversibility": REVERSIBLE,
                "case_id": case_id,
                "case_ids": [case_id],
                "finding_id": None,
                "run_id": (record["alarm"].get("runs") or [None])[-1],
                "checkpoint_id": None,
                "checkpoint_class": None,
                "hypotheses": [],
                "_ord": (_KIND_RANK["alarm_upheld"], created or "\uffff", case_id),
            }
        )
    for case_id, group in by_case.items():
        # A run live on a merged-away case doesn't hide this one.
        if any(run.status in LIVE_RUN_STATUSES and not run.origin for run in group):
            continue
        assigns = took.get(case_id, [])
        own = [run for run in group if not run.origin]

        def after(when: Optional[datetime], dates: List[datetime], end=None) -> bool:
            return when is not None and any(
                d > when and (end is None or d < end) for d in dates
            )

        def moved_on(run: _GroupedRun) -> bool:
            if not run.origin:
                # A reopen: the close is dated after this run began.
                if (
                    run.closed_at is not None
                    and run.started_at is not None
                    and run.closed_at > run.started_at
                ):
                    return True
                # A person took it after the run finished and still has it: a hand
                # back to nobody leaves the case unowned, so the alarm stands.
                return bool(run.assignee and after(run.finished_at, assigns))
            # Answered on the cases it was merged away from, between each one's
            # start of holding it and the merge. A close it can't date is no answer.
            for at, (hop, entered, left, owner) in enumerate(run.hops):
                since = (
                    run.started_at
                    if at == 0
                    else max(entered, run.finished_at or entered)
                )
                if after(since, closed.get(hop, []), left):
                    return True
                if at and not run.finished_at:
                    continue
                lead = run.finished_at if at == 0 else since
                if owner and after(lead, took.get(hop, []), left):
                    return True
            # And on this case, by what came after both the merge and its end.
            if run.finished_at is None:
                return False
            both = max(run.merged_at, run.finished_at)
            if (run.closed_at is not None and run.closed_at > both) or (
                run.assignee and after(both, assigns)
            ):
                return True
            return any(
                one.started_at is not None
                and one.started_at > both
                and _clears_case(one, people)
                for one in own
            )

        ranked = []
        for origin in {run.origin for run in group}:
            standing = [
                run for run in group if run.origin == origin and not moved_on(run)
            ]
            clearers = [run for run in standing if _clears_case(run, people)]
            if clearers:
                cutoff = max(
                    (run.finished_at or run.started_at or datetime.min)
                    for run in clearers
                )
                standing = [
                    run
                    for run in standing
                    if (run.finished_at or run.started_at or datetime.min) > cutoff
                ]
            for run in standing:
                said = _classify_run(run, people)
                if said is None:
                    continue
                # A close a merge held waits out the merge's look (#7078).
                score = run.step_score if isinstance(run.step_score, dict) else {}
                if score.get("check") == "held_by_merge" and _look_waits(case_id):
                    continue
                # Run again since: no longer offered to start again, nor put first.
                if said.get("interrupted") and any(
                    one.started_at
                    and run.started_at
                    and one.started_at > run.started_at
                    for one in group
                ):
                    said = {
                        **said,
                        "interrupted": False,
                        "rank": _KIND_RANK["not_settled"],
                    }
                # Ended after the merge with nothing stored: the close was the
                # only thing left to decide, and the case is already closed.
                if (
                    said.get("bare")
                    and run.origin
                    and run.finished_at
                    and run.finished_at > run.first_merge
                ):
                    continue
                when = run.finished_at or run.started_at
                ranked.append((said, run, when or datetime.max))
        if not ranked:
            continue
        said, run, when = min(
            ranked, key=lambda one: (one[0]["rank"], one[2], one[1].run_id)
        )
        # The ask is the alarm while response work is still open.
        if said["kind"] == "alarm_upheld" and case_id in outstanding:
            continue
        if case_id in hidden:
            unreadable.add(case_id)
            continue
        if wanted is not None and case_id != wanted:
            continue
        created = _iso_utc(when) if when != datetime.max else ""
        reason, run_id = said["reason"], run.run_id
        interrupted = bool(said.get("interrupted"))
        investigation_id = run.investigation_id if interrupted else None
        if run.origin and run.origin != case_id:
            # Nobody gains the run's words from a case they can't read.
            if run.origin_gone or run.origin in hidden:
                reason, run_id = f"From merged case {run.origin}", None
                investigation_id = None
            else:
                reason = f"From merged case {run.origin}. {reason}"
        items.append(
            {
                "kind": "open_case",
                "group": said["group"],
                "source_id": case_id,
                "title": run.title,
                "reason": reason,
                "created_at": created,
                "reversibility": REVERSIBLE,
                "case_id": case_id,
                "case_ids": [case_id],
                "finding_id": None,
                "run_id": run_id,
                "checkpoint_id": None,
                "checkpoint_class": None,
                "hypotheses": [],
                "interrupted": interrupted,
                "investigation_id": investigation_id,
                "_ord": (said["rank"], created or "\uffff", case_id),
            }
        )
    return items, unreadable


# A challenge to a person's conclusion (#7005): after a confirmed attack's alarm,
# ahead of the asks.
_CHALLENGE_RANK = 3.5
CHALLENGE_GROUP = "challenge"


def merged_homes() -> Dict[str, str]:
    """Each merged case's surviving case: its last merge's target, followed on."""
    with get_db_manager().session_scope() as session:
        return merges.homes(merges.edges(session))


def _challenge_entries(
    wanted: Optional[str],
) -> tuple[List[Dict[str, Any]], set[str]]:
    """One open_case item per open challenge, whatever runs or asks its case
    holds, and the ids of those the caller can't read: each of those gives the
    placeholder line instead. An answer ends one (#7006). A merged case's is
    listed against the surviving case and names the source (D32, D33); it is
    answered on the source."""
    from core.cases.closure import conclusion_author, open_challenge
    from core.storage.models import CaseClosureInfo

    with get_db_manager().session_scope() as session:
        query = session.query(CaseClosureInfo, Case.title).join(
            Case, Case.case_id == CaseClosureInfo.case_id
        )
        query = query.filter(CaseClosureInfo.challenge.isnot(None))
        found = {
            closure.case_id: (challenge, title, conclusion_author(closure))
            for closure, title in query
            if (challenge := open_challenge(closure)) is not None
        }
    homes = (
        {source: home for source, home in merged_homes().items() if source in found}
        if found
        else {}
    )
    if wanted:
        found = {
            cid: one for cid, one in found.items() if homes.get(cid, cid) == wanted
        }
    titles: Dict[str, str] = {}
    if homes:
        with get_db_manager().session_scope() as session:
            titles = dict(
                session.query(Case.case_id, Case.title).filter(
                    Case.case_id.in_(set(homes.values()))
                )
            )
    # The cases that raised them (#7170): one the caller can't read is not named.
    raisers = {c["from_case"] for c, _t, _a in found.values() if c.get("from_case")}
    hidden, _readers = _restricted_cases(set(found) | set(homes.values()) | raisers)
    items: List[Dict[str, Any]] = []
    hidden_ids: set[str] = set()
    for case_id, (challenge, title, author) in found.items():
        home = homes.get(case_id, case_id)
        created = str(challenge.get("raised_at") or "")
        item: Dict[str, Any] = {
            "kind": "open_case",
            "group": CHALLENGE_GROUP,
            "source_id": case_id,
            "title": (titles.get(home) if home != case_id else title) or home,
            "reason": "",
            "created_at": created,
            "reversibility": REVERSIBLE,
            "case_id": home,
            # The surviving case only, so it counts once (as #6970's alarms).
            "case_ids": [home],
            "finding_id": None,
            "run_id": challenge.get("run_id"),
            "checkpoint_id": None,
            "checkpoint_class": None,
            "hypotheses": [],
            "_ord": (_CHALLENGE_RANK, created or "\uffff", case_id),
        }
        if case_id in hidden or home in hidden:
            # The line a hidden ask gets: no case, run, group or words.
            hidden_ids.update(c for c in (case_id, home) if c in hidden)
            item.update(
                group=None,
                source_id=f"restricted-challenge-{len(items)}",
                title=RESTRICTED_TITLE,
                case_id=None,
                case_ids=[],
                run_id=None,
                restricted=True,
            )
            items.append(item)
            continue
        stood = challenge.get("stood") or {}
        was = str(stood.get("category") or "conclusion").replace("_", " ")
        # The closer's name read live, so an erasure or rename reaches it.
        who = author
        would = str(challenge.get("conclusion") or "").replace("_", " ")
        # Short enough for a Home card's two lines; the evidence is on the case.
        merged = f" on {case_id}, merged here" if home != case_id else ""
        raised_from = challenge.get("from_case")
        if raised_from:
            named = raised_from
            if raised_from in hidden:
                # Its run is the restricted case's too.
                named, item["run_id"] = "a restricted case", None
            # The raising case last: a Home card cuts the third line.
            item["reason"] = (
                f"In question{merged}: {who}'s {was}. An agent would conclude "
                f"{would}, from {named}"
            )
        else:
            item["reason"] = (
                f"Challenged{merged}: {who}'s {was}. An agent would conclude {would}"
            )
        items.append(item)
    return items, hidden_ids


def carried_challenges(session, case_id: str) -> List[Dict[str, Any]]:
    """Open challenges on cases merged into ``case_id`` that the caller can
    read, for its page (#7006). Each is answered on its source."""
    from core.auth.permissions import may_read_case
    from core.cases import case_alarm
    from core.cases.closure import open_challenge
    from core.storage.models import CaseClosureInfo

    rows = (
        session.query(CaseClosureInfo, Case)
        .join(Case, Case.case_id == CaseClosureInfo.case_id)
        .filter(CaseClosureInfo.challenge.isnot(None))
        .filter(CaseClosureInfo.case_id != case_id)
        .all()
    )
    rows = [(c, case) for c, case in rows if open_challenge(c) is not None]
    if not rows:
        return []
    homes = merged_homes()
    carried = []
    for closure, source in rows:
        if homes.get(source.case_id) != case_id or not may_read_case(source):
            continue
        challenge = closure.challenge
        carried.append(
            {
                "case_id": source.case_id,
                "title": source.title or source.case_id,
                "conclusion": challenge.get("conclusion"),
                "stood_category": (challenge.get("stood") or {}).get("category"),
                "raised_at": challenge.get("raised_at"),
                "followup": case_alarm.challenge_followup(session, challenge),
            }
        )
    return carried


# A Jira issue of an open case resolved, and a close prepared for a person (#6942):
# after a challenge, ahead of the asks.
_JIRA_RANK = 3.6
JIRA_GROUP = "jira_resolution"


def _vigil_reopens(case_ids: set[str]) -> Dict[str, List[datetime]]:
    """When each case was reopened, from the audit trail's ``case.reopen`` entries."""
    stmt = text(
        "SELECT payload->>'case_id', occurred_at FROM public.audit_trail"
        " WHERE payload->>'action' = :reopen AND payload->>'case_id' IN :ids"
    ).bindparams(bindparam("ids", expanding=True))
    found: Dict[str, List[datetime]] = {}
    if not case_ids:
        return found
    with get_db_manager().session_scope() as session:
        for case_id, at in session.execute(
            stmt, {"reopen": case_trail.REOPEN, "ids": sorted(case_ids)}
        ):
            if (when := _naive(at)) is not None:
                found.setdefault(case_id, []).append(when)
    return found


def _prepared_close(links: List[tuple], mapping: Dict[str, str]) -> Dict[str, Any]:
    """The close Jira's resolutions prepare: filled in only when every issue is
    resolved and mapped and they agree; else empty, with the reason in ``note``. A
    ticket moved by a merge counts as resolved if it was resolved before the merge,
    and not if a person had kept the case open over it."""
    from core.cases import jira_readback

    categories: Dict[str, str] = {}
    for key, cursor in links:
        if jira_readback.kept_open_before_merge(cursor):
            return _unprepared(
                f"{key} was kept open on the case it came from, before the merge"
            )
        resolution = cursor.get("resolution")
        if not resolution:
            return _unprepared(f"{key} is not resolved")
        category = mapping.get(str(resolution).casefold())
        if category is None:
            return _unprepared(f"{key}'s resolution {resolution} is not mapped")
        categories[key] = category
    if len(set(categories.values())) > 1:
        said = ", ".join(f"{k} as {c}" for k, c in categories.items())
        return _unprepared(f"The issues' resolutions disagree: {said}")
    said = "; ".join(
        f"{k} as {c.get('resolution')} by {c.get('resolver') or 'unknown'}"
        for k, c in links
    )
    category = next(iter(categories.values()))
    return {
        "category": category,
        "reason": f"Resolved in Jira: {said}.",
        # An older word names no one outcome: the person picks it (#7007).
        "note": (
            None
            if category in CLOSE_CHOICES
            else f"Jira's mapping says {category.replace('_', ' ')}, which names "
            "no one outcome: pick what was found."
        ),
    }


def _unprepared(note: str) -> Dict[str, Any]:
    return {"category": None, "reason": None, "note": note}


# Why the poll queued no look for a resolution, as ``cursor["look"]["refused"]`` keeps it.
_LOOK_REFUSED = {
    "off": "No agent looked: automatic runs are off",
    "live": "No agent looked: a run was already on the case",
    "recent": "No agent looked: an agent looked at this case within the hour",
    "hold": "No agent looked: a Parallel Run is on",
    "unreadable": "No agent looked: Vigil couldn't check whether a Parallel Run is on",
}
_LOOK_NOT_STARTED = "No agent has looked yet: the queued look has not started"


_AGENT_TEXT_CAP = 2000


def _agent_look(
    case_id: str,
    since: Optional[datetime],
    every: List["_GroupedRun"],
    jira_category: Optional[str],
) -> Optional[Dict[str, Any]]:
    """What the look concluded (#7183): the case's latest finished investigation
    run that began after the resolution, with its disposition, the category that
    would close as (``CLOSES``), and why it was left open or its report's text.
    None when no such run ended with a disposition, or ``since`` is unknown."""
    from core.workflows.run_bridge_router import CLOSES

    if since is None:
        return None
    looks = []
    for run in every:
        ending = run.ending if isinstance(run.ending, dict) else {}
        started = _naive(run.started_at)
        if (
            run.case_id == case_id
            and not run.origin
            and run.run_kind == _INVESTIGATE
            and run.status not in LIVE_RUN_STATUSES
            and started is not None
            and started > since
            and _ending_text(ending.get("disposition"))
        ):
            looks.append((started, run, _ending_text(ending["disposition"])))
    if not looks:
        return None
    started, run, disposition = max(looks, key=lambda one: one[0])
    with get_db_manager().session_scope() as session:
        activities = (
            session.query(Case.activities).filter(Case.case_id == case_id).scalar()
        ) or []
    said: Dict[str, str] = {}
    for a in activities:
        details = a.get("details") or {}
        if details.get("run_id") != run.run_id:
            continue
        if a.get("activity_type") == "agent_run_left_open" and details.get("reason"):
            said["left_open"] = str(details["reason"])
        elif a.get("activity_type") == "agent_run_report":
            said["report"] = str(a.get("description") or "")
    reason = said.get("left_open") or said.get("report") or None
    return {
        "run_id": run.run_id,
        "at": _iso_utc(_naive(run.finished_at) or started),
        "disposition": disposition,
        "category": CLOSES[disposition][0].value if disposition in CLOSES else None,
        "jira_category": jira_category,
        "reason": reason[:_AGENT_TEXT_CAP] if reason else None,
    }


def _jira_entries(
    wanted: Optional[str],
    every: List["_GroupedRun"],
    blocked: Iterable[str],
) -> tuple[List[Dict[str, Any]], set[str]]:
    """One open_case item per open case with a Jira issue still resolved, and the
    ids of those the caller can't read: each of those gives the placeholder line.

    A run live on the case hides it, unless the run is blocked on a person. Where
    agents may not close the case it shows at once; where they may, it also hides
    while the look the resolution started (``cursor["look"]``, #6945) is still
    queued, for an hour. It shows when no look was queued (a gate refused, or the
    resolution predates looks), the look ended, or it did not start in the hour.
    A resolution a person kept open, or reopened the case after, adds nothing.
    """
    from core.cases import jira_readback
    from core.cases.close_check import unsettled
    from core.integrations._base.config import resolve
    from core.integrations.jira import resolution_map
    from core.integrations.jira.descriptor import JIRA
    from core.response.ceiling import close_held, finding_keys
    from core.storage.models import CaseExternalLink, IntakeTrigger

    with get_db_manager().session_scope() as session:
        query = (
            session.query(
                CaseExternalLink.case_id,
                CaseExternalLink.external_ref,
                CaseExternalLink.cursor,
                Case.title,
                Case.priority,
            )
            .join(Case, Case.case_id == CaseExternalLink.case_id)
            .filter(
                CaseExternalLink.system == jira_readback.SYSTEM, Case.status != CLOSED
            )
            .order_by(CaseExternalLink.link_id)
        )
        if wanted:
            query = query.filter(CaseExternalLink.case_id == wanted)
        by_case: Dict[str, Dict[str, Any]] = {}
        for case_id, key, raw, title, priority in query:
            one = by_case.setdefault(
                case_id, {"title": title, "priority": priority, "links": []}
            )
            one["links"].append((key, jira_readback.cursor_of(raw)))
    by_case = {
        c: one
        for c, one in by_case.items()
        if any(cursor.get("resolution") for _k, cursor in one["links"])
    }
    if not by_case:
        return [], set()
    blocked = set(blocked)
    live = {
        run.case_id
        for run in every
        if run.status in LIVE_RUN_STATUSES
        and not run.origin
        and run.run_id not in blocked
    }
    by_case = {c: one for c, one in by_case.items() if c not in live}
    hidden, _readers = _restricted_cases(set(by_case))
    mapping = resolution_map.parse(resolve(JIRA).get(resolution_map.FIELD))
    reopens = _vigil_reopens(set(by_case) - hidden)
    with get_db_manager().session_scope() as session:
        queued_looks = {
            c
            for (c,) in session.query(IntakeTrigger.payload["case_id"].astext).filter(
                IntakeTrigger.kind == "case_review",
                IntakeTrigger.state == "queued",
                IntakeTrigger.payload["case_id"].astext.in_(set(by_case)),
            )
        }
    items: List[Dict[str, Any]] = []
    unreadable: set[str] = set()
    for case_id, one in by_case.items():
        links = one["links"]
        standing = []
        for key, cursor in links:
            if not cursor.get("resolution"):
                continue
            at = jira_readback.when(cursor.get("resolved_at"))
            # A person's reopen after the resolution answers it as Keep open does.
            if cursor.get("kept_open") or (
                at is not None and any(r > at for r in reopens.get(case_id, ()))
            ):
                continue
            standing.append((key, cursor))
        # A moved ticket resolved before the merge adds no entry by itself.
        if not any(jira_readback.own_resolution(c) for _k, c in standing):
            continue
        # Agents may close: it waits while the look the resolution started is queued
        # (a live run left above). Before the read check, so a case with nothing
        # waiting adds no placeholder either.
        why_no_look = None
        waiting = True
        for _k, c in standing:
            look = c.get("look") or {}
            if look.get("history_id") != c.get("resolution_history_id"):
                waiting = False  # none for this resolution: a stale one is not it
            elif look.get("refused"):
                waiting = False
                why_no_look = why_no_look or _LOOK_REFUSED.get(look["refused"])
            elif case_id not in queued_looks:
                waiting = False  # it ran, or was dropped, and the case is still open
            elif (
                started := jira_readback.when(look.get("at"))
            ) is None or utcnow() - started >= jira_readback.LOOK_EVERY:
                waiting = False
                why_no_look = why_no_look or _LOOK_NOT_STARTED
        if waiting and not close_held(
            None,
            lambda: finding_keys(case_id=case_id),
            priority=one["priority"],
        ):
            continue
        if case_id in hidden:
            unreadable.add(case_id)
            continue
        # The one check every close asks (#7149).
        unsettled_ = [
            i["reason"][0].upper() + i["reason"][1:] for i in unsettled(case_id)
        ]
        # The entry names the resolutions of its own, not a moved one's from before.
        named = [(k, c) for k, c in standing if jira_readback.own_resolution(c)]
        ticks = [jira_readback.when(c.get("resolved_at")) for _k, c in named]
        started = max((t for t in ticks if t), default=None)
        created = _iso_utc(started) if started else ""
        prepared = _prepared_close(links, mapping)
        # A look that began after the resolution. One that concluded anything but
        # Jira's category leaves the close empty: the evidence outranks the ticket.
        agent = _agent_look(case_id, started, every, prepared["category"])
        if (
            agent
            and prepared["category"] in CLOSE_CHOICES
            and agent["category"] != prepared["category"]
        ):
            prepared = _unprepared(
                "An agent looked at this after Jira resolved it and concluded "
                f"something else ({agent['disposition'].replace('_', ' ')}): "
                "pick what was found."
            )
        key, cursor = named[0]
        reason = (
            f"Jira {key} resolved as {cursor['resolution']} by "
            f"{cursor.get('resolver') or 'unknown'}"
            if len(named) == 1
            else f"Jira resolved {len(named)} issues of this case"
        )
        still_open = [k for k, c in links if not c.get("resolution")]
        if still_open:
            reason += f"; still open: {', '.join(still_open)}"
        items.append(
            {
                "kind": "open_case",
                "group": JIRA_GROUP,
                "source_id": case_id,
                "title": one["title"] or case_id,
                "reason": reason,
                "created_at": created,
                "reversibility": REVERSIBLE,
                "case_id": case_id,
                "case_ids": [case_id],
                "finding_id": None,
                "run_id": None,
                "checkpoint_id": None,
                "checkpoint_class": None,
                "hypotheses": [],
                "jira": {
                    "issues": [jira_readback.ticket_view(k, c) for k, c in links],
                    "prepared": prepared,
                    "unsettled": unsettled_,
                    "look": why_no_look,
                    "agent": agent,
                },
                "_ord": (_JIRA_RANK, created or "\uffff", case_id),
            }
        )
    return items, unreadable


# ---- An agent's waiting close, ready for a person (#7152) -------------------
# One item per case: the agent's conclusion, what only a person can settle, and
# Keep open. Held only by what Vigil is settling, it shows once this old.
READY_AFTER = timedelta(hours=24)
READY_GROUP = "ready_to_close"


def _look_waits(case_id: str) -> bool:
    """The look a merge queued on the case is still to come or running (#7078)."""
    from core.cases import merge_refusal

    with get_db_manager().session_scope() as session:
        return merge_refusal.look_waits(session, case_id)


def _review_pending(case_id: str) -> bool:
    """The case's review of unread alerts is still queued."""
    from core.storage.models import IntakeTrigger

    with get_db_manager().session_scope() as session:
        return (
            session.query(IntakeTrigger.id)
            .filter(
                IntakeTrigger.kind == "case_review",
                IntakeTrigger.state == "queued",
                IntakeTrigger.payload["case_id"].astext == case_id,
            )
            .first()
            is not None
        )


def _person_settles(
    case_id: str, score: Dict[str, Any], items: List[Dict[str, Any]]
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """``items`` split into what only a person can settle and what Vigil is settling:
    a person's own proposed step, containment the agent can't drop, containment in
    force, a failed step, Keep open, a part not checked, and unread alerts once
    their review is no longer pending.
    """
    from core.cases import close_check as cc

    steps = [i["action_id"] for i in items if i["kind"] == cc.STEP]
    rows: Dict[str, Any] = {}
    alarmed = False
    if steps:
        with get_db_manager().session_scope() as session:
            rows = {
                r.action_id: r
                for r in session.query(ApprovalActionRow).filter(
                    ApprovalActionRow.action_id.in_(steps)
                )
            }
            alarmed = (
                session.query(Case.alarm).filter(Case.case_id == case_id).scalar()
                is not None
            )
    live = any(i["kind"] == cc.RUN for i in items)
    alerts_owed = (
        bool(score.get("review_queued")) and not live and not _review_pending(case_id)
    )
    person, vigil = [], []
    for item in items:
        kind = item["kind"]
        if kind == cc.STEP:
            row = rows.get(item["action_id"])
            agents = row is not None and (
                (row.created_by_principal_id or "").startswith("agent:")
                or row.created_by == "agent"
            )
            # A person's own step, or containment the agent could not drop.
            mine = row is not None and (
                not agents
                or (
                    alarmed
                    and row.action_type in CONTAINMENT_TYPES
                    and row.status == ActionStatus.PENDING.value
                )
            )
        else:
            mine = kind in (
                cc.KEEP_OPEN,
                cc.ALARM,
                cc.UNCHECKED,
                cc.CONTAINMENT,
                cc.FAILED_STEP,
            ) or (kind == cc.ALERTS and alerts_owed)
        (person if mine else vigil).append(item)
    return person, vigil


def _ready_entries(wanted: Optional[str]) -> tuple[List[Dict[str, Any]], set[str]]:
    """One open_case item per open case with a waiting close that waits on a
    person, or has waited ``READY_AFTER``; and the ids of those the caller can't
    read, each a placeholder."""
    from core.cases.close_check import said, unsettled
    from core.workflows.run_bridge_router import (
        CLOSES,
        _category,
        _concluded,
        _hold_of,
        _waiting_runs,
    )

    holds: Dict[str, List[tuple[str, Dict[str, Any]]]] = {}
    for case_id, run_id in _waiting_runs(wanted):
        if (hold := _hold_of(run_id)) is not None:
            holds.setdefault(case_id, []).append((run_id, hold))
    if not holds:
        return [], set()
    hidden, _readers = _restricted_cases(set(holds))
    with get_db_manager().session_scope() as session:
        titles = dict(
            session.query(Case.case_id, Case.title).filter(Case.case_id.in_(holds))
        )
    now = utcnow()
    items: List[Dict[str, Any]] = []
    unreadable: set[str] = set()
    for case_id, waiting in holds.items():
        shown = None
        # The first waiting close on the case that waits on a person, or has waited long enough.
        for run_id, hold in waiting:
            score = hold["score"]
            try:
                left = unsettled(
                    case_id,
                    closing_run=run_id,
                    agent=True,
                    outcome=(
                        _category(hold["disposition"]).value
                        if hold["disposition"]
                        else None
                    ),
                    since=hold["held_at"],
                )
            except Exception:  # noqa: BLE001 - the stored list, as the hold said it
                logger.exception("could not check the waiting close of %s", case_id)
                left = score.get("unsettled") or []
            person, vigil = _person_settles(case_id, score, left)
            held_at = hold["held_at"]
            due = held_at is not None and now - held_at >= READY_AFTER
            if left and (person or due):
                shown = (run_id, hold, person, vigil)
                break
        if shown is None:
            continue
        run_id, hold, person, vigil = shown
        score, disposition, held_at = (
            hold["score"],
            hold["disposition"],
            hold["held_at"],
        )
        if case_id in hidden:
            unreadable.add(case_id)
            continue
        created = _iso_utc(held_at) if held_at else ""
        category = _category(disposition).value
        reason_ = (
            score.get("close_reason")
            or (CLOSES[disposition][3] if disposition in CLOSES else None)
            or hold["summary"]
        )
        lead = _concluded(disposition)
        items.append(
            {
                "kind": "open_case",
                "group": READY_GROUP,
                "source_id": run_id,
                "title": titles.get(case_id) or case_id,
                "reason": f"Ready to close: {lead}. "
                + (
                    f"Waiting on you for: {said(person)}"
                    if person
                    else f"Still waiting after 24 hours for: {said(vigil)}"
                ),
                "created_at": created,
                "reversibility": REVERSIBLE,
                "case_id": case_id,
                "case_ids": [case_id],
                "finding_id": None,
                "run_id": run_id,
                "checkpoint_id": None,
                "checkpoint_class": None,
                "hypotheses": [],
                "ready_to_close": {
                    "run_id": run_id,
                    "disposition": disposition,
                    "conclusion": lead[0].upper() + lead[1:],
                    "summary": hold["summary"],
                    "held_at": created or None,
                    "person": person,
                    "vigil": vigil,
                    "prepared": {"category": category, "reason": reason_},
                    # The case's other items about the same steps, answered here.
                    "steps": [],
                },
                "_ord": (_KIND_RANK[READY_GROUP], created or "\uffff", case_id),
            }
        )
    return items, unreadable


# ---- Containment with no end time comes back for review (#7015) -------------
# Carrying one out stamps ``review_at`` (a week on) in its parameters. From then
# it is listed until a person keeps it with a later date, gives it an end time or
# releases it. Vigil never ends it by itself.
REVIEW_DAYS = 7
REVIEW_KIND = "containment_review"
REVIEW_ANSWERS = "review_answers"


def _review_stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _review_time(value: Any) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(value).replace("Z", ""))
    except ValueError:
        return None


def _first_review_answer(params: Dict[str, Any], review_at: Any) -> Optional[Dict]:
    """The answer given to the review that fell due at ``review_at``, if any."""
    return next(
        (
            one
            for one in params.get(REVIEW_ANSWERS) or []
            if one.get("replaced") == review_at
        ),
        None,
    )


def answered_for(
    params: Dict[str, Any], session=None, cases: Sequence[Any] = ()
) -> Optional[str]:
    """Who answers for a carried-out act, or None (#7194): the person named in
    ``responsible`` (set by a person, with a review date), or whoever last said
    ``keep`` to its review, whichever is newer (a tie goes to ``responsible``).
    The ``review_at`` ``mark_executed`` stamps never counts. With ``session``,
    only someone who still qualifies (D13) on the act's ``cases`` rows (#7462)."""
    named = None
    one = params.get("responsible")
    if isinstance(one, dict) and one.get("who") and one.get("set_by"):
        if params.get("review_at"):
            named = (str(one["who"]), _review_time(one.get("at")))
    kept = next(
        (
            (str(answer["who"]), _review_time(answer.get("at")))
            for answer in reversed(params.get(REVIEW_ANSWERS) or [])
            if answer.get("answer") == "keep" and answer.get("who")
        ),
        None,
    )
    if named is None or (kept and named[1] and kept[1] and kept[1] > named[1]):
        named = kept
    if named is None:
        return None
    if session is not None and responsible_state(session, named[0], cases) != CURRENT:
        return None
    return named[0]


# ---- Who may answer for a containment (#7462, D13) --------------------------
# An active, live person's account (not a service account) holding the approve
# permission that reads every case the act is on.
CURRENT, INACTIVE, LOST_ACCESS = "current", "inactive", "lost_access"
NOT_ELIGIBLE = {
    INACTIVE: "{who} is not an active person's account",
    LOST_ACCESS: "{who} may not approve containment or cannot read every case it is on",
}


def case_rows(session, case_ids: Iterable[str]) -> List[Case]:
    ids = list(dict.fromkeys(case_ids))
    return session.query(Case).filter(Case.case_id.in_(ids)).all() if ids else []


def _standing(
    session,
    user: Any,
    deleted: Any,
    cases: Sequence[Any],
    lacks: Optional[Dict[Any, bool]] = None,
) -> str:
    """``lacks`` remembers, per user, whether the approve permission is missing."""
    from core.auth.permissions import missing_permission
    from core.cases.assignee import owner_reads_case

    if not user.is_active or user.service_account or deleted is not None:
        return INACTIVE
    lacks = {} if lacks is None else lacks
    if user.user_id not in lacks:
        lacks[user.user_id] = (
            missing_permission(user.user_id, DECIDE_PERMISSION, session) is not None
        )
    if lacks[user.user_id]:
        return LOST_ACCESS
    if not all(owner_reads_case(session, c, user.username) for c in cases):
        return LOST_ACCESS
    return CURRENT


def _people(session):
    from core.storage.models import Principal, User

    return session.query(User, Principal.deleted_at).outerjoin(
        Principal, Principal.principal_id == User.principal_id
    )


def responsible_state(session, username: str, cases: Sequence[Any]) -> str:
    """``current``, ``inactive`` (disabled, deleted, a service account or no
    account) or ``lost_access`` (no approve permission, or a case it can't read)."""
    from core.storage.models import User

    row = _people(session).filter(User.username == username).one_or_none()
    return INACTIVE if row is None else _standing(session, row[0], row[1], cases)


def eligible_people(session, cases: Sequence[Any]) -> List[Any]:
    """Every account that may answer for an act on ``cases``, by username."""
    from core.storage.models import User

    rows = _people(session).filter(
        User.is_active.is_(True), User.service_account.is_(False)
    )
    return sorted(
        (
            user
            for user, deleted in rows
            if _standing(session, user, deleted, cases) == CURRENT
        ),
        key=lambda u: u.username,
    )


def put_before_person(
    session, action_ids: Iterable[str], responsible: Optional[str] = None
) -> int:
    """Put each carried-out act no one answers for in front of a person, under its
    row lock, in the caller's transaction (#7194): the person closing is written as
    ``responsible`` with the review a week out, else the review is due now and
    nobody new is named (one named before who no longer qualifies stays shown).
    Returns how many acts."""
    now = utcnow()
    put = 0
    for row in _locked(session, action_ids):
        params = row.parameters or {}
        if row.status != ActionStatus.EXECUTED.value:
            continue
        # Someone named who went inactive or lost access no longer answers (#7462).
        cases = case_rows(session, _resolved_cases(session, _row_to_pending(row)))
        if answered_for(params, session, cases):
            continue
        # A new dict: an in-place change to a JSON column is not flushed.
        if responsible:
            row.parameters = {
                **params,
                "responsible": {
                    "who": responsible,
                    "set_by": responsible,
                    "at": _review_stamp(now),
                },
                "review_at": _review_stamp(now + timedelta(days=REVIEW_DAYS)),
            }
        else:
            row.parameters = {**params, "review_at": _review_stamp(now)}
        put += 1
    session.flush()
    return put


class ReviewNotDue(Exception):
    """The act is not waiting on a review the caller can answer."""


def answer_review(
    action_id: str,
    review_at: str,
    answer: Dict[str, Any],
    params: Dict[str, Any],
    pick: Optional[str] = None,
    reopen: bool = True,
    person: bool = True,
) -> Optional[Dict[str, Any]]:
    """Append ``answer`` to the act's answers and merge ``params`` (a new review
    time or end time), under the row's lock. The first answer to this review when
    one is already there, and nothing changes; None when this one was recorded.
    On a closed case a person's answer reopens it first, in this transaction, with
    the answer's reason (``pick``: which case, when it is on several that are
    closed; ``reopen`` false only checks it, for a release that reopens in its own
    undo's transaction; ``person`` false, an API token or MCP client, never reopens). Raises ``ActionNotFound``, ``ClosedAnswerRefused``, or
    ``ReviewNotDue`` (not executed, not in force or not due, or its review moved on)."""
    from core.response.containment import CANT_TELL, IN_FORCE

    with get_db_manager().session_scope() as session:
        row = session.get(ApprovalActionRow, action_id, with_for_update=True)
        if row is None:
            raise ActionNotFound(action_id)
        current = row.parameters or {}
        first = _first_review_answer(current, review_at)
        if first is not None:
            return first
        due = _review_time(review_at)
        action = _row_to_pending(row)
        if (
            row.status != ActionStatus.EXECUTED.value
            or current.get("review_at") != review_at
            or due is None
            or due > utcnow()
            or action.in_force["state"] not in (IN_FORCE, CANT_TELL)
        ):
            raise ReviewNotDue(f"{action_id} is not waiting on a review")
        closed = _reopen_to_answer(
            session,
            action,
            answer.get("reason", ""),
            answer.get("who", ""),
            pick,
            reopen=reopen and person,
        )
        if closed and not person:
            raise ReviewNotDue(
                "Its case is closed: only a person in the console answers there"
            )
        # A new dict: an in-place change to a JSON column is not flushed.
        row.parameters = {
            **current,
            **params,
            REVIEW_ANSWERS: [
                *(current.get(REVIEW_ANSWERS) or []),
                {**answer, "replaced": review_at},
            ],
        }
    return None


def withdraw_review_answer(action_id: str, review_at: str) -> None:
    """Take back the answer to this review, when its release was refused."""
    with get_db_manager().session_scope() as session:
        row = session.get(ApprovalActionRow, action_id, with_for_update=True)
        if row is None:
            return
        current = row.parameters or {}
        row.parameters = {
            **current,
            REVIEW_ANSWERS: [
                one
                for one in current.get(REVIEW_ANSWERS) or []
                if one.get("replaced") != review_at
            ],
        }


class NotEligible(Exception):
    """The person named may not answer for the act (D13): the message says why."""


def responsible_choices(action_id: str) -> List[Any]:
    """Who may answer for the act now (#7462): ``User`` rows, detached."""
    with get_db_manager().session_scope() as session:
        row = session.get(ApprovalActionRow, action_id)
        if row is None:
            raise ActionNotFound(action_id)
        cases = case_rows(session, _resolved_cases(session, _row_to_pending(row)))
        people = eligible_people(session, cases)
        session.expunge_all()
    return people


def can_name_responsible(action: PendingAction) -> bool:
    """Whether someone may be named to answer for ``action`` (#7462): carried out,
    a containment with an undo (not itself an undo), no end time, and in force or
    Vigil can't tell. ``name_responsible`` and the console's Change both ask this."""
    from core.response.containment import CANT_TELL, IN_FORCE

    params = action.parameters or {}
    return (
        action.status == ActionStatus.EXECUTED.value
        and action.action_type in UNDONE_STATE
        and not params.get("undoes")
        and not params.get("until")
        and (action.in_force or {}).get("state") in (IN_FORCE, CANT_TELL)
    )


def answerers(
    session, actions: Sequence[PendingAction], resolved: Dict[str, List[str]]
) -> Dict[str, Dict[str, Any]]:
    """Per action id, the fields ``attach_answerers`` sets, for ``actions`` the
    caller may read, looked up for the whole page at once (#7504): the people in one
    query, the case rows in one, the approve permission once per person."""
    from core.storage.models import User

    executed = [a for a in actions if a.status == ActionStatus.EXECUTED.value]
    named = {a.action_id: answered_for(a.parameters or {}) for a in executed}
    can = {a.action_id: can_name_responsible(a) for a in executed}
    wanted = [a for a in executed if named[a.action_id] or can[a.action_id]]
    if not wanted:
        return {}
    rows = {
        c.case_id: c
        for c in case_rows(
            session, {c for a in wanted for c in resolved.get(a.action_id, [])}
        )
    }
    # A merged-away closed case is answered on its survivor, as _reopen_to_answer has it.
    homes: Dict[str, str] = {}
    if any(c.status == CLOSED for c in rows.values()):
        homes = merges.homes(merges.edges(session))
        survivors = {homes[i] for i in rows if i in homes} - set(rows)
        rows.update({c.case_id: c for c in case_rows(session, survivors)})

    def closed(case_id: str) -> bool:
        return getattr(rows.get(case_id), "status", None) == CLOSED

    names = {n for n in named.values() if n}
    people = (
        {
            u.username: (u, deleted)
            for u, deleted in _people(session).filter(User.username.in_(names))
        }
        if names
        else {}
    )
    lacks: Dict[Any, bool] = {}
    found: Dict[str, Dict[str, Any]] = {}
    for a in wanted:
        ids = resolved.get(a.action_id, [])
        who = named[a.action_id]
        state = None
        if who:
            one = people.get(who)
            state = (
                INACTIVE
                if one is None
                else _standing(
                    session, one[0], one[1], [rows[c] for c in ids if c in rows], lacks
                )
            )
        targets = list(dict.fromkeys(homes.get(c, c) if closed(c) else c for c in ids))
        found[a.action_id] = {
            "responsible": who,
            "responsible_state": state,
            "can_change_responsible": can[a.action_id],
            "reopen_cases": (
                targets
                if can[a.action_id] and targets and all(closed(c) for c in targets)
                else None
            ),
        }
    # A survivor of a merge the caller can't read is not named; the act's own cases
    # were checked by the caller.
    survivors = {c for f in found.values() for c in f["reopen_cases"] or []}
    hidden, _readers = _restricted_cases(survivors - set(rows))
    for f in found.values():
        if hidden.intersection(f["reopen_cases"] or []):
            f["reopen_cases"] = None
    return found


def attach_answerers(
    actions: Sequence[PendingAction],
    resolved: Dict[str, List[str]],
    session=None,
) -> None:
    """Set ``responsible``, ``responsible_state``, ``can_change_responsible`` and
    ``reopen_cases`` on each of ``actions`` (all readable by the caller)."""
    if session is None:
        with get_db_manager().session_scope() as own:
            return attach_answerers(actions, resolved, own)
    found = answerers(session, actions, resolved)
    for a in actions:
        for key, value in found.get(a.action_id, {}).items():
            setattr(a, key, value)


def name_responsible(
    action_id: str,
    who: str,
    by: str,
    by_principal: Optional[str],
    review_at: str,
    reopen_reason: Optional[str] = None,
    reopen_case_id: Optional[str] = None,
) -> PendingAction:
    """Name ``who`` to answer for an untimed containment in force, with its next
    review at ``review_at``, under the row's lock (#7462). ``who`` other than ``by``
    gets a bell notice once it commits. When every case it is on is closed, one is
    reopened in this transaction with ``reopen_reason`` (``reopen_case_id``: which,
    when several), after ``who`` is checked eligible; the reason, the person
    replaced and the earlier review date are kept on ``responsible``. Raises
    ``ActionNotFound`` (missing or on a case the caller can't read), ``ReviewNotDue``
    (not such an act), ``NotEligible``, ``ClosedAnswerRefused`` or ``OwnerNotCurrent``.
    """
    from urllib.parse import quote

    from core.auth.deactivation import when_committed
    from core.auth.permissions import case_restricted
    from core.storage.models import User

    with get_db_manager().session_scope() as session:
        row = session.get(ApprovalActionRow, action_id, with_for_update=True)
        if row is None:
            raise ActionNotFound(action_id)
        _refuse_unreadable(row)
        action = _row_to_pending(row)
        params = row.parameters or {}
        if not can_name_responsible(action):
            raise ReviewNotDue(
                f"{action_id} is not a containment in force with no end time"
            )
        cases = case_rows(session, _resolved_cases(session, action))
        state = responsible_state(session, who, cases)
        if state != CURRENT:
            raise NotEligible(NOT_ELIGIBLE[state].format(who=who))
        # Without a session: a predecessor who has since lost access is still named.
        replaced = answered_for(params)
        reopened = _reopen_to_answer(
            session, action, reopen_reason or "", by, reopen_case_id
        )
        stamp = _review_stamp(utcnow())
        entry = {"who": who, "set_by": by, "at": stamp}
        if reopened:
            entry["reopen_reason"] = (reopen_reason or "").strip()
            if replaced:
                entry["replaced_who"] = replaced
            if params.get("review_at"):
                entry["replaced_review_at"] = params["review_at"]
        # A new dict: an in-place change to a JSON column is not flushed.
        row.parameters = {**params, "responsible": entry, "review_at": review_at}
        if who != by:
            target = session.scalar(
                select(User.principal_id).where(User.username == who)
            )
            # A restricted case keeps the notice to its readers (D14).
            about = next((c for c in cases if case_restricted(c)), None) or (
                cases[0] if cases else None
            )
            # Read now: the rows expire at the commit the notice waits for.
            case_id, title = (about.case_id if about else None), action.title

            def send() -> None:
                from core.platform.notices import notify

                notify(
                    target,
                    "containment_responsible",
                    "You answer for a containment",
                    f"{by} named you to answer for {title}, in force with no end "
                    f"time. Its review is due {review_at}.",
                    link=f"/cases?case={quote(case_id, safe='')}" if case_id else None,
                    about_case=case_id,
                    about=by_principal,
                )

            when_committed(session, send)
        session.flush()
        updated = _row_to_pending(row)
        attach_answerers([updated], {action_id: [c.case_id for c in cases]}, session)
    return updated


def review_due(action: PendingAction, now: Optional[datetime] = None) -> bool:
    """Whether this carried-out containment's review is due and unanswered (#7015):
    executed, not an undo, ``review_at`` passed, no answer to that review, and in
    force or Vigil can't tell. Needs you and the containment lists both ask this."""
    from core.response.containment import CANT_TELL, IN_FORCE

    params = action.parameters or {}
    at = _review_time(params.get("review_at"))
    return (
        action.status == ActionStatus.EXECUTED.value
        and at is not None
        and not params.get("undoes")
        and at <= (now or utcnow())
        and _first_review_answer(params, params["review_at"]) is None
        and action.in_force["state"] in (IN_FORCE, CANT_TELL)
    )


def _review_entries(wanted: Optional[str]) -> tuple[List[Dict[str, Any]], set[str]]:
    """One item per carried-out containment whose review is due and not answered
    (no end time, or one a close put in front of a person), while it is in force or Vigil can't tell (a vendor that can't
    be read back is only ever brought back here); and the ids of the cases the
    caller can't read, whose items are placeholders. A closed case's item is
    listed too, with no answer."""
    from core.response.proposal_targets import UNDO_VERBS

    now = utcnow()
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(ApprovalActionRow)
            .where(ApprovalActionRow.status == ActionStatus.EXECUTED.value)
            .where(ApprovalActionRow.parameters["review_at"].astext.isnot(None))
            .where(ApprovalActionRow.parameters["undoes"].astext.is_(None))
            .order_by(ApprovalActionRow.created_at.asc())
        ).scalars()
        due = []
        for row in rows:
            action = _row_to_pending(row)
            if review_due(action, now):
                due.append(action)
    if not due:
        return [], set()
    runs, investigations, evidence_cases, _stored, statuses = _case_lookups(due)
    resolved = {
        a.action_id: _case_ids_for_action(a, runs, investigations, evidence_cases)
        for a in due
    }
    if wanted is not None:
        due = [a for a in due if wanted in resolved[a.action_id]]
    hidden, _readers = _restricted_cases(
        {c for a in due for c in resolved[a.action_id]}
    )
    with get_db_manager().session_scope() as session:
        rows_by_id = {
            c.case_id: c
            for c in case_rows(session, {c for a in due for c in resolved[a.action_id]})
        }
        owners = {cid: c.assignee for cid, c in rows_by_id.items()}
        # Who answers for each, named even when they no longer qualify, whether they
        # still do (#7462), and whether it may be changed. Readable items only: a
        # placeholder names nobody.
        answerable = answerers(
            session,
            [a for a in due if not any(c in hidden for c in resolved[a.action_id])],
            resolved,
        )
    items: List[Dict[str, Any]] = []
    hidden_ids: set[str] = set()
    for action in due:
        cases = resolved[action.action_id]
        review_at = action.parameters["review_at"]
        created = _iso_utc(_review_time(review_at))
        order = (_KIND_RANK[REVIEW_KIND], created, action.action_id)
        if any(c in hidden for c in cases):
            # The line a hidden ask gets: no case, action or words. Asked for one
            # readable case, an action that also names a hidden one adds none.
            if wanted is None:
                item = _restricted_item(action, REVIEW_KIND)
                item["created_at"] = created
                item["_ord"] = order
                items.append(item)
            hidden_ids.update(c for c in cases if c in hidden)
            continue
        # What permitted it: the recorded permission, else who accepted it.
        approver = action.permitted_by
        if not approver or approver == NOT_RECORDED:
            approver = action.approved_by or NOT_RECORDED
        owner = (owners.get(cases[0]) if cases else None) or None
        items.append(
            {
                "kind": REVIEW_KIND,
                "source_id": action.action_id,
                "title": f"Containment to review: {action.title}",
                "reason": (
                    f"In force until {action.parameters['until']}; a close left it "
                    "for a person"
                    if action.parameters.get("until")
                    else "In force with no end time; it was due for review"
                ),
                "created_at": created,
                "reversibility": REVERSIBLE,
                "case_id": cases[0] if cases else None,
                "case_ids": cases,
                "finding_id": None,
                "run_id": None,
                "checkpoint_id": None,
                "checkpoint_class": None,
                "hypotheses": [],
                "containment_review": {
                    "action_type": action.action_type,
                    "target": action.target,
                    "undo_verb": UNDO_VERBS.get(action.action_type, "Release"),
                    "review_at": review_at,
                    "carried_out_at": action.executed_at,
                    "in_force": action.in_force["words"],
                    "approver": approver,
                    "owner": owner,
                    "responsible": answerable.get(action.action_id, {}).get(
                        "responsible"
                    ),
                    "responsible_state": answerable.get(action.action_id, {}).get(
                        "responsible_state"
                    ),
                    "can_change_responsible": can_name_responsible(action),
                    "case_closed": bool(cases)
                    and all(statuses.get(c) == CLOSED for c in cases),
                },
                "_ord": order,
            }
        )
    return items, hidden_ids


# ---- A containment whose test failed (#7678) --------------------------------
# A carried-out contain_workload whose emulated step ran to its end while it was in
# force (containment_tests writes ``parameters.outcome``). Listed until a person
# answers it (``answered`` inside that outcome) or a later test replaces the result.
# Answered with Test again, Release (the undo) or Keep with a reason; Keep never
# lifts enforce_record's hold on the policy.
TEST_KIND = "containment_test_failed"


def test_failed_due(action: PendingAction) -> bool:
    """Whether this act's containment test failed and no person has answered it:
    an executed contain_workload, not an undo, in force or Vigil can't tell."""
    from core.response.containment import CANT_TELL, IN_FORCE
    from core.response.containment_tests import FAILED, KIND, KIND_TAG

    params = action.parameters or {}
    said = params.get("outcome")
    return (
        action.status == ActionStatus.EXECUTED.value
        and action.action_type == KIND
        and not params.get("undoes")
        and isinstance(said, dict)
        and said.get("kind") == KIND_TAG
        and said.get("outcome") == FAILED
        and not said.get("answered")
        and (action.in_force or {}).get("state") in (IN_FORCE, CANT_TELL)
    )


def _test_failed_entries(
    wanted: Optional[str],
) -> tuple[List[Dict[str, Any]], set[str]]:
    """One item per act ``test_failed_due`` reads, as ``_review_entries`` lists its
    own: hidden cases are placeholders, a closed case's item is listed too."""
    from core.response.containment_tests import KIND, KIND_TAG
    from core.response.enforce_record import _parse

    outcome = ApprovalActionRow.parameters["outcome"]
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(ApprovalActionRow)
            .where(ApprovalActionRow.status == ActionStatus.EXECUTED.value)
            .where(ApprovalActionRow.action_type == KIND)
            .where(outcome["kind"].astext == KIND_TAG)
            .where(outcome["outcome"].astext == "failed")
            .where(ApprovalActionRow.parameters["undoes"].astext.is_(None))
            .order_by(ApprovalActionRow.created_at.asc())
        ).scalars()
        due = [a for a in map(_row_to_pending, rows) if test_failed_due(a)]
    if not due:
        return [], set()
    runs, investigations, evidence_cases, _stored, statuses = _case_lookups(due)
    resolved = {
        a.action_id: _case_ids_for_action(a, runs, investigations, evidence_cases)
        for a in due
    }
    if wanted is not None:
        due = [a for a in due if wanted in resolved[a.action_id]]
    hidden, _readers = _restricted_cases(
        {c for a in due for c in resolved[a.action_id]}
    )
    items: List[Dict[str, Any]] = []
    hidden_ids: set[str] = set()
    for action in due:
        cases = resolved[action.action_id]
        said = action.parameters["outcome"]
        at = _review_time(said.get("at"))
        created = _iso_utc(at) if at else ""
        order = (_KIND_RANK[TEST_KIND], created, action.action_id)
        if any(c in hidden for c in cases):
            if wanted is None:
                item = _restricted_item(action, TEST_KIND)
                item["created_at"] = created
                item["_ord"] = order
                items.append(item)
            hidden_ids.update(c for c in cases if c in hidden)
            continue
        workload, _, policy = _parse(KIND, action.target) or (None, None, None)
        items.append(
            {
                "kind": TEST_KIND,
                "source_id": action.action_id,
                "title": f"Containment test failed: {workload or action.target} "
                f"under policy {policy or 'unknown'}",
                "reason": "The emulated step ran to its end while this was in "
                "force; until a later test holds or a person approves one, no run "
                "alone enforces this policy",
                "created_at": created,
                "reversibility": REVERSIBLE,
                "case_id": cases[0] if cases else None,
                "case_ids": cases,
                "finding_id": None,
                "run_id": None,  # no run waits on it: the failed one is below
                "checkpoint_id": None,
                "checkpoint_class": None,
                "hypotheses": [],
                "containment_test": {
                    "target": action.target,
                    "workload": workload,
                    "policy": policy,
                    "run_id": said.get("run_id"),
                    "at": said.get("at"),
                    "reason": said.get("reason"),
                    "undo_verb": "Release",
                    "in_force": action.in_force["words"],
                    "case_closed": bool(cases)
                    and all(statuses.get(c) == CLOSED for c in cases),
                },
                "_ord": order,
            }
        )
    return items, hidden_ids


class TestNotFailed(Exception):
    """The act is not waiting on an answer to a failed test with that run."""


def keep_failed_test(
    action_id: str,
    run_id: str,
    answer: Dict[str, Any],
    pick: Optional[str] = None,
    person: bool = True,
) -> Optional[Dict[str, Any]]:
    """Keep a contain_workload whose test failed: ``answer`` (who, at, reason) is
    written as ``answered`` inside ``parameters.outcome``, under the row's lock.
    The first answer stands: returns it and changes nothing; None when this one
    was recorded. A closed case is reopened first with the reason, as a review's
    answer is. Raises ``ActionNotFound``, ``ClosedAnswerRefused`` or
    ``TestNotFailed`` (not that failed run, already replaced, or not in force)."""
    with get_db_manager().session_scope() as session:
        row = session.get(ApprovalActionRow, action_id, with_for_update=True)
        if row is None:
            raise ActionNotFound(action_id)
        current = row.parameters or {}
        said = (
            current.get("outcome") if isinstance(current.get("outcome"), dict) else {}
        )
        if said.get("run_id") == run_id and said.get("answered"):
            return said["answered"]
        action = _row_to_pending(row)
        if said.get("run_id") != run_id or not test_failed_due(action):
            raise TestNotFailed(f"{action_id} is not waiting on that failed test")
        closed = _reopen_to_answer(
            session,
            action,
            answer.get("reason", ""),
            answer.get("who", ""),
            pick,
            reopen=person,
        )
        if closed and not person:
            raise TestNotFailed(
                "Its case is closed: only a person in the console answers there"
            )
        # A new dict: an in-place change to a JSON column is not flushed.
        row.parameters = {**current, "outcome": {**said, "answered": answer}}
    return None


# ---- Failed steps (#7013) ---------------------------------------------------
# A containment or drafted fix that failed, a release owed for an hour, and an act
# the tool never confirmed for a day come back to a person. All derived at each read
# from the keys the new code writes (see WATCHED): no ask object, no new table.


def _when(value: Any) -> Optional[datetime]:
    """``value`` as a naive UTC time, or None."""
    return _naive(_at(value))


def _superseded(session, row: ApprovalActionRow) -> bool:
    """Whether another executed row of the same act on the same target, made later,
    is in force: the step worked some other way."""
    from core.response.proposal_targets import UNDONE_STATE, undone

    undoing = bool((row.parameters or {}).get("undoes"))
    state = (UNDONE_STATE if undoing else DONE_STATE).get(row.action_type)
    if state is None:
        return False
    marked = ApprovalActionRow.parameters["undoes"].astext
    others = session.execute(
        select(ApprovalActionRow)
        .where(ApprovalActionRow.action_type == row.action_type)
        .where(ApprovalActionRow.target == row.target)
        .where(ApprovalActionRow.status == ActionStatus.EXECUTED.value)
        .where(ApprovalActionRow.created_at > row.created_at)
        .where(ApprovalActionRow.execution_result["state"].astext == state)
        .where(marked.isnot(None) if undoing else marked.is_(None))
    ).scalars()
    return any(not undone(o.action_type, o.execution_result) for o in others)


def step_trigger(
    session, row: ApprovalActionRow, now: datetime
) -> Optional[Dict[str, Any]]:
    """Why ``row`` is a failed step now, or None: ``why`` (failed, owed,
    unconfirmed, interrupted), when it began waiting (``since``), and the person's
    ``answer`` that dealt with it, if one stands. A row without the keys the new
    code writes is never one, and one something else cleared is not."""
    from core.auth.tool_principal import SYSTEM_UNDO

    if row.action_type not in (*CONTAINMENT_TYPES, OPEN_FIX):
        return None
    params, result = row.parameters or {}, row.execution_result or {}
    undoing = bool(params.get("undoes"))
    began = None  # what an answer must come after, when not ``since``
    if row.status == ActionStatus.FAILED.value:
        since = _when(result.get("failed_at"))
        # A system undo that failed is tried again: the owed release speaks for it.
        if since is None or (undoing and row.approved_by == SYSTEM_UNDO.username):
            return None
        why = "failed"
    elif row.status == ActionStatus.EXECUTED.value:
        if result.get("state") == "requested":
            since = _when(result.get("requested_at"))
            if since is None or now - since < UNCONFIRMED_AFTER:
                return None
            why = "unconfirmed"
        else:
            began = _when(params.get(RELEASE_BLOCKED))
            due = _release_due(row, now) if began else None
            if began is None or due is None or now - due[1] < RELEASE_OWED_AFTER:
                return None
            # A release under way is waiting on the tool, not owed.
            if _open_lift(session, row.action_id):
                return None
            since, why = due[1], "owed"
    elif row.status == ActionStatus.APPROVED.value:
        reading = attempt_of(row) if params.get(WATCHED) and is_act(row) else None
        if not (reading or {}).get("interrupted"):
            return None
        since = _when(reading.get("unanswered_at")) or _when(
            reading.get("set_going_at")
        )
        if since is None or now - since < UNCONFIRMED_AFTER:
            return None
        why = "interrupted"
    else:
        return None
    if why != "owed" and _superseded(session, row):
        return None
    after = began or since
    answer = next(
        (
            one
            for one in params.get(DEALT_WITH) or []
            if isinstance(one, dict) and (_when(one.get("at")) or datetime.min) >= after
        ),
        None,
    )
    return {"why": why, "since": since, "answer": answer}


def _clock(value: Any) -> str:
    """``value`` as a reader's UTC time, or as it was stored."""
    at = _when(value)
    return f"{at:%Y-%m-%d %H:%M} UTC" if at else str(value)


def _step_reason(action: PendingAction, why: str, since: datetime) -> str:
    result = action.execution_result or {}
    when = _clock(since)
    if why == "failed":
        return f"Failed: {str(result.get('error') or 'no reason recorded')[:300]}"
    if why == "owed":
        return (
            f"The release was due {when} and has not worked since. Vigil cannot "
            "end it: the tool is not connected, has no undo, or its setup changed"
        )
    if why == "unconfirmed":
        return f"The tool accepted it at {when} and has not confirmed it since"
    reading = action.attempt or {}
    if reading.get("started"):
        return (
            f"The attempt set going at {when} by "
            f"{reading.get('unanswered_by') or 'unknown'} has no recorded answer: "
            "Vigil cannot tell whether it took effect"
        )
    return (
        f"Approved by {action.approved_by} and set going at {when}, it was never sent"
    )


def run_again(action: PendingAction, why: str) -> tuple[Optional[str], Optional[str]]:
    """The action Run again sends and how (``approve`` or ``undo``), or None. It
    re-approves a failed or interrupted act; a failed lift is lifted again from its
    original; an owed release is lifted now. An unconfirmed act has none."""
    if why == "owed":
        return action.action_id, "undo"
    if (action.parameters or {}).get("undoes") and why == "failed":
        return action.parameters["undoes"], "undo"
    if why in ("failed", "interrupted"):
        return action.action_id, "approve"
    return None, None


def _step_item(
    action: PendingAction,
    trigger: Dict[str, Any],
    resolved: List[str],
    closed: bool,
    stored: set[str],
) -> Dict[str, Any]:
    why, since = trigger["why"], trigger["since"]
    params = action.parameters or {}
    again, via = run_again(action, why)
    return {
        "kind": "failed_step",
        "step": why,
        "source_id": action.action_id,
        "title": action.title,
        "reason": _step_reason(action, why, since),
        "created_at": _iso_utc(since),
        "reversibility": action.reversibility,
        "case_id": resolved[0] if resolved else None,
        "case_ids": resolved,
        "finding_id": next(
            (one for one in _evidence_ids(action) if one in stored), None
        ),
        "run_id": action.workflow_run_id,
        "containment": params.get("containment"),
        "run_again_id": again,
        "run_again_via": via,
        "closed_case": closed,
        "_ord": (_ASK_RANK, _iso_utc(since), action.action_id),
    }


def waiting_steps(session, now: datetime) -> List[tuple[PendingAction, Dict[str, Any]]]:
    """Every row ``step_trigger`` says waits on a person with no standing answer,
    with its trigger: the one rule of what a failed step is."""
    kinds = [*CONTAINMENT_TYPES, OPEN_FIX]
    result, params = ApprovalActionRow.execution_result, ApprovalActionRow.parameters
    rows = session.execute(
        select(ApprovalActionRow)
        .where(ApprovalActionRow.action_type.in_(kinds))
        .where(
            or_(
                (ApprovalActionRow.status == ActionStatus.FAILED.value)
                & result["failed_at"].astext.isnot(None),
                (ApprovalActionRow.status == ActionStatus.EXECUTED.value)
                & (
                    result["requested_at"].astext.isnot(None)
                    | params[RELEASE_BLOCKED].astext.isnot(None)
                ),
                (ApprovalActionRow.status == ActionStatus.APPROVED.value)
                & params[WATCHED].astext.isnot(None),
            )
        )
    ).scalars()
    found = []
    for row in rows:
        trigger = step_trigger(session, row, now)
        if trigger is not None and trigger["answer"] is None:
            found.append((_row_to_pending(row), trigger))
    return found


def _failed_steps(wanted: Optional[str]) -> tuple[List[Dict[str, Any]], set[str]]:
    """One failed_step item per row that is one, and the ids of cases the caller
    can't read that hold one: each of those is counted by its placeholder. On a
    closed case a containment's item stays and any other failed step leaves."""
    with get_db_manager().session_scope() as session:
        found = waiting_steps(session, utcnow())
    if not found:
        return [], set()
    actions = [action for action, _ in found]
    runs, investigations, evidence_cases, stored, statuses = _case_lookups(actions)
    resolved = {
        a.action_id: _case_ids_for_action(a, runs, investigations, evidence_cases)
        for a in actions
    }
    hidden, _readers = _restricted_cases({c for ids in resolved.values() for c in ids})
    items: List[Dict[str, Any]] = []
    unreadable: set[str] = set()
    for (original, trigger), action in zip(found, screen_actions(actions, resolved)):
        cases = resolved[original.action_id]
        if wanted is not None and wanted not in cases:
            continue
        closed = _cases_closed(statuses, cases)
        if closed and original.action_type == OPEN_FIX:
            continue
        if action.restricted:
            unreadable.update(c for c in cases if c in hidden)
            if wanted is None:
                item = _restricted_item(action, "failed_step")
                item["_ord"] = (_ASK_RANK, _iso_utc(trigger["since"]), action.action_id)
                items.append(item)
            continue
        items.append(_step_item(original, trigger, cases, closed, stored))
    return items, unreadable


def reopen_before(
    action_id: str, why: str, by: str, pick: Optional[str] = None
) -> Callable[[Any], None]:
    """What a person's Release or Run again of a containment runs before it writes,
    in its own transaction: the reopen an answer to ``action_id`` on a closed case
    makes (#7353), so a refused one leaves the case closed. Raises ``NotAFailedStep``
    (not a containment) or ``ClosedAnswerRefused`` when called."""

    def reopen(session) -> None:
        row = session.get(ApprovalActionRow, action_id)
        if row is None or row.action_type not in CONTAINMENT_TYPES:
            raise NotAFailedStep(f"{action_id} is not a containment")
        _reopen_to_answer(session, _row_to_pending(row), why, by, pick)

    return reopen


class StepAnswered(Exception):
    """The step already has a person's answer: ``answer`` is the one that stands."""

    def __init__(self, answer: Dict[str, Any]):
        super().__init__("already dealt with")
        self.answer = answer


class NotAFailedStep(Exception):
    """The row is not a failed step a person may answer now."""


def deal_with_step(
    action_id: str, by: str, why: str, pick: Optional[str] = None
) -> Dict[str, Any]:
    """Append ``{by, at, why}`` to the row's answers, under its lock. The first
    answer to a step stands: a second raises ``StepAnswered`` with it. On a closed
    case the answer reopens it first, in this transaction, with the same reason
    (``pick``: which case, when it is on several that are closed). Raises
    ``ActionNotFound``, ``ClosedAnswerRefused``, ``NotAFailedStep`` (not listed)."""
    now = utcnow()
    with get_db_manager().session_scope() as session:
        row = session.get(ApprovalActionRow, action_id, with_for_update=True)
        if row is None:
            raise ActionNotFound(action_id)
        _refuse_unreadable(row)
        trigger = step_trigger(session, row, now)
        if trigger is None:
            raise NotAFailedStep(f"{action_id} is not a step waiting on a person")
        if trigger["answer"] is not None:
            raise StepAnswered(trigger["answer"])
        _reopen_to_answer(session, _row_to_pending(row), why, by, pick)
        answer = {"by": by, "at": now.isoformat(), "why": why}
        row.parameters = {
            **(row.parameters or {}),
            DEALT_WITH: [*(row.parameters or {}).get(DEALT_WITH, []), answer],
        }
        session.flush()
        return answer


# ---- Released outside Vigil (#7014) -----------------------------------------
# A confirmed containment the tool shows released that Vigil did not release, or no
# longer holds by its own ID. Derived at each read from the keys the checks write on
# the act's own row (see OUTSIDE_ANSWERS): no ask object, no table. The act stays
# no longer in force whatever happens to the item.


def outside_trigger(
    session, row: ApprovalActionRow, now: datetime
) -> Optional[Dict[str, Any]]:
    """Why ``row`` is a released-outside item now, or None: ``why`` (released, or
    gone: the tool no longer has it by its ID), ``since``, a person's ``answer`` that
    left it released, and ``proposed``: a contain-again proposal still open."""
    if row.status != ActionStatus.EXECUTED.value:
        return None
    if row.action_type not in CONTAINMENT_TYPES:
        return None
    params, result = row.parameters or {}, row.execution_result or {}
    if params.get("undoes"):
        return None
    out = result.get("released_outside")
    if isinstance(out, dict) and not out.get("back_at"):
        why, since = "released", _when(out.get("at"))
    elif result.get("gone_since") and result.get("state") == DONE_STATE.get(
        row.action_type
    ):
        why, since = "gone", _when(result.get("gone_since"))
    else:
        return None
    # Contained again by any action: the item ends, the act stays no longer in force.
    if since is None or _superseded(session, row):
        return None
    answers = [
        one for one in params.get(OUTSIDE_ANSWERS) or [] if isinstance(one, dict)
    ]
    later = [one for one in answers if (_when(one.get("at")) or datetime.min) >= since]
    left = next((one for one in later if one.get("kind") == LEFT_RELEASED), None)
    proposed = None
    for one in reversed([one for one in later if one.get("kind") == CONTAIN_AGAIN]):
        asked = session.get(ApprovalActionRow, one.get("action_id") or "")
        if asked is not None and asked.status in (
            ActionStatus.PENDING.value,
            ActionStatus.APPROVED.value,
        ):
            proposed = asked.action_id
        break
    return {"why": why, "since": since, "answer": left, "proposed": proposed}


def _outside_reason(action: PendingAction, why: str, since: datetime) -> str:
    vendor = (action.execution_result or {}).get("vendor") or "The tool"
    when = _clock(since)
    if why == "gone":
        return (
            f"{vendor} no longer has what Vigil placed, asked by its own ID, since "
            f"{when}. Vigil can't tell whether it was released, and still counts it in force"
        )
    return (
        f"{vendor} shows it released, and Vigil did not release it. Vigil noticed "
        f"{when}; it no longer counts it in force"
    )


def _outside_items(wanted: Optional[str]) -> tuple[List[Dict[str, Any]], set[str]]:
    """One released_outside item per row that is one, and the ids of cases the caller
    can't read that hold one (each counted by its placeholder)."""
    now = utcnow()
    result = ApprovalActionRow.execution_result
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(ApprovalActionRow)
            .where(ApprovalActionRow.action_type.in_(list(CONTAINMENT_TYPES)))
            .where(ApprovalActionRow.status == ActionStatus.EXECUTED.value)
            .where(
                or_(
                    result["released_outside"].astext.isnot(None),
                    result["gone_since"].astext.isnot(None),
                )
            )
        ).scalars()
        found = []
        for row in rows:
            trigger = outside_trigger(session, row, now)
            if trigger is not None and trigger["answer"] is None:
                found.append((_row_to_pending(row), trigger))
    if not found:
        return [], set()
    actions = [action for action, _ in found]
    runs, investigations, evidence_cases, stored, statuses = _case_lookups(actions)
    resolved = {
        a.action_id: _case_ids_for_action(a, runs, investigations, evidence_cases)
        for a in actions
    }
    hidden, _readers = _restricted_cases({c for ids in resolved.values() for c in ids})
    items: List[Dict[str, Any]] = []
    unreadable: set[str] = set()
    for (original, trigger), action in zip(found, screen_actions(actions, resolved)):
        cases = resolved[original.action_id]
        if wanted is not None and wanted not in cases:
            continue
        since = trigger["since"]
        if action.restricted:
            unreadable.update(c for c in cases if c in hidden)
            if wanted is None:
                item = _restricted_item(action, "released_outside")
                item["_ord"] = (_ASK_RANK, _iso_utc(since), action.action_id)
                items.append(item)
            continue
        items.append(
            {
                "kind": "released_outside",
                "step": trigger["why"],
                "source_id": original.action_id,
                "title": original.title,
                "reason": _outside_reason(original, trigger["why"], since),
                "created_at": _iso_utc(since),
                "reversibility": original.reversibility,
                "case_id": cases[0] if cases else None,
                "case_ids": cases,
                "finding_id": next(
                    (one for one in _evidence_ids(original) if one in stored), None
                ),
                "run_id": original.workflow_run_id,
                "proposed_again_id": trigger["proposed"],
                "closed_case": _cases_closed(statuses, cases),
                "_ord": (_ASK_RANK, _iso_utc(since), original.action_id),
            }
        )
    return items, unreadable


class NotOutside(Exception):
    """The row is not a released-outside item a person may answer now."""


def answer_outside(
    action_id: str,
    by: str,
    principal_id: Optional[str],
    kind: str,
    why: str,
    pick: Optional[str] = None,
) -> Dict[str, Any]:
    """Append ``{kind, by, at, why}`` to the row's answers, under its lock: leave it
    released, or contain it again, which proposes the act through ``_put_action`` as a
    person's own ask, so every gate on a proposal still applies. The first
    leave-released stands: a second raises ``StepAnswered`` with it. Raises
    ``ActionNotFound``, ``ClosedAnswerRefused``, ``NotOutside`` (not listed, or a
    proposal already open). On a closed case either answer reopens it first with the
    same reason (``pick``: which case, when it is on several that are closed); a
    contain-again's reopen is its own transaction, before the proposal, which a
    closed case would settle at once."""
    now = utcnow()
    proposal: Optional[PendingAction] = None
    if kind == CONTAIN_AGAIN:
        # Proposed before the row is locked: a proposal touches its cases' rows.
        with get_db_manager().session_scope() as session:
            row = session.get(ApprovalActionRow, action_id)
            if row is None:
                raise ActionNotFound(action_id)
            _refuse_unreadable(row)
            trigger = outside_trigger(session, row, now)
            if trigger is None:
                raise NotOutside(f"{action_id} is not released outside Vigil")
            if trigger["proposed"]:
                raise NotOutside(f"{trigger['proposed']} already proposes it")
            asked = sum(
                1
                for one in (row.parameters or {}).get(OUTSIDE_ANSWERS) or []
                if isinstance(one, dict) and one.get("kind") == CONTAIN_AGAIN
            )
            action = _row_to_pending(row)
            cases = _resolved_cases(session, action)
            # The reopen asks again what a close settled, a proposal of this one too.
            if _reopen_to_answer(session, action, why, by, pick):
                session.flush()
                trigger = outside_trigger(session, row, now)
                if trigger is not None and trigger["proposed"]:
                    raise NotOutside(f"{trigger['proposed']} already proposes it")
        proposal, _ = ApprovalService()._put_action(
            action_type=ActionType(action.action_type),
            title=f"Contain again: {action.title}",
            description=f"Contains {action.target} again, after {action_id} was released outside Vigil",
            target=action.target,
            reason=f"{by} asked to contain {action.target} again: it was released outside Vigil"
            + (f" ({why})" if why else ""),
            evidence=list(action.evidence or []),
            created_by=by,
            created_by_principal_id=principal_id,
            parameters={"case_ids": cases, "contains_again": action_id},
            # One key per ask: a rejected proposal is asked again, not returned.
            idempotency_key=f"contain-again:{action_id}:{asked}",
            human_only=True,
        )
    with get_db_manager().session_scope() as session:
        row = session.get(ApprovalActionRow, action_id, with_for_update=True)
        if row is None:
            raise ActionNotFound(action_id)
        _refuse_unreadable(row)
        trigger = outside_trigger(session, row, now)
        if trigger is None:
            raise NotOutside(f"{action_id} is not released outside Vigil")
        if kind == LEFT_RELEASED:
            if trigger["answer"] is not None:
                raise StepAnswered(trigger["answer"])
            _reopen_to_answer(session, _row_to_pending(row), why, by, pick)
        answer = {"kind": kind, "by": by, "at": now.isoformat(), "why": why}
        if proposal is not None:
            answer["action_id"] = proposal.action_id
        row.parameters = {
            **(row.parameters or {}),
            OUTSIDE_ANSWERS: [*(row.parameters or {}).get(OUTSIDE_ANSWERS, []), answer],
        }
        session.flush()
        return answer


def _waiting_rows() -> tuple[List[PendingAction], List[PendingAction]]:
    """Pending asks, and every pending or approved row, from one read.

    The second list is response work still open: a pending ask or an approved
    action not yet carried out. Same test as ``close_check``'s steps.
    """
    db = get_db_manager()
    with db.session_scope() as session:
        rows = (
            session.execute(
                select(ApprovalActionRow)
                .where(
                    ApprovalActionRow.status.in_(
                        (ActionStatus.PENDING.value, ActionStatus.APPROVED.value)
                    )
                )
                .order_by(ApprovalActionRow.created_at.asc())
            )
            .scalars()
            .all()
        )
        tracked = [_row_to_pending(row) for row in rows]
    attach_reviews(tracked)
    pending = [
        action
        for action in tracked
        if action.status == ActionStatus.PENDING.value and action.requires_approval
    ]
    return pending, tracked


def _attach_case_titles(items: List[Dict[str, Any]]) -> None:
    """Attach ``case_title`` to each non-restricted item that names a case.

    ``open_case`` items already carry the case title in ``title``; approvals,
    checkpoints, recommendations, parked hunts and blocked runs carry the ask
    or block state in ``title``, so Home needs ``case_title`` to identify the
    case on the card. Restricted placeholders never receive a case title.
    """
    need: set[str] = set()
    for item in items:
        if item.get("restricted") or not item.get("case_id"):
            item["case_title"] = None
            continue
        if item.get("case_title"):
            continue
        if item.get("kind") == "open_case" and item.get("title"):
            item["case_title"] = item["title"]
            continue
        need.add(item["case_id"])
    if not need:
        return
    with get_db_manager().session_scope() as session:
        titles = {
            cid: title
            for cid, title in session.query(Case.case_id, Case.title).filter(
                Case.case_id.in_(need)
            )
            if title
        }
    for item in items:
        if "case_title" in item:
            continue
        item["case_title"] = titles.get(item["case_id"])


def _case_count(items: List[Dict[str, Any]], unreadable: set[str]) -> int:
    """Distinct cases, plus one per caseless item, plus one placeholder per
    case the caller cannot read however many asks and entries it holds."""
    cases: set[str] = set()
    caseless = 0
    for item in items:
        if item.get("restricted"):
            continue
        ids = [one for one in item.get("case_ids") or [] if one]
        if ids:
            cases.update(ids)
        else:
            caseless += 1
    return len(cases) + caseless + len(unreadable)


def needs_you(case_id: Optional[str] = None) -> Dict[str, Any]:
    """What waits on a person.

    Pending asks, oldest first (and, among them, failed steps: a containment or
    fix that failed, a release owed an hour, an act unconfirmed a day), then hunts stopped at a limit, and one entry
    per open case whose run since it last moved on ended in an alarm, unsettled
    or held-dismissal group. ``count`` is cases, not items: one per distinct
    case, one per item with no case, and one placeholder per case the caller
    cannot read. Asked for one case, a readable case returns its items and an
    unreadable one returns nothing.

    Not ``list_pending_approvals`` or ``list_actions``: those are newest-first,
    and ``list_actions`` stops at 500, which hides the oldest asks.

    Demo mode has no approval rows. The open cases are what Home lists, and
    opening one is the answer, so this does not read the approval table.
    """
    from core.config import is_demo_mode

    if is_demo_mode():
        from core.findings.demo_reads import load_demo, needs_you_items

        _findings, cases = load_demo()
        return needs_you_items(cases, case_id)
    wanted = _text_id(case_id)
    actions, tracked = _waiting_rows()
    runs, investigations, evidence_cases, stored = _case_lookups(tracked)[:4]
    with get_db_manager().session_scope() as session:
        edges = merges.edges(session)
    by_action = {
        action.action_id: _case_ids_for_action(
            action, runs, investigations, evidence_cases, edges
        )
        for action in tracked
    }
    # An answered run question stays approved but waits on nothing: its run resumed.
    outstanding = {
        cid
        for action in tracked
        if action.status == ActionStatus.PENDING.value or not _is_run_question(action)
        for cid in by_action[action.action_id]
    }
    items: List[Dict[str, Any]] = []
    unreadable: set[str] = set()
    hidden_asks, _readers = _restricted_cases(
        {cid for action in actions for cid in by_action.get(action.action_id, [])}
    )
    for original, action in zip(actions, screen_actions(list(actions), by_action)):
        resolved = by_action[action.action_id]
        if wanted is not None and wanted not in resolved:
            continue
        kind = _kind_for_action(original)
        if action.restricted:
            # Asked by case, a case the caller can't read has nothing to show.
            # The case still counts once, with whatever else it holds.
            if wanted is None:
                item = _restricted_item(action, kind)
                item["_ord"] = (
                    _ASK_RANK,
                    action.created_at or "\uffff",
                    action.action_id,
                )
                items.append(item)
                unreadable.update(cid for cid in resolved if cid in hidden_asks)
            continue
        item = {
            "kind": kind,
            "disposition": action.disposition,
            "can_carry_out": original.can_carry_out,
            "source_id": action.action_id,
            "title": action.title,
            "reason": split_decision_rule(action.reason)[0],
            "created_at": action.created_at,
            "reversibility": action.reversibility,
            "case_id": resolved[0] if resolved else None,
            "case_ids": resolved,
            # Agent-written evidence is any text: only a stored alert counts.
            "finding_id": next(
                (one for one in _evidence_ids(action) if one in stored), None
            ),
            "run_id": action.workflow_run_id,
            "waiting": action.waiting,
            "review": action.review,
            "containment": (action.parameters or {}).get("containment"),
            # The score the person deciding sees (#5278); None when unscored.
            "step_score": _decider_score(action.parameters),
            "target_named": (action.parameters or {}).get(TARGET_NAMED),
            **_checkpoint_fields(action),
        }
        item["_ord"] = (_ASK_RANK, action.created_at or "\uffff", action.action_id)
        items.append(item)
    pending_runs = {action.workflow_run_id for action in actions}
    blocked = _blocked_runs({run for run in pending_runs if run}, edges)
    parked_runs = _parked_runs({run for run in pending_runs if run}, blocked, edges)
    hidden, _readers = _restricted_cases(
        {p["case_id"] for p in parked_runs if p["case_id"]}
    )
    for parked in parked_runs:
        started = parked.pop("_started", "")
        if wanted is not None and parked["case_id"] != wanted:
            continue
        # A stopped hunt on a case the caller can't read counts in that
        # case's placeholder, and is not listed on its own.
        if parked["case_id"] in hidden:
            if wanted is None and parked["case_id"]:
                unreadable.add(parked["case_id"])
            continue
        rank = parked.pop("_rank", _ASK_RANK)
        parked["_ord"] = (rank, started or "\uffff", parked["source_id"])
        items.append(parked)
    every = _case_runs(wanted, edges)
    entries, hidden_entries = _group_entries(outstanding, wanted, blocked, every)
    items.extend(entries)
    # A resolved Jira issue on an open case, a close prepared for a person (#6942).
    resolved, hidden_jira = _jira_entries(wanted, every, blocked)
    items.extend(resolved)
    hidden_entries |= hidden_jira
    # An agent's waiting close, ready for a person (#7152): it stands in for the
    # case's other items about the same steps.
    ready, hidden_ready = _ready_entries(wanted)
    hidden_entries |= hidden_ready
    covered = {
        i["action_id"]
        for r in ready
        for i in r["ready_to_close"]["person"] + r["ready_to_close"]["vigil"]
        if i.get("action_id")
    }
    items.extend(ready)
    # A containment with no end time that is due for review, on any case (#7015).
    reviews, hidden_reviews = _review_entries(wanted)
    items.extend(reviews)
    hidden_entries |= hidden_reviews
    # A containment whose test failed, until a person answers it (#7678).
    tests, hidden_tests = _test_failed_entries(wanted)
    items.extend(tests)
    hidden_entries |= hidden_tests
    # Open challenges, even while a run works the case (#7005).
    challenged, hidden_challenges = _challenge_entries(wanted)
    hidden_entries |= hidden_challenges
    # A failed, owed or unconfirmed step (#7013): ranked with the asks.
    steps, hidden_steps = _failed_steps(wanted)
    items.extend(steps)
    hidden_entries |= hidden_steps
    # A confirmed containment released in the tool, not by Vigil (#7014).
    outside, hidden_outside = _outside_items(wanted)
    items.extend(outside)
    hidden_entries |= hidden_outside
    if wanted is None:
        items.extend(_proven_caseless())
        items.extend(challenged)
    if wanted is None:
        unreadable.update(hidden_entries)
    elif wanted in hidden_entries:
        return {"count": 0, "items": []}
    else:
        items.extend(challenged)
    # The case's items about the held steps are answered inside its Ready to close.
    for r in ready:
        r["ready_to_close"]["steps"] = [
            {k: v for k, v in i.items() if k != "_ord"}
            for i in items
            if i is not r
            and i.get("source_id") in covered
            and r["case_id"] in (i.get("case_ids") or [])
        ]
    items = [i for i in items if i.get("source_id") not in covered]
    items.sort(key=lambda item: item["_ord"])
    for item in items:
        item.pop("_ord", None)
    _attach_case_titles(items)
    if wanted is not None:
        return {"count": 1 if items else 0, "items": items}
    return {"count": _case_count(items, unreadable), "items": items}


def stop_interrupted() -> Dict[str, Any]:
    """What starting the emergency Stop's runs again covers (#7021).

    ``cases``: the open cases Needs you lists as interrupted by the Stop, by the
    same rule, so a case closed, taken or run again since is not among them.
    ``caseless``: the Stop's interrupted runs with no case, by name, ended since
    the last resume. They are named, never started again.
    """
    cases = [
        {
            "case_id": item["case_id"],
            "title": item["title"],
            "run_id": item.get("run_id"),
            "investigation_id": item.get("investigation_id"),
        }
        for item in needs_you()["items"]
        if item.get("kind") == "open_case" and item.get("interrupted")
    ]
    with get_db_manager().session_scope() as session:
        since = session.execute(
            text(
                "SELECT max(occurred_at) FROM public.audit_trail"
                " WHERE payload->>'action' = 'config.change'"
                " AND payload->>'config_key' = :key"
                " AND payload->>'change_reason' = :resumed"
            ),
            {"key": CEILING_KEY, "resumed": RESUMED},
        ).scalar()
        stmt = (
            select(
                WorkflowRun.run_id,
                WorkflowRun.workflow_name,
                WorkflowRun.workflow_id,
                WorkflowRun.finished_at,
            )
            .where(WorkflowRun.deleted_at.is_(None))
            .where(WorkflowRun.ending[EMERGENCY_STOP_MARK].astext == "true")
            .where(WorkflowRun.trigger_context["case_id"].astext.is_(None))
            .order_by(WorkflowRun.finished_at)
        )
        if since is not None:
            stmt = stmt.where(WorkflowRun.finished_at > _naive(since))
        caseless = [
            {
                "run_id": row.run_id,
                "name": row.workflow_name or row.workflow_id,
                "finished_at": _iso_utc(row.finished_at) if row.finished_at else None,
            }
            for row in session.execute(stmt)
        ]
    return {"cases": cases, "caseless": caseless}


def left_offer(case_ids: Iterable[str]) -> List[Dict[str, Any]]:
    """Cases offered to start again that no longer wait on the Stop, each with why:
    closed or parked since, or moved on (run again, taken)."""
    ids = [one for one in dict.fromkeys(case_ids) if one]
    if not ids:
        return []
    with get_db_manager().session_scope() as session:
        found = {
            row.case_id: (row.title, row.status)
            for row in session.query(Case.case_id, Case.title, Case.status).filter(
                Case.case_id.in_(ids)
            )
        }
    left = []
    for case_id in ids:
        title, status = found.get(case_id, (None, None))
        if status is None:
            why = "The case is gone"
        elif status in ("closed", "parked"):
            why = f"The case is {status}"
        else:
            why = "It no longer waits on the Stop: run again or taken since"
        left.append({"case_id": case_id, "title": title or case_id, "reason": why})
    return left


def add_decision_answers(
    items: List[Dict[str, Any]], user_id: str, principal_id: Optional[str]
) -> None:
    """Whether this person may approve and reject each proposal, and why not;
    for a containment review, whether they may answer it.

    The same checks the routes enforce: the approve permission (one for both
    decisions), then four-eyes as ``approve_action`` applies it. Four-eyes never
    stops a record-only accept of a step Vigil cannot carry out (#6463), nor a
    reject. ``blocked`` is ``permission`` or ``four_eyes``; None when both are open.
    """
    from core.auth.permissions import APPROVE_PERMISSION, missing_permission
    from core.config import is_demo_mode
    from core.response.ceiling import read_ceiling

    demo = is_demo_mode()
    steps = [
        item
        for item in items
        if item["kind"] in ("failed_step", "released_outside")
        and not item.get("restricted")
        and not str(item["source_id"]).startswith("demo-")  # no row behind it
    ]
    asked = [
        item
        for item in items
        if item["kind"] in ("approval", "checkpoint", "recommendation", REVIEW_KIND)
        and not item.get("restricted")
    ]
    tests = [
        item
        for item in items
        if item["kind"] == TEST_KIND and not item.get("restricted")
    ]
    if not asked and not steps and not tests:
        return
    four_eyes = read_ceiling().four_eyes and principal_id is not None
    with get_db_manager().session_scope() as session:
        allowed = missing_permission(user_id, APPROVE_PERMISSION, session) is None
        # Run again and Mark dealt with take the permission an approval does (#7013).
        for item in steps:
            item["can_decide"] = allowed
        # Keep and Release take the approve permission; Test again is gated on its own.
        for item in tests:
            item["containment_test"]["can_answer"] = allowed and not demo
        for item in asked:
            blocked = None if allowed else "permission"
            # A review is answered by an undo or a date: no proposal, no four-eyes.
            if (
                allowed
                and four_eyes
                and item["kind"] != REVIEW_KIND
                and item.get("can_carry_out") is not False
            ):
                row = session.get(ApprovalActionRow, item["source_id"])
                if row is not None and principal_id in _proposers(session, row):
                    blocked = "four_eyes"
            item["can_approve"] = blocked is None
            item["can_reject"] = allowed
            item["blocked"] = blocked
            if item["kind"] == REVIEW_KIND:
                # On a closed case an answer reopens it first (#7353); none in demo mode.
                review = item["containment_review"]
                review["can_answer"] = allowed and not demo


def needs_you_case_ids() -> set[str]:
    """Case ids that need a person, from one ``needs_you()`` read. A closed case's
    containment review is listed but does not make its alerts wait on a person."""
    return {
        one
        for item in needs_you()["items"]
        if not (
            item.get("containment_review") or item.get("containment_test") or {}
        ).get("case_closed")
        for one in item["case_ids"]
    }


# ---- A close settles its unanswered asks (#5107) ---------------------------
# Written in the close's own transaction, so every reader agrees with Home.

SETTLED_BY = "system"
SETTLED_PREFIX = "settled:"
_LIVE = (
    ActionStatus.PENDING.value,
    ActionStatus.APPROVED.value,
    ActionStatus.EXECUTED.value,
)


def _is_run_question(action: PendingAction) -> bool:
    """A run's question or tool-approval checkpoint, as ``_asks`` and
    ``_kind_for_action`` tell it."""
    params = action.parameters if isinstance(action.parameters, dict) else {}
    checkpoint = params.get("checkpoint_id")
    return bool(action.workflow_run_id) or (
        isinstance(checkpoint, str) and bool(checkpoint.strip())
    )


def _not_the_cases_ask(row: ApprovalActionRow) -> bool:
    """A run's question (its run resumes on the answer) or a rollout: no close
    answers these."""
    params = row.parameters if isinstance(row.parameters, dict) else {}
    checkpoint = params.get("checkpoint_id")
    return (
        bool(row.workflow_run_id)
        or (isinstance(checkpoint, str) and bool(checkpoint.strip()))
        or row.action_type in ROLLOUT_ACTION_TYPES
    )


def _lock_row(session, action_id: str) -> Optional[ApprovalActionRow]:
    """The row as committed, locked; None when a decision holds it. Skipped, not
    waited on: the caller already holds the trail lock, which a decision takes
    after its row, so waiting would deadlock. Two closers are already in turn on
    that trail lock."""
    return session.execute(
        select(ApprovalActionRow)
        .where(ApprovalActionRow.action_id == action_id)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()


def _locked(session, action_ids: Iterable[str]) -> List[ApprovalActionRow]:
    """Lock rows one by one in ascending id order, so closers never cross."""
    rows = (_lock_row(session, one) for one in sorted(set(action_ids)))
    return [row for row in rows if row is not None]


# A failed end is tried again on the next tick, then after twice as long each
# time, up to this: a gateway that keeps refusing gets ~24 tries a day, not 1440.
_END_RETRY_MAX = timedelta(hours=1)


def _retry_due(failed: List[datetime], now: datetime) -> bool:
    """Whether an act whose system undos failed at ``failed`` is tried again now."""
    if not failed:
        return True
    wait = min(timedelta(minutes=2 ** (len(failed) - 1)), _END_RETRY_MAX)
    # Half a tick of slack, so the first retry lands on the next minute's tick.
    return now - max(failed) >= wait - timedelta(seconds=30)


def _release_due(
    row: ApprovalActionRow, now: datetime
) -> Optional[tuple[str, datetime]]:
    """(the undo's reason, when it was due) for an executed act with an end time
    that has passed, or that an earlier version marked ended when its case closed,
    still in its done state; else None."""
    from core.response.proposal_targets import undone

    params, result = row.parameters or {}, row.execution_result or {}
    if (
        params.get("undoes")
        or result.get("state") != DONE_STATE.get(row.action_type)
        or undone(row.action_type, result)
        # Released in the tool: nothing for Vigil to release, even if it is found held again.
        or result.get("released_outside")
        # Found in place by a reading: perhaps someone else's call, so never ended by Vigil.
        or result.get(FOUND_IN_PLACE)
    ):
        return None
    if params.get("ended"):
        return str(params["ended"]), _at(params.get("ended_at")) or now
    try:
        until = datetime.fromisoformat(str(params.get("until")).replace("Z", ""))
    except ValueError:
        return None
    return (f"ended at {params['until']}", until) if until <= now else None


def ended_acts() -> List[tuple[str, str]]:
    """(action_id, the undo's reason) for each act carried out with an end time,
    still in its done state, whose end time has passed or whose cases closed
    (#6359). A failed undo leaves it here, tried again under ``_retry_due``."""
    from core.auth.tool_principal import SYSTEM_UNDO

    now = utcnow()
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(ApprovalActionRow)
            .where(ApprovalActionRow.status == ActionStatus.EXECUTED.value)
            .where(ApprovalActionRow.parameters["until"].astext.isnot(None))
            .order_by(ApprovalActionRow.created_at.asc())
        ).scalars()
        due = [
            (row.action_id, found[0])
            for row in rows
            if (found := _release_due(row, now)) is not None
        ]
        if not due:
            return []
        failed: Dict[str, List[datetime]] = {}
        for undoes, at in session.execute(
            select(
                ApprovalActionRow.parameters["undoes"].astext,
                ApprovalActionRow.created_at,
            )
            .where(
                ApprovalActionRow.parameters["undoes"].astext.in_([a for a, _ in due])
            )
            .where(ApprovalActionRow.status == ActionStatus.FAILED.value)
            .where(ApprovalActionRow.approved_by == SYSTEM_UNDO.username)
        ):
            failed.setdefault(undoes, []).append(at)
        return [(a, why) for a, why in due if _retry_due(failed.get(a, []), now)]


def _lock_case_statuses(session, case_ids: Iterable[str]) -> Dict[str, Optional[str]]:
    """Status of each case, locked one at a time in id order. None when no row.

    Held to the end of the caller's transaction. A missing id is not closed.
    """
    statuses: Dict[str, Optional[str]] = {}
    for case_id in sorted({one for one in case_ids if one}):
        statuses[case_id] = session.execute(
            select(Case.status).where(Case.case_id == case_id).with_for_update()
        ).scalar_one_or_none()
    return statuses


def _resolved_cases(session, action: PendingAction) -> List[str]:
    """The action's cases, as ``needs_you`` resolves them, in this session."""
    runs, investigations, evidence_cases = _case_lookups([action], session)[:3]
    return _case_ids_for_action(action, runs, investigations, evidence_cases)


class ClosedAnswerRefused(SOCError):
    """An answer on a closed case was refused before anything changed. ``code`` is
    ``reason_required`` or ``pick_case`` (``cases``: the ones to pick from); the
    API's error handler renders both as a 422 body."""

    status_code = 422

    def __init__(self, message: str, code: str, cases: Iterable[str] = ()):
        super().__init__(message, code)
        self.cases = list(cases)
        if self.cases:
            self.body = {"cases": self.cases}


def _reopen_to_answer(
    session,
    action: PendingAction,
    why: str,
    by: str,
    pick: Optional[str],
    *,
    reopen: bool = True,
) -> Optional[str]:
    """When every case ``action`` is on is closed (a merged-away case is its
    survivor), reopen one in this transaction through ``reopen_case`` with the
    answer's own reason (#7353) and return it. None when one is open. The reason
    and, over several closed cases, the pick are checked before anything is
    written. ``reopen`` false only checks."""
    homes = merges.homes(merges.edges(session))
    named = _resolved_cases(session, action)
    # A merged-away case is answered on its survivor; one reopened since is its own.
    seen = _lock_case_statuses(session, named)
    cases = list(
        dict.fromkeys(
            homes.get(one, one) if seen.get(one) == CLOSED else one for one in named
        )
    )
    if not _cases_closed(_lock_case_statuses(session, cases), cases):
        return None
    if not (why or "").strip():
        raise ClosedAnswerRefused(
            "Its case is closed: say why, and it is reopened with that reason",
            "reason_required",
        )
    if len(cases) == 1:
        target = cases[0]
    elif pick in cases:
        target = pick
    else:
        raise ClosedAnswerRefused(
            "Every case it is on is closed: say which one to reopen",
            "pick_case",
            cases,
        )
    if reopen:
        from core.cases.case_workflow_service import CaseWorkflowService

        CaseWorkflowService().reopen_for_answer(session, target, why.strip(), by)
    return target


def _late_on_closed(session, row: ApprovalActionRow) -> Optional[List[str]]:
    """The row's cases when at least one resolves and every one is closed.

    Locks those rows before reading status. One open case, or an id with no
    row, leaves the proposal pending. None when it should stay pending.
    """
    cases = _resolved_cases(session, _row_to_pending(row))
    if not cases:
        return None
    statuses = _lock_case_statuses(session, cases)
    if not _cases_closed(statuses, cases):
        return None
    return cases


def _cases_closed(statuses: Dict[str, Optional[str]], cases: List[str]) -> bool:
    return bool(cases) and all(statuses.get(one) == CLOSED for one in cases)


def _arrived_after_close(cases: List[str]) -> tuple[str, str]:
    """``(rejection_reason, trail text)`` for a proposal that found its cases closed."""
    said = (
        f"arrived after {cases[0]} closed"
        if len(cases) == 1
        else "arrived after every case it named closed"
    )
    return f"{SETTLED_PREFIX} {said}", said


def _mark_arrived_after_close(
    session, row: ApprovalActionRow, cases: List[str]
) -> None:
    reason, said = _arrived_after_close(cases)
    _mark_not_taken(
        session,
        row,
        cases,
        reason=reason,
        actor=SETTLED_BY,
        principal=None,
        said=said,
        late=True,
    )


def _mark_not_taken(
    session,
    row: ApprovalActionRow,
    cases: List[str],
    *,
    reason: str,
    actor: str,
    principal: Optional[str],
    said: str,
    late: bool = False,
) -> None:
    """Write a close's Not taken on a locked pending row and one trail entry per
    case it names. ``settled_cases`` and the ``settled:`` reason are what
    ``reopen_settled`` and ``disposition_of`` tell a close from an expiry by.
    ``late``: the ask arrived after the case closed, which its entry says."""
    kind = _kind_for_action(_row_to_pending(row))
    now = utcnow()
    row.status = ActionStatus.NOT_TAKEN.value
    row.rejection_reason = reason
    row.approved_by = actor
    row.approved_by_principal_id = principal or actor
    row.approved_at = now
    # A new dict: an in-place change to a JSON column is not flushed.
    row.parameters = {**(row.parameters or {}), "settled_cases": cases}
    session.flush()
    for one in cases:
        case_trail.append_approval(
            session,
            action=case_trail.SETTLE,
            principal_id=row.approved_by_principal_id,
            action_id=row.action_id,
            username=actor,
            operator_text=f"not taken: {said} by {actor} at {now:%Y-%m-%d %H:%M}Z",
            case_id=one,
            action_type=row.action_type,
            kind=kind,
            arrived_after_close=late or None,
        )


def settled_close_reason(cases: List[str]) -> str:
    """The reason a close stores on an ask it marks Not taken.

    The closure block's preview says this before the close has written it, so
    the two cannot drift.
    """
    if len(cases) == 1:
        return f"{SETTLED_PREFIX} {cases[0]} closed with this unanswered"
    return f"{SETTLED_PREFIX} every case it named closed"


def settle_for_close(
    session, case_id: str, closer: str, principal: Optional[str] = None
) -> int:
    """Mark Not taken, by ``closer``, each pending ask naming ``case_id`` whose
    every named case is now closed. In the caller's transaction; returns how many asks.
    """
    candidates = [
        _row_to_pending(row)
        for row in session.execute(
            select(ApprovalActionRow)
            .where(ApprovalActionRow.status == ActionStatus.PENDING.value)
            .where(ApprovalActionRow.requires_approval.is_(True))
            .where(ApprovalActionRow.workflow_run_id.is_(None))
            .where(ApprovalActionRow.action_type.notin_(ROLLOUT_ACTION_TYPES))
        ).scalars()
    ]
    # Which cases a row names does not change with a close: resolve before locking.
    lookups = _case_lookups(candidates, session)[:3]
    ids = [
        a.action_id for a in candidates if case_id in _case_ids_for_action(a, *lookups)
    ]
    resolved: Dict[str, List[str]] = {}
    for row in _locked(session, ids):
        if row.status != ActionStatus.PENDING.value or _not_the_cases_ask(row):
            continue
        # Re-read from the locked row: a join may have listed another case.
        cases = _case_ids_for_action(_row_to_pending(row), *lookups)
        if case_id in cases:
            resolved[row.action_id] = cases
    if not resolved:
        return 0
    # Statuses after the locks: a peer that closed while this waited reads closed.
    named = {one for cases in resolved.values() for one in cases}
    statuses = dict(
        session.query(Case.case_id, Case.status).filter(Case.case_id.in_(named))
    )
    settled = 0
    for action_id, cases in resolved.items():
        if not all(statuses.get(one) == CLOSED for one in cases):
            continue
        reason = settled_close_reason(cases)
        _mark_not_taken(
            session,
            session.get(ApprovalActionRow, action_id),
            cases,
            reason=reason,
            actor=closer,
            principal=principal,
            said=(
                f"{cases[0]} closed" if len(cases) == 1 else "its last open case closed"
            ),
        )
        settled += 1
    if settled:
        logger.info("Closing %s settled %d unanswered asks", case_id, settled)
    return settled


# Why an agent's close may not drop a step it named, by code (#7149).
_NOT_DROPPABLE = {
    "unknown": "no pending step with this id is on the case",
    "person": "a person proposed it; only a person settles it",
    "confirmed_attack": "it is containment for a confirmed attack",
    "no_reason": "a dropped step needs the reason it is dropped",
}


def drop_suggestions(
    case_id: str, items: Iterable[Any], closer: str, principal: Optional[str] = None
) -> tuple[List[str], List[Dict[str, str]]]:
    """Mark Not taken, with the agent's reason, each pending step on ``case_id``
    that an agent proposed and the closing agent says it drops. A person's step,
    and containment on a case with a confirmed attack's alarm (#7017, #7019),
    are refused. ``items``: ``{action_id, reason}``. Returns the ids dropped and
    the refusals, each ``{action_id, reason}``. Its own transaction."""
    wanted: Dict[str, str] = {}
    refused: List[Dict[str, str]] = []
    for raw in items or []:
        if not isinstance(raw, dict) or not isinstance(raw.get("action_id"), str):
            continue
        why = str(raw.get("reason") or "").strip()[:500]
        if why:
            wanted[raw["action_id"]] = why
        else:
            refused.append(
                {"action_id": raw["action_id"], "reason": _NOT_DROPPABLE["no_reason"]}
            )
    if not wanted:
        return [], refused
    dropped: List[str] = []
    with get_db_manager().session_scope() as session:
        alarmed = (
            session.query(Case.alarm).filter(Case.case_id == case_id).scalar()
            is not None
        )
        for action_id in wanted:
            row = session.get(ApprovalActionRow, action_id, with_for_update=True)
            cases = (
                _resolved_cases(session, _row_to_pending(row))
                if row is not None and row.status == ActionStatus.PENDING.value
                else []
            )
            if case_id not in cases or _not_the_cases_ask(row):
                code = "unknown"
            elif not (
                (row.created_by_principal_id or "").startswith("agent:")
                or row.created_by == "agent"
            ):
                code = "person"
            elif alarmed and row.action_type in CONTAINMENT_TYPES:
                code = "confirmed_attack"
            else:
                _mark_not_taken(
                    session,
                    row,
                    cases,
                    reason=f"dropped by {closer}: {wanted[action_id]}",
                    actor=closer,
                    principal=principal,
                    said=f"dropped at the close: {wanted[action_id]}",
                )
                dropped.append(action_id)
                continue
            refused.append({"action_id": action_id, "reason": _NOT_DROPPABLE[code]})
    return dropped, refused


def settle_run_asks(
    run_id: str, case_id: str, closer: str, principal: Optional[str] = None
) -> int:
    """Not taken, by ``closer``, each pending ask of a run stopped because
    ``case_id`` closed. Its own transaction; returns how many."""
    with get_db_manager().session_scope() as session:
        ids = session.execute(
            select(ApprovalActionRow.action_id)
            .where(ApprovalActionRow.status == ActionStatus.PENDING.value)
            .where(ApprovalActionRow.workflow_run_id == run_id)
        ).scalars()
        settled = 0
        for row in _locked(session, ids):
            if row.status != ActionStatus.PENDING.value:
                continue
            _mark_not_taken(
                session,
                row,
                [case_id],
                reason=settled_close_reason([case_id]),
                actor=closer,
                principal=principal,
                said=f"{case_id} closed",
            )
            settled += 1
    return settled


def settle_pending_on_closed() -> int:
    """Not taken, by ``system``, for each pending case ask whose cases are all closed.

    The expiry tick's pass for a row filed before a late insert was settled,
    or a late one on a merge target. One query for the asks; not ``expire_action``.
    Returns how many.
    """
    with get_db_manager().session_scope() as session:
        candidates = [
            _row_to_pending(row)
            for row in session.execute(
                select(ApprovalActionRow)
                .where(ApprovalActionRow.status == ActionStatus.PENDING.value)
                .where(ApprovalActionRow.requires_approval.is_(True))
                .where(ApprovalActionRow.workflow_run_id.is_(None))
                .where(ApprovalActionRow.action_type.notin_(ROLLOUT_ACTION_TYPES))
            ).scalars()
        ]
        lookups = _case_lookups(candidates, session)[:3]
        named = {
            action.action_id: cases
            for action in candidates
            if (cases := _case_ids_for_action(action, *lookups))
        }
        # Status comes from the locks, not from the lookup. A close that
        # committed while this was resolving is read as closed.
        statuses = _lock_case_statuses(
            session, (one for cases in named.values() for one in cases)
        )
        settled = 0
        for row in _locked(session, named):
            if row.status != ActionStatus.PENDING.value or _not_the_cases_ask(row):
                continue
            cases = _case_ids_for_action(_row_to_pending(row), *lookups)
            missing = [one for one in cases if one not in statuses]
            if missing:
                statuses.update(_lock_case_statuses(session, missing))
            if not _cases_closed(statuses, cases):
                continue
            _mark_arrived_after_close(session, row, cases)
            settled += 1
        if settled:
            logger.info("Settled %d pending asks on closed cases", settled)
        return settled


def still_proposed_elsewhere(session, case_id: str) -> List[tuple[PendingAction, int]]:
    """``(ask, n)`` for each ask still Proposed that names ``case_id`` and ``n``
    other open cases: "still proposed on <n> other open case(s)" in the closure
    notes. A plain read; an ask on no other open case is not listed."""
    candidates = [
        _row_to_pending(row)
        for row in session.execute(
            select(ApprovalActionRow)
            .where(ApprovalActionRow.status == ActionStatus.PENDING.value)
            .where(ApprovalActionRow.requires_approval.is_(True))
            .where(ApprovalActionRow.workflow_run_id.is_(None))
            .where(ApprovalActionRow.action_type.notin_(ROLLOUT_ACTION_TYPES))
            .order_by(ApprovalActionRow.created_at.asc())
        ).scalars()
    ]
    *lookups, statuses = _case_lookups(candidates, session)
    found = []
    for ask in candidates:
        cases = _case_ids_for_action(ask, *lookups[:3])
        if case_id not in cases:
            continue
        open_ones = [
            one for one in cases if one != case_id and statuses.get(one) != CLOSED
        ]
        if open_ones:
            found.append((ask, len(open_ones)))
    return found


def _join_case(session, row: ApprovalActionRow, case_id: str) -> None:
    """List ``case_id`` on a pending row, as ``add_proposal_case`` does."""
    params = dict(row.parameters or {})
    named = proposal_case_ids(params)
    pending = _row_to_pending(row)
    listed = named or _case_ids_for_action(
        pending, *_case_lookups([pending], session)[:3]
    )
    if case_id in listed and named:
        return
    params.pop("case_id", None)
    params["case_ids"] = list(dict.fromkeys([*listed, case_id]))
    row.parameters = params


def _settled_by_close():
    """SQL for what a close ended: Not taken, or a ``system`` rejection stored
    before Not taken existed, with a ``settled:`` reason. Not an expiry's."""
    return and_(
        ApprovalActionRow.rejection_reason.like(f"{SETTLED_PREFIX}%"),
        or_(
            ApprovalActionRow.status == ActionStatus.NOT_TAKEN.value,
            and_(
                ApprovalActionRow.status == ActionStatus.REJECTED.value,
                ApprovalActionRow.approved_by == SETTLED_BY,
            ),
        ),
    )


def _is_settled_by_close(row: ApprovalActionRow) -> bool:
    return (row.rejection_reason or "").startswith(SETTLED_PREFIX) and (
        row.status == ActionStatus.NOT_TAKEN.value
        or (row.status == ActionStatus.REJECTED.value and row.approved_by == SETTLED_BY)
    )


def reopen_settled(session, case_id: str) -> int:
    """Return to pending what closing ``case_id`` made Not taken (or, in rows
    stored before that, rejected by the system), unless a live ask for the same
    action and target covers it or it is past the expiry window; the case's trail
    says which stayed Not taken and which were asked again. An expiry's rows are not restored. In the
    caller's transaction; returns how many."""
    from core.config import get_settings
    from core.response.proposal_targets import undone

    ids = session.execute(
        select(ApprovalActionRow.action_id)
        .where(_settled_by_close())
        .where(ApprovalActionRow.parameters.contains({"settled_cases": [case_id]}))
    ).scalars()
    days = get_settings().daemon_approval_expiry_days
    cutoff = utcnow() - timedelta(days=days)
    restored = 0

    def stays(row: ApprovalActionRow, why: str) -> None:
        case_trail.append_approval(
            session,
            action=case_trail.NOT_TAKEN,
            principal_id=None,
            action_id=row.action_id,
            username=None,
            operator_text=f"stays not taken on reopen: {why}",
            case_id=case_id,
            action_type=row.action_type,
        )

    for row in _locked(session, ids):
        if not _is_settled_by_close(row):
            continue
        # Its run was stopped with the close; nothing would answer it.
        if row.workflow_run_id:
            stays(row, "its run was stopped")
            continue
        # The sweep would expire it on its next tick.
        if row.created_at < cutoff:
            stays(row, f"proposed more than {days} days ago")
            continue
        # The newest live ask, passing over an executed act undone since.
        live = next(
            (
                one
                for one in session.execute(
                    _same_ask(row.action_type, row.target)
                    .where(ApprovalActionRow.created_at > row.created_at)
                    .where(ApprovalActionRow.status.in_(_LIVE))
                    .order_by(ApprovalActionRow.created_at.desc())
                ).scalars()
                if one.status != ActionStatus.EXECUTED.value
                or not undone(one.action_type, one.execution_result)
            ),
            None,
        )
        if live is not None:
            stays(row, "a newer ask for the same action and target covers it")
            # A decided row takes no case; a pending one keeps this case asked.
            if live.status == ActionStatus.PENDING.value:
                live = _lock_row(session, live.action_id)
                if live is not None and live.status == ActionStatus.PENDING.value:
                    _join_case(session, live, case_id)
            continue
        params = dict(row.parameters or {})
        params.pop("settled_cases", None)
        row.parameters = params
        row.status = ActionStatus.PENDING.value
        row.rejection_reason = None
        row.approved_by = None
        row.approved_by_principal_id = None
        row.approved_at = None
        # The Record says which steps the reopen asked again, as it does the ones that stay.
        case_trail.append_approval(
            session,
            action=case_trail.ASKED_AGAIN,
            principal_id=None,
            action_id=row.action_id,
            username=None,
            operator_text="asked again on reopen: back to pending",
            case_id=case_id,
            action_type=row.action_type,
        )
        restored += 1
    session.flush()
    if restored:
        logger.info("Reopening %s asked %d settled asks again", case_id, restored)
    return restored


def reparent_for_merge(
    session, source_case_id: str, target_case_id: str, merged_by: str = "system"
) -> int:
    """Move pending asks naming the merged-away case onto the case that survives.
    Into a closed case, the ones moved whose every case is then closed become Not
    taken, by ``merged_by``; asks already pending on that case are not touched.
    In the caller's transaction; returns how many moved."""
    params = ApprovalActionRow.parameters
    ids = session.execute(
        select(ApprovalActionRow.action_id)
        .where(ApprovalActionRow.status == ActionStatus.PENDING.value)
        .where(
            or_(
                params.contains({"case_ids": [source_case_id]}),
                params.contains({"case_id": source_case_id}),
            )
        )
    ).scalars()
    moved: Dict[str, List[str]] = {}
    for row in _locked(session, ids):
        if row.status != ActionStatus.PENDING.value or _not_the_cases_ask(row):
            continue
        listed = proposal_case_ids(row.parameters)
        if source_case_id not in listed:
            continue
        cases = [target_case_id if one == source_case_id else one for one in listed]
        new = dict(row.parameters or {})
        new.pop("case_id", None)
        new["case_ids"] = list(dict.fromkeys(cases))
        row.parameters = new
        moved[row.action_id] = new["case_ids"]
    session.flush()
    statuses = dict(
        session.query(Case.case_id, Case.status).filter(
            Case.case_id.in_({one for cases in moved.values() for one in cases})
        )
    )
    if statuses.get(target_case_id) == CLOSED:
        said = f"merged into closed case {target_case_id}"
        for action_id, cases in moved.items():
            if all(statuses.get(one) == CLOSED for one in cases):
                _mark_not_taken(
                    session,
                    session.get(ApprovalActionRow, action_id),
                    cases,
                    reason=f"{SETTLED_PREFIX} {said} by {merged_by}",
                    actor=merged_by,
                    principal=None,
                    said=said,
                )
    return len(moved)


def reparent_acts_for_merge(session, source_case_id: str, target_case_id: str) -> int:
    """Move every act that names the merged-away case and is not pending, timed or
    not, however it is tied to it (cases, run or investigation), onto the case that
    survives: a merge says the incident goes on, so the act is seen and released
    there. A timed act ends at its end time; one with no end time stays in force. Pending
    asks are ``reparent_for_merge``'s. In the caller's transaction; returns how
    many moved."""
    candidates = [
        _row_to_pending(row)
        for row in session.execute(
            select(ApprovalActionRow)
            .where(ApprovalActionRow.status != ActionStatus.PENDING.value)
            .where(_may_name_case(source_case_id))
        ).scalars()
    ]
    lookups = _case_lookups(candidates, session)[:3]
    named = [
        a.action_id
        for a in candidates
        if source_case_id in _case_ids_for_action(a, *lookups)
    ]
    by_id = {a.action_id: a for a in candidates}
    moved = 0
    for row in _locked(session, named):
        if row.status == ActionStatus.PENDING.value:
            continue
        cases = _case_ids_for_action(by_id[row.action_id], *lookups)
        if source_case_id not in cases:
            continue
        cases = [target_case_id if one == source_case_id else one for one in cases]
        new = dict(row.parameters or {})
        new.pop("case_id", None)
        # Written out, so it wins over the run or investigation link.
        new["case_ids"] = list(dict.fromkeys(cases))
        row.parameters = new
        moved += 1
    session.flush()
    return moved
