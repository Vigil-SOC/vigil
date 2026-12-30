# The projection of a run, written by the agent layer. Phase rows are what the UI
# reads; approval decisions travel back the other way for that layer to journal.

from __future__ import annotations

import asyncio
import logging
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError

from core.agents.attribution import note_child, note_terminal
from core.agents.builtins import ORCHESTRATOR_ACTOR
from core.agents.internal_auth import authorise_run
from core.auth import tool_principal
from core.auth.permissions import builtin_reader_request
from core.auth.tool_principal import Claims
from core.cases import (
    case_alarm,
    held_challenges,
    merge_refusal,
    ticket_content,
    ticket_resolution,
)
from core.cases.agent_closure import TITLE_EDITED, activity_actor
from core.cases.case_handoff import record_conclusion_response
from core.cases.closure import (
    CHANNEL_AGENT,
    CHANNEL_COOKIE,
    ClosureCategory,
    FalsePositiveCause,
    closure_says_real,
)
from core.deps import provide_approvals, provide_mcp_registry, provide_workflow_runs
from core.exceptions import CaseClosed
from core.integrations.mcp.registry import MCPRegistry
from core.integrations.pagerduty.page import page_proposed_containment
from core.response.approval_service import (
    ApprovalService,
    after_key,
    cleared_by,
    ended_on_its_own,
    proposal_case_ids,
    review_of_run_id,
)
from core.response.checkpoints import (
    proposer_principal_id,
    raise_for_checkpoint,
    withdraw_for_run,
)
from core.response.step_confidence import BLOCKED_ATTEMPT, DISMISSAL
from core.routing import Auth, RouterMeta
from core.shared_facts import RUN_OUTCOME_PROPS
from core.storage.connection import get_db_manager, get_db_session
from core.storage.schemas.base import _iso_utc
from core.time import utcnow
from core.workflows import looks as hunt_looks
from core.workflows import wide_hunt
from core.workflows.handoff_cases import (
    filed_cases,
    handoff_case_id,
    handoff_keys,
    resolve_cases,
)
from core.workflows.run_cancel import EMERGENCY_STOP_MARK, emergency_stopper
from core.workflows.run_status import LIVE_RUN_STATUSES, STOPPED_RUN_STATUSES
from core.workflows.workflow_run_service import WorkflowRunService

# The agent layer writes a run's outputs onto its case, restricted or not: the
# built-in reader class until #4345 scopes each call to its run's principal.
router = APIRouter(dependencies=[Depends(builtin_reader_request)])

ROUTER_META = RouterMeta(
    prefix="/internal/runs",
    tags=["internal-runs"],
    auth=Auth.ROUTER_MANAGED,
    reason=(
        "A shared secret: the caller is the agent layer, not a session. Reachability\n"
        "is the NetworkPolicy's job since ADR 0014, not a loopback check."
    ),
)
logger = logging.getLogger(__name__)

WAITING = "pending_approval"


class PhaseUpdate(BaseModel):
    phase_id: str
    agent: str
    name: str
    order: int
    status: str
    approval_state: Optional[str] = None
    output: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    checkpoint_id: Optional[str] = None
    question: Optional[str] = None
    # Set when the pause is one call, not the whole phase. The approval then
    # names the tool and the arguments the person is releasing.
    tool: Optional[str] = None
    args: Optional[str] = None


class TerminalHandoff(BaseModel):
    case_id: str
    title: str
    markdown: str = ""


class TerminalUpdate(BaseModel):
    outcome: str
    reason: str = ""
    # Why the model path stopped the run. A free string: a word the console has no
    # entry for reads as unknown there, not grounds to refuse the terminal.
    stop_cause: Optional[str] = None
    summary: str = ""
    cost_usd: Optional[float] = None
    handoffs: List[TerminalHandoff] = Field(default_factory=list)
    # Loose on purpose: each item is checked on its own, so one malformed proposal
    # is dropped rather than refusing the terminal that carries the rest.
    proposed_actions: List[Any] = Field(default_factory=list)
    # Pending steps agents proposed that this run's close drops, each
    # ``{action_id, reason}`` (#7149). Loose like the proposals.
    dropped_suggestions: List[Any] = Field(default_factory=list)
    # The run's verdict as its guard left it. A free string: only the words in
    # CLOSES act, and anything else leaves the case as it is.
    disposition: Optional[str] = None
    # A short title for the case, naming what the run found. Loose like the rest:
    # blank or absent leaves the title as it is.
    title: Optional[str] = None
    # When the agent sealed the report. The row's finished_at, so Ended and the
    # history agree. Absent, or unreadable, and the row is stamped on arrival.
    finished_at: Optional[str] = None
    # What the report stands on, for the case's choice of run (#4962). Loose: a
    # wrong type is stored as unsaid, never grounds to refuse the terminal.
    capped: Optional[Any] = None
    citation_count: Optional[Any] = None
    grounded: Optional[Any] = None
    # Calls the estate failed to a required tool that no later call served, and
    # those tools, for the step score (#5275). Loose like the three above.
    blind_spots: Optional[Any] = None
    unserved_tools: Optional[Any] = None
    # The rule guide's questions the conclusion accounted for and how many a held
    # result answers (#5780). Loose like the rest; read by the step score, not stored.
    guide_questions: Optional[Any] = None
    guide_answered: Optional[Any] = None
    # Counts per cited result of who wrote the fields a dismissal rests on (#7709).
    # Loose like the rest; read by the step score, not stored.
    outside_influence: Optional[Any] = None
    # How a call was held and who stopped the run (#6503). Loose like the rest: a
    # wrong type is left out of the row's ending, never grounds to refuse the terminal.
    asked: Optional[Any] = None
    held_because: Optional[Any] = None
    review: Optional[Any] = None
    stopped_by: Optional[Any] = None

    # The keys the terminal said, as text, for the row's ending; None if none. The
    # disposition is the terminal's own word, never the asked one.
    def ending(self) -> Optional[Dict[str, str]]:
        said = {
            "disposition": self.disposition,
            "asked": self.asked,
            "held_because": self.held_because,
            "review": self.review,
            "stopped_by": self.stopped_by,
        }
        kept = {
            key: value.strip()[:1_000]
            for key, value in said.items()
            if isinstance(value, str) and value.strip()
        }
        return kept or None

    def standing(self) -> Dict[str, Any]:
        """The three facts, the blind-spot count, the unserved tools, the guide
        counts and the outside-influence counts; None where unsaid."""

        def tally(value: Any) -> Optional[int]:
            ok = isinstance(value, int) and not isinstance(value, bool) and value >= 0
            return value if ok else None

        count, tools = self.blind_spots, self.unserved_tools
        readable = tally(count) is not None
        return {
            **self.facts(),
            "guide_questions": tally(self.guide_questions),
            "guide_answered": tally(self.guide_answered),
            "outside_influence": self._outside_influence(tally),
            "blind_spots": count if readable else None,
            "unserved_tools": (
                [t for t in tools if isinstance(t, str)][:20]
                if readable and isinstance(tools, list)
                else []
            ),
        }

    def _outside_influence(self, tally: Any) -> Optional[Dict[str, Any]]:
        """The outside-influence object read loosely: a wrong-typed field is None,
        a malformed result is dropped. None when there is no object."""
        raw = self.outside_influence
        if not isinstance(raw, dict):
            return None

        def flag(key: str) -> Optional[bool]:
            return raw.get(key) if isinstance(raw.get(key), bool) else None

        counts = ("observed", "subject", "outside", "unreported")
        results = []
        for entry in raw.get("results") if isinstance(raw.get("results"), list) else []:
            if not isinstance(entry, dict):
                continue
            capability = entry.get("capability")
            read = {k: tally(entry.get(k)) for k in counts}
            if isinstance(capability, str) and capability and None not in read.values():
                results.append({"capability": capability[:64], **read})
            if len(results) == 50:
                break
        prompt = raw.get("reader_prompt")
        return {
            "guarded": flag("guarded"),
            "min_sources": tally(raw.get("min_sources")),
            "declares_fields": flag("declares_fields"),
            "reader": flag("reader"),
            "reader_prompt": prompt if prompt in ("default", "plugin") else None,
            "results": results,
        }

    def facts(self) -> Dict[str, Any]:
        """The three facts as the row stores them; None where unsaid or unreadable."""

        def flag(value: Any) -> Optional[bool]:
            return value if isinstance(value, bool) else None

        count = self.citation_count
        # Within the INTEGER column, or the whole terminal's write would fail.
        readable = (
            isinstance(count, int)
            and not isinstance(count, bool)
            and 0 <= count < 2**31
        )
        return {
            "capped": flag(self.capped),
            "citation_count": count if readable else None,
            "grounded": flag(self.grounded),
        }


class CitedFindings(BaseModel):
    finding_ids: List[str] = Field(default_factory=list)


class ChildStart(BaseModel):
    child_run_id: str
    role: str = ""
    # Hashed into the fingerprint. Not stored.
    spec: Dict[str, Any] = Field(default_factory=dict)


class StatusUpdate(BaseModel):
    status: str
    reason: Optional[str] = None
    cost_usd: Optional[float] = None

    @field_validator("status")
    @classmethod
    def _live(cls, value: str) -> str:
        # Only a live status: an ending is /terminal's to write.
        if value not in LIVE_RUN_STATUSES:
            raise ValueError(f"status must be one of {', '.join(LIVE_RUN_STATUSES)}")
        return value


class ProgressUpdate(BaseModel):
    iteration: int = Field(..., ge=0)
    max_cost_usd: float = Field(..., ge=0)


class CheckpointRaised(BaseModel):
    checkpoint_id: str
    checkpoint_class: str
    question: str
    raised_at: str = ""
    run_kind: str = ""
    context: Optional[Dict[str, Any]] = None


class Decision(BaseModel):
    checkpoint_id: str
    actor: str
    answer: str = Field(..., description="approve or reject")
    text: str = ""
    resolved_at: str


class Decisions(BaseModel):
    decisions: List[Decision] = []


@router.post("/{run_id}/phases", status_code=204)
def record_phase(
    run_id: str,
    update: PhaseUpdate,
    authorization: Optional[str] = Header(default=None),
    x_vigil_run_principal: Optional[str] = Header(
        default=None, alias="X-Vigil-Run-Principal"
    ),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
    approvals: ApprovalService = Depends(provide_approvals),
) -> None:
    authorise_run(
        "run progress", run_id, x_vigil_run_principal, authorization=authorization
    )

    now = utcnow()
    run_service.upsert_phase(
        run_id,
        update.phase_id,
        phase_order=update.order,
        agent_id=update.agent,
        status=update.status,
        output=update.output,
        error=update.error,
        # The agent layer says how a gate was answered; a waiting step is the only
        # state this side can name on its own.
        approval_state=update.approval_state
        or ("pending" if update.status == WAITING else None),
        started_at=now if update.status == "running" else None,
        # status-gate: a step's status (WorkflowRunPhase), not the run's
        finished_at=now if update.status in ("completed", "failed") else None,
    )
    # A step that is waiting is the only one that says anything about the run as a whole.
    run_service.set_status(run_id, "paused" if update.status == WAITING else "running")

    if update.status == WAITING and update.checkpoint_id:
        _raise_approval(run_id, update, approvals)


# A run that is waiting without a phase to say so: a hunt parked on its turn limit
# or a refused budget. Not /terminal, which finalizes the run, and not /phases,
# which needs a phase row. Also carries the spend, so a live run's cost is right.
@router.post("/{run_id}/status", status_code=204)
def record_status(
    run_id: str,
    update: StatusUpdate,
    authorization: Optional[str] = Header(default=None),
    x_vigil_run_principal: Optional[str] = Header(
        default=None, alias="X-Vigil-Run-Principal"
    ),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
) -> None:
    authorise_run(
        "run status", run_id, x_vigil_run_principal, authorization=authorization
    )
    run_service.set_status(
        run_id, update.status, reason=update.reason, cost_usd=update.cost_usd
    )


# How far a hunt has got, after each iteration whatever it left the run as. Its own
# route because /status carries a state and a paused or ending iteration has no new one.
@router.post("/{run_id}/progress", status_code=204)
def record_progress(
    run_id: str,
    update: ProgressUpdate,
    authorization: Optional[str] = Header(default=None),
    x_vigil_run_principal: Optional[str] = Header(
        default=None, alias="X-Vigil-Run-Principal"
    ),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
) -> None:
    authorise_run(
        "run progress", run_id, x_vigil_run_principal, authorization=authorization
    )
    run_service.set_progress(
        run_id, iteration=update.iteration, max_cost_usd=update.max_cost_usd
    )


def _parse_finished_at(value: Optional[str]) -> Optional[datetime]:
    """The instant the agent sealed, as a naive UTC datetime. None when absent or unreadable."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        logger.warning("ignoring an unreadable finished_at %r", value)
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


@router.post("/{run_id}/terminal", status_code=204)
def record_terminal(
    run_id: str,
    update: TerminalUpdate,
    authorization: Optional[str] = Header(default=None),
    x_vigil_run_principal: Optional[str] = Header(
        default=None, alias="X-Vigil-Run-Principal"
    ),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
    approvals: ApprovalService = Depends(provide_approvals),
    registry: Optional[MCPRegistry] = Depends(provide_mcp_registry),
) -> None:
    authorise_run(
        "run outcome", run_id, x_vigil_run_principal, authorization=authorization
    )
    deliver_terminal(
        run_id, update, x_vigil_run_principal, run_service, approvals, registry
    )


@contextmanager
def _delivering(run_id: str) -> Iterator[bool]:
    """One delivery of a run at a time, across processes: a session advisory
    try-lock held for the whole delivery, so the loser (False) skips."""
    key = {"k": f"run-delivery:{run_id}"}
    with get_db_manager().engine.connect() as conn:
        got = False
        try:
            got = bool(
                conn.execute(
                    text("SELECT pg_try_advisory_lock(hashtext(:k)::bigint)"), key
                ).scalar()
            )
            conn.commit()  # the lock is the session's; no transaction is held open
            yield got
        finally:
            if got:
                try:
                    conn.execute(
                        text("SELECT pg_advisory_unlock(hashtext(:k)::bigint)"), key
                    )
                    conn.commit()
                except Exception:  # noqa: BLE001 - a dead connection holds no lock
                    logger.exception(
                        "could not release the delivery lock of %s", run_id
                    )
                    conn.invalidate()


def _case_missing(case_id: str) -> bool:
    """True when the case no longer exists. Raises when it cannot be read."""
    from core.cases.agent_closure import service_session
    from core.storage.models import Case

    with service_session() as session:
        return (
            session.query(Case.case_id).filter(Case.case_id == case_id).first() is None
        )


def _run_gone(run_id: str) -> bool:
    """True when the run has no row, or an operator deleted it."""
    with get_db_manager().session_scope() as session:
        found = session.execute(
            text("SELECT deleted_at IS NOT NULL FROM workflow_runs WHERE run_id = :r"),
            {"r": run_id},
        ).first()
    return found is None or bool(found[0])


def deliver_terminal(
    run_id: str,
    update: TerminalUpdate,
    principal: Optional[str],
    run_service: WorkflowRunService,
    approvals: Optional[ApprovalService],
    registry: Optional[MCPRegistry],
) -> bool:
    """Write a run's ending and file what it carries: the report, proposals, handoffs.

    The one sequence for the bridge's report and for the supervision pass that
    delivers a lost one from the record (``lost_reports``), so both are one path.
    Each step is safe to repeat; the row's ``delivery`` says 'pending' from the
    status write until every step has gone through, so a delivery cut short is
    finished by the next. ``principal`` is the run's, when the bridge has it:
    without it the run's proposals wait for a person.
    """
    with _delivering(run_id) as held:
        if not held:
            logger.info("run %s: its terminal is being delivered elsewhere", run_id)
            return False
        # A look's group delivers one look at a time, so a sibling cannot end between
        # this look's close check and its close (#7612). Unread: delivered alone.
        try:
            first = hunt_looks.looks_of(run_id)
        except Exception:  # noqa: BLE001
            logger.exception("could not read the looks of %s", run_id)
            first = None
        with hunt_looks.group_held(first, "deliver"):
            _deliver(run_id, update, principal, run_service, approvals, registry)
        return True


# The terminal's ending, marked when the emergency Stop ended the run (#7021): read from
# the abort on its record, for the worker's terminal and a forced one alike.
def _ending(run_id: str, update: TerminalUpdate) -> Optional[Dict[str, str]]:
    ending = update.ending() or {}
    if update.outcome == "completed":
        return ending or None
    try:
        who = emergency_stopper(run_id, update.reason, ending.get("stopped_by"))
    except Exception:  # noqa: BLE001 - the ending lands unmarked rather than not at all
        logger.exception("could not read how run %s was stopped", run_id)
        who = None
    if who:
        ending = {**ending, "stopped_by": ending.get("stopped_by") or who[:200]}
        ending[EMERGENCY_STOP_MARK] = "true"
    return ending or None


def _deliver(
    run_id: str,
    update: TerminalUpdate,
    principal: Optional[str],
    run_service: WorkflowRunService,
    approvals: Optional[ApprovalService],
    registry: Optional[MCPRegistry],
) -> None:
    # A deleted row is not written to or recreated; its ledger stands as the account.
    if _run_gone(run_id):
        logger.warning(
            "run %s: terminal %r not delivered, the run is deleted or unknown",
            run_id,
            update.outcome,
        )
        return
    # The declared mapping (run_outcomes in facts.json). An outcome it does not
    # list ends the run failed, with the raw word stored and no error stated: a
    # word this side has no entry for is not a reason, and opens no completed gate.
    known = RUN_OUTCOME_PROPS.get(update.outcome)
    status = known["run_status"] if known else "failed"
    write = run_service.finalize_run(
        run_id,
        status=status,
        result_summary=update.summary or None,
        # Only a failure writes the error column, which the console renders under a
        # red heading. Every outcome still stores its reason beside the status: a
        # run stopped at its ceiling has a reason, not an error.
        error=update.reason if known and status == "failed" else None,
        cost_usd=update.cost_usd,
        outcome=update.outcome,
        reason=update.reason or None,
        stop_cause=update.stop_cause,
        ending=_ending(run_id, update),
        finished_at=_parse_finished_at(update.finished_at),
        facts=update.facts(),
    )
    if write.refused:
        # The run already ended another way: its ending is final, and what this
        # terminal carries (report, proposals, handoffs) is not delivered.
        logger.warning(
            "run %s: terminal %r refused, the run is already %s",
            run_id,
            update.outcome,
            write.was,
        )
        return
    if not write.landed:
        logger.warning(
            "run %s: terminal %r not written, left for a retry", run_id, update.outcome
        )
        return

    failed: List[str] = []

    sealed: List[str] = []

    def step(name: str, fn: Any, *args: Any, **kwargs: Any) -> Any:
        # One step failing leaves the delivery pending and does not stop the rest.
        try:
            return fn(*args, **kwargs)
        except CaseClosed:
            # The case closed under the delivery (#6967): final, never retried.
            logger.info("run %s: step %s refused, the case is closed", run_id, name)
            sealed.append(name)
        except Exception:  # noqa: BLE001
            logger.exception("run %s: delivery step %s failed", run_id, name)
            failed.append(name)

    step(
        "withdraw",
        withdraw_for_run,
        run_id,
        f"the run ended before this was answered: {update.reason or update.outcome}",
        approvals,
    )

    # A wide hunt's part wakes its lead; a lead out of budget or time stops its parts.
    step(
        "wide_hunt",
        wide_hunt.on_terminal,
        run_id,
        update.outcome,
        update.stop_cause,
    )

    # A hunt or adjudication that proved a hypothesis says so on its row (#7022),
    # read once here from its record. Before the need step below, which reads it.
    if update.outcome == "completed":
        step("proven", _mark_proven, run_id, run_service)

    # The case the run was started from, so its report reaches the case rather than
    # living only in the run row. One an operator deleted is not recreated.
    origin = _origin_case(run_id)
    try:
        gone = bool(origin) and _case_missing(origin)
    except (
        Exception
    ):  # noqa: BLE001 - unread is not gone: the steps look for themselves
        logger.exception("run %s: could not read case %s", run_id, origin)
        gone = False
        failed.append("case")
    if gone:
        logger.warning(
            "run %s: case %s is gone, nothing is filed on it", run_id, origin
        )
    keys = handoff_keys(update.handoffs)
    # A case closed before the run delivered keeps one note of it and nothing
    # else; one reopened since takes the delivery as ever (#6966).
    closure = None
    try:
        closure = _closure(origin, run_id) if origin and not gone else None
        late = bool(origin) and not gone and closure is not None
    except Exception:  # noqa: BLE001 - unread: nothing filed, left for a retry
        logger.exception("run %s: could not read case %s", run_id, origin)
        late = None
        failed.append("case")
    if late:
        step("after_close", _after_close, origin, run_id, update, closure)
    elif late is False and origin and not gone:
        step(
            "report",
            _record_report,
            origin,
            run_id,
            update,
            resolve_cases(
                update.summary or update.reason or update.outcome,
                filed_cases(run_id, keys, origin),
            ),
        )
        # A conclusion Vigil accepts answers the case. Not a step: a failure here is
        # logged and never leaves the delivery pending.
        if update.outcome == "completed":
            try:
                record_conclusion_response(run_id)
            except Exception:  # noqa: BLE001
                logger.exception("run %s: could not record the case's response", run_id)
        # After the withdrawal above, and never linked to the run, so nothing that
        # cleans up after the run takes them back: they are what it leaves to decide.
        if update.outcome == "completed" and update.proposed_actions:
            step(
                "proposals",
                _propose_actions,
                origin,
                run_id,
                update.proposed_actions,
                approvals,
                registry,
                # Only an upheld malicious call may act unattended: a held or
                # unreviewed run's proposals wait for a person.
                (
                    _run_claims(run_id, principal)
                    if review_of_run_id(run_id) == "upheld"
                    and (update.disposition or "").strip().lower() == "malicious"
                    else None
                ),
                update.standing(),
            )
        # An upheld malicious call is a confirmed attack: its case's alarm (#7019).
        if (
            update.outcome == "completed"
            and (update.disposition or "").strip().lower() == "malicious"
            and review_of_run_id(run_id) == "upheld"
        ):
            step(
                "alarm",
                case_alarm.confirm,
                origin,
                run_id,
                conclusion=case_alarm.INVESTIGATED,
            )
            # The run's held challenges to other, closed cases are decided (#7170).
            step("held_challenges", held_challenges.decide, run_id, origin)
        # An answer that stands: its disagreements with other open cases land
        # there as evidence (#7513). A held or unread one leaves them to drop.
        if update.outcome == "completed" and review_of_run_id(run_id) in (
            "upheld",
            "none",
        ):
            step("held_disagreements", held_challenges.decide_open, run_id, origin)
        # A lesser alarm, or a proven hypothesis, tells its case's owner or team once.
        if update.outcome == "completed":
            step("need", _tell_need, origin, run_id)
        # Only a run that reached its conclusion can dismiss its case.
        if update.outcome == "completed":
            step("retitle", _retitle_case, origin, run_id, update.title)
            step("close", _close_dismissed, origin, run_id, update)
            # A waiting agent close on the case keeps the alarm (#7442): cleared, it
            # would drop the hold and the next settle would close over the attack.
            step(
                "alarm_cleared",
                case_alarm.clear_if_cleared,
                origin,
                run_id,
                lambda alarm: not _waiting_runs(origin)
                and cleared_by(origin, run_id, alarm),
            )
        # Any run finishing may settle a waiting close on its case (#7149), its own
        # included: a failed or stopped one too, which is one less live run.
        settle_case(origin)
        # The last look of a group to end starts its settling hunt when they
        # disagree or one did not finish (#7612). A forced ending lands here too.
        step("settle_looks", hunt_looks.settle, run_id)
        # Closed after the read above: the one note a late run leaves, as if late.
        if sealed:
            step("after_close", _after_close, origin, run_id, update)

    # A threat hunt that proved a compromise tees up the backward root-cause run.
    # Computed once: an RCA's own handoff
    # (run_kind root_cause) returns False, so a root cause never spawns another.
    # The forward hunt files each handoff the moment it lands (see the /handoff
    # route), so by the time its terminal arrives the case and RCA are usually
    # already teed up; the case is keyed on the handoff and the RCA on the trigger,
    # so re-sending them here is a safety net rather than a second of either.
    # Any other ending drops them, writing nothing on those cases (#7170). Kept
    # for a retry when the case was unread or a decision failed.
    if not {"case", "held_challenges", "held_disagreements"} & set(failed):
        step("held_dropped", held_challenges.drop, run_id)
    step("trail", note_terminal, run_id, update.outcome, update.summary or "")

    start_rca = _source_is_hunt(run_id)
    for handoff in [] if gone else update.handoffs:
        # Read again per handoff: the one before may have filed the hunt under its case.
        if (
            step(
                "handoff",
                _process_handoff,
                run_id,
                handoff,
                _origin_case(run_id),
                start_rca,
                run_service,
                registry,
            )
            is False
        ):
            failed.append("handoff")
    # After the handoffs are filed: a caseless hunt's first one files it under the
    # case it opened, and the rest land there, so the summary names that case.
    if update.summary and keys and not gone:
        resolved = resolve_cases(
            update.summary,
            filed_cases(run_id, keys, _origin_case(run_id) or None),
        )
        if resolved != update.summary:
            run_service.set_result_summary(run_id, resolved)
    if failed:
        logger.warning("run %s: delivery left pending (%s)", run_id, ", ".join(failed))
    else:
        run_service.set_delivered(run_id)


@router.post("/{run_id}/children", status_code=204)
def record_child(
    run_id: str,
    body: ChildStart,
    authorization: Optional[str] = Header(default=None),
    x_vigil_run_principal: Optional[str] = Header(
        default=None, alias="X-Vigil-Run-Principal"
    ),
) -> None:
    """A child run's start. The actor is the parent's agent; the origin is this run."""
    authorise_run(
        "child run", run_id, x_vigil_run_principal, authorization=authorization
    )
    session = get_db_session()
    try:
        # unlinked is not success: the agent retries, and a second post is a no-op
        # once the parent start is there. A trail that is not in use is today's path.
        linked = note_child(
            session,
            parent_run_id=run_id,
            child_run_id=body.child_run_id,
            spec=body.spec,
            role=body.role,
        )
        session.commit()
    except Exception as exc:  # noqa: BLE001 - the child is already opening
        session.rollback()
        logger.exception("child run %s was not recorded", body.child_run_id)
        raise HTTPException(
            status_code=503, detail="the action could not be recorded"
        ) from exc
    finally:
        session.close()
    if linked == "unlinked":
        raise HTTPException(status_code=503, detail="the action could not be recorded")


# A handoff pushed the moment the hunt journals it, ahead of the terminal that will
# carry it again. A forward hunt escalates and keeps hunting -- its terminal can be
# an hour of parking away, or never arrive -- so the case IR receives, and the
# root-cause run it tees up, are filed here rather than left waiting on that end.
@router.post("/{run_id}/handoff", status_code=204)
def record_handoff(
    run_id: str,
    handoff: TerminalHandoff,
    authorization: Optional[str] = Header(default=None),
    x_vigil_run_principal: Optional[str] = Header(
        default=None, alias="X-Vigil-Run-Principal"
    ),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
    registry: Optional[MCPRegistry] = Depends(provide_mcp_registry),
) -> None:
    authorise_run(
        "run handoff", run_id, x_vigil_run_principal, authorization=authorization
    )
    origin = _origin_case(run_id)
    _process_handoff(
        run_id, handoff, origin, _source_is_hunt(run_id), run_service, registry
    )


# Alerts the hunt's evidence cites, pushed as each iteration lands. They are linked
# onto the case the hunt was started on, which is what fills its alert count,
# entities and IOCs. A hunt with no case of its own has nothing to link to yet.
@router.post("/{run_id}/findings", status_code=204)
def record_findings(
    run_id: str,
    cited: CitedFindings,
    authorization: Optional[str] = Header(default=None),
    x_vigil_run_principal: Optional[str] = Header(
        default=None, alias="X-Vigil-Run-Principal"
    ),
    run_service: WorkflowRunService = Depends(provide_workflow_runs),
) -> None:
    authorise_run(
        "run findings", run_id, x_vigil_run_principal, authorization=authorization
    )
    case_id = _origin_case(run_id)
    if case_id:
        _link_findings(case_id, run_id, cited.finding_ids)


# Once per finding: link_finding answers False for one already on the case, so a
# push the agent layer repeats (a resume starts with nothing marked sent) adds no
# second audit row. An id the hunt invented names no finding and is not linked.
def _link_findings(case_id: str, run_id: str, finding_ids: List[str]) -> None:
    from core.cases import case_journal_service
    from core.storage.database_data_service import DatabaseDataService

    data = DatabaseDataService()
    # A closed case takes none: they stay with the run (#6966).
    try:
        if _closed(case_id):
            return
    except Exception:  # noqa: BLE001 — the hunt carries on either way
        logger.exception("could not read the status of case %s", case_id)
        return
    for finding_id in dict.fromkeys(finding_ids):
        try:
            if not data.get_finding(finding_id):
                continue
            # Nothing re-sends a cited alert: wait for a busy case.
            if case_journal_service.link_finding(data, case_id, finding_id, wait=True):
                _add_activity(
                    case_id,
                    "finding_added",
                    f"Hunt {run_id} added alert {finding_id}",
                    {"run_id": run_id, "finding_id": finding_id},
                )
        except Exception:  # noqa: BLE001 — the hunt carries on either way
            logger.exception(
                "could not link finding %s of %s to case %s",
                finding_id,
                run_id,
                case_id,
            )


# Files the handoff on a case and, for a hunt, tees up the backward run. Both the
# /handoff push and the terminal that re-carries it land here, so each half guards
# itself: the case on the handoff it files (_open_case, _record_handoff), the
# root-cause run on the handoff it traces back from (_rca_exists). One gate for both
# would tie the case to a decision that is not about it, and would open a second case
# for every handoff that tees up no root-cause run at all. A root-cause run the
# deployment cannot serve is not started: the case says why instead.
def _process_handoff(
    run_id: str,
    handoff: TerminalHandoff,
    origin: str,
    start_rca: bool,
    run_service: WorkflowRunService,
    registry: Optional[MCPRegistry] = None,
) -> bool:
    """False when the handoff's case or its activity could not be filed."""
    from core.storage.service import OPEN

    ok = True
    # A case closed by the time the handoff arrives takes no root-cause run (a
    # reopened one is not closed, and takes it as ever). Unread: as if open.
    closer = _closed_by(origin) if origin else None
    if closer == CHANNEL_COOKIE:
        # A person closed it: the handoff is noted there and nothing starts.
        ok = _record_handoff(origin, run_id, handoff, write=OPEN)
        if start_rca and not _rca_exists(run_id, handoff, run_service):
            _record_root_cause_not_started(
                origin, run_id, handoff, {"reason": CASE_CLOSED}
            )
        return ok
    if closer:
        # Any other close: the handoff opens a case linked to the closed one, as an
        # alert matching a closed case does. The hunt stays on its own case.
        case_id = _open_case(run_id, handoff)
        if case_id is None:
            return False
        ok = _link_handoff_case(case_id, origin, run_id)
    # A hunt that already has a case hands off onto it: one case for the presenter
    # to follow, and the root-cause run files back onto it.
    elif origin:
        ok = _record_handoff(origin, run_id, handoff)
        case_id = origin
    else:
        opened = _open_case(run_id, handoff)
        ok = opened is not None
        # The hunt is filed under the case it opened, or the case would hold its
        # root-cause run but not the hunt that proved what it traces.
        if opened:
            run_service.set_case(run_id, opened)
        case_id = opened or handoff.case_id
    if not start_rca:
        return ok
    # One look's RCA at a time, so two looks proving one attack start one (#7612).
    try:
        first = hunt_looks.looks_of(run_id)
    except Exception:  # noqa: BLE001 - unread: its own RCA, as before
        logger.exception("could not read the looks of %s", run_id)
        first = None
    with hunt_looks.group_held(first, "rca"):
        if _rca_exists(run_id, handoff, run_service):
            return ok
        if joined := _rca_joined(run_id, handoff, run_service):
            _record_root_cause_not_started(case_id, run_id, handoff, joined)
            return ok
        unserved = _root_cause_unserved(registry)
        if unserved:
            _record_root_cause_not_started(case_id, run_id, handoff, unserved)
            return ok
        _start_root_cause(run_id, handoff, case_id)
    return ok


# Who closed the case, as its closure row says; None when it is open, reopened since
# (the row outlives a reopen, so the status decides) or unreadable.
def _closed_by(case_id: str) -> Optional[str]:
    from core.cases.agent_closure import service_session
    from core.storage.models import Case, CaseClosureInfo

    try:
        with service_session() as session:
            row = session.execute(
                select(Case.status, CaseClosureInfo.close_channel)
                .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
                .where(Case.case_id == case_id)
            ).first()
    except Exception:  # noqa: BLE001 - unread: the handoff goes as if it were open
        logger.exception("could not read the status of case %s", case_id)
        return None
    # No closure row is no person's close.
    return (row[1] or CHANNEL_AGENT) if row and row[0] == "closed" else None


# Both ways, once: link_cases skips a direction already there, so a second arrival
# adds nothing. The built-in reader, as intake's own link: the case may be restricted.
def _link_handoff_case(
    new_id: str, closed_id: str, run_id: str, notes: Optional[str] = None
) -> bool:
    from core.auth.permissions import builtin_reader
    from core.cases.case_records_service import link_cases
    from core.storage.service import OPEN, in_database

    try:
        with builtin_reader(), get_db_manager().session_scope() as session:
            link_cases(
                in_database(session),
                new_id,
                closed_id,
                relationship_type="related_to",
                created_by=ORCHESTRATOR_ACTOR,
                notes=notes or f"Handed off by run {run_id} after this case was closed",
                wait=True,
                write=OPEN,
                keep_removed=True,  # a person's removal holds against intake
            )
        return True
    except Exception:  # noqa: BLE001 - the next arrival links it again
        logger.exception("could not link %s to closed case %s", new_id, closed_id)
        return False


# Why this deployment cannot serve a root-cause run, as the not-started entry's
# details, or None when it can. Asked as the plugin asks it: is a telemetry tool bound
# that root cause reads? Against the same catalogue resolve_root_cause grants from. An
# integration that cannot be reached binds nothing there either, so the run it would
# have started could not have searched. Unread: None, and the run starts as before.
def _root_cause_unserved(registry: Optional[MCPRegistry]) -> Optional[Dict[str, Any]]:
    from core.integrations.integration_bridge_service import instances
    from core.workflows.playbook_resolver import (
        ROOT_CAUSE_CAPABILITIES,
        _server_title,
        root_cause_reads,
        root_cause_tools,
    )

    try:
        readable, other = root_cause_tools(registry)
        if readable:
            return None
        if not other:
            return {"unbound": list(ROOT_CAUSE_CAPABILITIES)}
        named = instances()
        # Titled as Integrations titles them, each once.
        sources = [_server_title(t.get("server") or t["id"], named) for t in other]
        reads = [_server_title(s, named) for s in root_cause_reads().values()]
        return {
            "reason": SOURCE_UNREADABLE,
            "sources": list(dict.fromkeys(sources)),
            "reads": list(dict.fromkeys(reads)),
        }
    except Exception:  # noqa: BLE001 - a missed check is a run that fails, as before
        logger.exception("could not read which telemetry root cause can search")
        return None


# The case the run belongs to at this moment: the one it started on, or the one
# merges have moved it to since (#7105), read again at each write.
def _origin_case(run_id: str) -> str:
    from core.cases.case_access import run_case_id

    try:
        with get_db_manager().session_scope() as session:
            return run_case_id(session, run_id) or ""
    except SQLAlchemyError:  # unread: as a run with no case, as before
        logger.warning("could not read the case of run %s", run_id, exc_info=True)
        return ""


# Appended rather than written over: a case accumulates what was done to it, and the
# description is the analyst's own. activities is the list the case UI reads.
def _add_activity(
    case_id: str,
    activity_type: str,
    description: str,
    details: Dict[str, Any],
    once: bool = False,
    session: Any = None,
    write: Optional[str] = None,
) -> None:
    from core.storage.database_data_service import DatabaseDataService
    from core.storage.service import EDIT

    entry = {
        "timestamp": utcnow().isoformat() + "Z",
        "activity_type": activity_type,
        "description": description,
        "details": details,
        **activity_actor(),
    }
    # Added under the case's lock, so an entry written meanwhile stays.
    # ``write``: what the seal on a closed case makes of it (#6967), an edit unless said.
    written = DatabaseDataService().append_to_case(
        case_id,
        {"activities": entry},
        once=once,
        session=session,
        write=write or EDIT,
    )
    if written is None:
        logger.warning("case %s is gone; %s not recorded on it", case_id, activity_type)
    elif not written:
        # Not written: a caller that retries (the delivery) must hear of it.
        raise RuntimeError(f"could not write {activity_type} on case {case_id}")


# Raises when the case cannot be written: the delivery stays pending and tries again.
def _record_report(
    case_id: str, run_id: str, update: TerminalUpdate, text: str
) -> None:
    # Once per run: a retried delivery finds the report already on the case.
    if any(
        a.get("activity_type") == "agent_run_report"
        for a in _run_activities(case_id, run_id)
    ):
        return
    _add_activity(
        case_id,
        "agent_run_report",
        text,
        {"run_id": run_id, "outcome": update.outcome, "cost_usd": update.cost_usd},
    )


# The actions a conclusion may propose, and how each reads as an approval title.
# The investigate plugin's schema offers the same set; an approval type outside it (a workflow
# phase, a WAF rule) is not the lead's to ask for.
PROPOSAL_TITLES = {
    "isolate_host": "Isolate host",
    "block_ip": "Block IP",
    "block_domain": "Block domain",
    "quarantine_file": "Quarantine file",
    "disable_user": "Disable user",
    "revoke_session": "Revoke sessions of",
    "block_agent": "Block agent",
    "slow_agent": "Slow agent",
    "block_tool": "Block tool",
    "revoke_grant": "Revoke grant",
    "block_request": "Block requests matching",
    "contain_workload": "Contain workload",
    "mark_ip": "Mark IP",
    "open_fix": "Open a fix for",
    "custom": "Act on",
}


# A proposal or why it was refused, as (code, target_kind). The target must fit
# its action (core/response/proposal_targets.py). The proposer states no
# confidence: the step score (#5265) is what the person deciding sees.
def _proposal(raw: Any) -> Union[Dict[str, Any], Tuple[str, str]]:
    from core.response.proposal_targets import check_target, check_until, target_kind

    if not isinstance(raw, dict):
        return "action_type_unknown", "missing"
    action_type, reason = raw.get("action_type"), raw.get("reason")
    kind = target_kind(raw.get("target"))
    target, code = check_target(action_type, raw.get("target"))
    if code is None and (not isinstance(reason, str) or not reason.strip()):
        code = "reason_missing"
    # A fix's files or text come with it, and are checked, at create_approval_action.
    if code is None and action_type == "open_fix":
        code = "fix_refused"
    # An end time (#6359), when the proposer states one: the decoy step's slow.
    until = None
    if code is None and raw.get("until"):
        until, why = check_until(action_type, raw["until"])
        code = "until_refused" if why else None
    # The weakness it answers (#7382): a block on one with no end time ends
    # BLOCK_DAYS ahead, and its act is kept on the weakness.
    weakness = None
    if code is None and raw.get("weakness"):
        from core.detections import weaknesses

        try:
            weakness = weaknesses.resolve(raw["weakness"])
            code = None if weakness else "weakness_unknown"
        except Exception:  # noqa: BLE001 — unread: filed without the link
            logger.exception("weakness %r not read", raw["weakness"])
        until = until or weaknesses.default_until(action_type)
    if code:
        return code, kind
    return {
        "action_type": action_type,
        "target": target,
        "reason": reason.strip(),
        **({"until": until} if until else {}),
        **({"weakness": weakness} if weakness else {}),
    }


# The act a proposal naming a weakness (#7382) filed or joined, kept on it.
def _link_weakness(weakness: Optional[str], action_id: str) -> None:
    if weakness:
        from core.detections import weaknesses

        weaknesses.link_act(weakness, action_id)


# Each proposal becomes a pending approval on the case. Not linked to the run by
# workflow_run_id: the run is over, so approving one has no run to resume, and a
# re-sent terminal would withdraw it as a question the run left unanswered. The
# case ids in parameters are what put it on each case's decisions. Keyed per run,
# action and target, so a terminal that arrives twice files each one once; and
# asked once across cases and people, so a run joins a pending ask, or is told it
# was already decided, instead of asking again. Nor is it asked when a connected
# vendor already reports the target in the act's state. One page per call that
# files something new.
def _propose_actions(
    case_id: str,
    run_id: str,
    proposals: List[Any],
    approvals: Optional[ApprovalService],
    registry: Optional[MCPRegistry] = None,
    run_claims: Optional[Claims] = None,
    standing: Optional[Dict[str, Any]] = None,
) -> None:
    from core.response.approval_service import ActionType
    from core.response.step_confidence import CONTAINMENT, safe_score

    service = approvals or ApprovalService()
    proposer = proposer_principal_id(run_id) if proposals else None
    # Once per terminal, on newly filed rows only (#5275).
    step_score = safe_score(CONTAINMENT, case_id, standing) if proposals else None
    filed: List[str] = []
    created: List[Tuple[str, str]] = []  # (title, target) newly filed in this call
    unfiled = 0
    for index, raw in enumerate(proposals):
        proposal = _proposal(raw)
        if isinstance(proposal, tuple):
            logger.warning(
                "dropped proposed action %d of %s: %s: %r",
                index,
                run_id,
                proposal[0],
                raw,
            )
            _record_rejection(case_id, run_id, index, raw, *proposal)
            continue
        action_type, target = proposal["action_type"], proposal["target"]
        title = f"{PROPOSAL_TITLES[action_type]} {target}"
        key = f"run-proposal:{run_id}:{action_type}:{target}"
        weakness = proposal.get("weakness")
        try:
            match = service.run_proposal_match(key, action_type, target)
            # The run's own row: under the key, or under one it was asked again by.
            own = match is not None and (
                match.idempotency_key == key
                or (match.idempotency_key or "").startswith(after_key(key, ""))
            )
            if own and ended_on_its_own(match):
                # Its act ended on its own (a mark at its end time): the decoy rule
                # asks again under the same run, so under a key of its own (#7599),
                # joining anyone else's live ask on the target as any proposal would.
                ended, key, own = (
                    match.action_id,
                    after_key(key, match.action_id),
                    False,
                )
                match = service.run_proposal_match(key, action_type, target)
                if match is not None and match.action_id == ended:
                    match = None
            if own and match.status != "failed":
                filed.append(match.action_id)  # a re-sent terminal
                _link_weakness(weakness, match.action_id)
                continue
            # This run's own ask failed before: a re-sent terminal files it again
            # for a person, not for the ceiling.
            resent = own
            # A pending ask, whoever made it, lists this case too: one ask, one answer.
            if (
                match is not None
                and match.status == "pending"
                and _already_asked(
                    service,
                    match,
                    case_id,
                    run_id,
                    title,
                    run_claims=run_claims,
                    step_score=step_score,
                    registry=registry,
                    until=proposal.get("until"),
                )
            ):
                _link_weakness(weakness, match.action_id)  # that ask answers it too
                continue
            # What the vendor says now, which also sees what was done outside Vigil.
            vendor = None if resent else _in_force(action_type, target, registry)
            if vendor is not None and vendor["holds"]:
                _note_in_force(case_id, run_id, title, action_type, target, vendor)
                continue
            # An executed ask the vendor reports in the act's undone state was lifted
            # outside Vigil (a host released in the EDR's console): asked again. A
            # vendor still carrying it out ("requested") has not lifted it.
            lifted = (
                match is not None
                and match.status == "executed"
                and vendor is not None
                and vendor["state"] == _undone_word(action_type)
            )
            if (
                match is not None
                and not lifted
                and _already_asked(service, match, case_id, run_id, title)
            ):
                continue
            action, inserted = service._put_action(
                action_type=ActionType(action_type),
                title=title,
                description=proposal["reason"],
                target=target,
                reason=proposal["reason"],
                evidence=[run_id],
                created_by="agent",
                created_by_principal_id=proposer,
                parameters={
                    "case_ids": [case_id],
                    "run_id": run_id,
                    "step_score": step_score,
                    **({"until": proposal["until"]} if "until" in proposal else {}),
                    **(
                        {"weakness": proposal["weakness"]}
                        if "weakness" in proposal
                        else {}
                    ),
                },
                idempotency_key=key,
                # A run's proposal never releases itself: a person decides each one.
                human_only=True,
            )
        except Exception:  # noqa: BLE001 — the run ended either way
            logger.exception(
                "could not file proposed %s on %s from %s", action_type, target, run_id
            )
            unfiled += 1
            continue
        filed.append(action.action_id)
        _link_weakness(weakness, action.action_id)
        if inserted and not resent and run_claims is not None:
            action = _release_under_ceiling(action, run_claims, registry)
        # One the ceiling carried out is no one's to decide: nobody is paged.
        if action.status == "pending":
            created.append((title, target))

    if filed:
        _record_proposals(case_id, run_id, filed)
    # Only what this call created: a re-sent terminal, an ask already made, or an
    # act the vendor says already holds pages nobody.
    # A held run pages nobody, even when its new row stays pending.
    if created and review_of_run_id(run_id) != "held":
        page_proposed_containment(case_id, run_id, created)
    if unfiled:
        # The rest are filed; a retry finds them by key and files only these.
        raise RuntimeError(f"{unfiled} proposed action(s) of {run_id} not filed")


# The run's own claims when no person started it (#5235), else None: read from
# the token authorise_run already verified, and checked against the run's start
# entry so a run a person started, at any remove, always waits.
def _run_claims(run_id: str, principal: Optional[str]) -> Optional[Claims]:
    from core.agents.attribution import originating_person
    from core.response.containment import unattended
    from core.storage.connection import get_db_manager

    if not principal:  # a delivery from the record has none: a person decides
        return None
    try:
        claims = unattended(tool_principal.read(principal))
        if claims is None or claims.run_id != run_id:
            return None
        with get_db_manager().session_scope() as session:
            return None if originating_person(session, run_id) else claims
    except Exception:  # noqa: BLE001 — unreadable is a person's to decide
        logger.exception("could not read who started %s", run_id)
        return None


# Run on the app's loop, where the vendor servers' connections live: this route
# runs in a worker thread. Any failure leaves the row pending.
def _release_under_ceiling(
    action: Any,
    claims: Claims,
    registry: Optional[MCPRegistry],
    *,
    score: Any = ...,
    join: Optional[Dict[str, Any]] = None,
) -> Any:
    from anyio import from_thread

    from core.auth.tool_principal import bound_claims
    from core.response.containment import release_under_ceiling

    async def release() -> Any:
        with bound_claims(claims):
            return await release_under_ceiling(
                action, claims, registry, score=score, join=join
            )

    try:
        return from_thread.run(release)
    except Exception:  # noqa: BLE001 — filed either way
        logger.exception("%s not released under the ceiling", action.action_id)
        return action


# What the connected vendors report about the target for this act (see
# containment.in_force), asked on the app's loop, where the vendor servers'
# connections live: this route runs in a worker thread. Any failure leaves the
# ask to a person.
def _in_force(
    action_type: str, target: str, registry: Optional[MCPRegistry]
) -> Optional[Dict[str, Any]]:
    from anyio import from_thread

    from core.response.approval_service import CONTAINMENT_TYPES
    from core.response.containment import in_force, live_registry

    if action_type not in CONTAINMENT_TYPES:
        return None

    async def read() -> Optional[Dict[str, Any]]:
        return await in_force(action_type, target, await live_registry(registry))

    try:
        return from_thread.run(read)
    except Exception:  # noqa: BLE001 — unread, the ask goes to a person
        logger.exception("could not read whether %s on %s holds", action_type, target)
        return None


# Marks the row when the run's record proved a hypothesis and handed none off, read on
# the app's loop. A failed read raises: the delivery stays pending, nothing is guessed.
def _mark_proven(run_id: str, run_service: WorkflowRunService) -> None:
    from functools import partial

    from anyio import from_thread

    from core.agents.projections import read_projection
    from core.response.approval_service import _HYPOTHESIS_KINDS, PROVEN_MARK
    from core.response.completion_notice import _hypothesis_outcome

    with get_db_manager().session_scope() as session:
        kind = session.execute(
            text(
                "SELECT trigger_context->>'run_kind' FROM workflow_runs WHERE run_id = :r"
            ),
            {"r": run_id},
        ).scalar()
    if kind not in _HYPOTHESIS_KINDS:
        return
    projection = from_thread.run(partial(read_projection, run_id, strict=True))
    # Only proven: a handoff already opened the confirmed attack's alarm.
    if projection and _hypothesis_outcome(projection) == "a hypothesis was proven":
        run_service.mark_ending(run_id, PROVEN_MARK)


# Needs you's own read of the run: a lesser kind tells the case once (#7022).
def _tell_need(case_id: str, run_id: str) -> None:
    from core.response.approval_service import lesser_need

    said = lesser_need(run_id)
    if said:
        case_alarm.tell(case_id, run_id, *said)


# A vendor lookup's word for a target the act no longer holds on: a released
# host, an enabled account.
def _undone_word(action_type: str) -> Optional[str]:
    from core.response.proposal_targets import UNDONE_LOOKUP, UNDONE_STATE

    return UNDONE_LOOKUP.get(action_type) or UNDONE_STATE.get(action_type)


# Once per run, act and target, so a re-sent terminal says nothing new. The same
# kind of system note as an ask already made, with no action id: nothing was filed.
def _note_in_force(
    case_id: str,
    run_id: str,
    title: str,
    action_type: str,
    target: str,
    held: Dict[str, Any],
) -> None:
    from core.storage.database_data_service import DatabaseDataService

    details = {
        "run_id": run_id,
        "action_type": action_type,
        "target": target,
        "vendor": held["vendor"],
        "state": held["state"],
    }
    try:
        case = DatabaseDataService().get_case(case_id) or {}
        if any(
            a.get("activity_type") == "action_already_requested"
            and (a.get("details") or {}).get("run_id") == run_id
            and (a.get("details") or {}).get("action_type") == action_type
            and (a.get("details") or {}).get("target") == target
            for a in case.get("activities") or []
        ):
            return
        _add_activity(
            case_id,
            "action_already_requested",
            f"{title}: {held['vendor']} reports it already {held['state']}",
            details,
        )
    except Exception:  # noqa: BLE001 — nothing was filed either way
        logger.exception("could not note %s on case %s", title, case_id)


# True when an earlier ask already covers this one, a run's or a person's: a
# pending ask now lists this case too, and an approved or executed one is noted
# here. A rejected or failed one is not an answer to this run's evidence, so it is
# asked again; nor is an executed one undone since (a released host, an enabled user).
def _already_asked(
    service: ApprovalService,
    match: Any,
    case_id: str,
    run_id: str,
    title: str,
    *,
    run_claims: Optional[Claims] = None,
    step_score: Optional[Dict[str, Any]] = None,
    registry: Optional[MCPRegistry] = None,
    until: Optional[str] = None,
) -> bool:
    if match.status == "pending":
        joined = service.add_proposal_case(match.action_id, case_id)
        if joined is None:  # decided in between: look again
            match = service.get_action(match.action_id) or match
        else:
            first = proposal_case_ids(joined.parameters)[0]
            _note_shared(
                case_id,
                f"{title} already requested on {first}",
                {"action_id": match.action_id, "run_id": run_id, "case_id": first},
            )
            upheld = review_of_run_id(run_id) == "upheld"
            row_score = (joined.parameters or {}).get("step_score")
            # The joining run is judged as itself: its claims, its score, the
            # ceiling as it stands. The row keeps the values first filed.
            if upheld and run_claims is not None:
                joining = (
                    step_score.get("value") if isinstance(step_score, dict) else None
                )
                join = {
                    "row_step_score": row_score,
                    "joining_step_score": step_score,
                    **({"until": until} if until else {}),
                }
                joined = _release_under_ceiling(
                    joined, run_claims, registry, score=joining, join=join
                )
            current = service.get_action(match.action_id) or joined
            if upheld and current.status == "pending":
                page_proposed_containment(
                    case_id, run_id, [(title, current.target or match.target)]
                )
            return True
    from core.response.proposal_targets import undone

    if match.status == "executed" and undone(match.action_type, match.execution_result):
        return False
    if (match.attempt or {}).get("interrupted"):
        # Approved, but nobody knows the outcome: not "already approved" (#6977).
        was = (match.attempt or {}).get("set_going_at") or ""
        _note_shared(
            case_id,
            f"{title} was approved and interrupted"
            + (f" (set going {was[:16].replace('T', ' ')} UTC)" if was else "")
            + (
                ": no answer was recorded, so its outcome is not known"
                if match.attempt.get("started")
                else ": it was never sent"
            ),
            {"action_id": match.action_id, "run_id": run_id, "status": match.status},
        )
        return True
    if match.status in ("approved", "executed"):
        when = (match.executed_at or match.approved_at or "")[:10]
        _note_shared(
            case_id,
            f"{title} already {match.status}" + (f" on {when}" if when else ""),
            {"action_id": match.action_id, "run_id": run_id, "status": match.status},
        )
        return True
    return False


# Once per run and action: a re-sent terminal finds the same ask and says nothing new.
def _note_shared(case_id: str, description: str, details: Dict[str, Any]) -> None:
    from core.storage.database_data_service import DatabaseDataService

    try:
        case = DatabaseDataService().get_case(case_id) or {}
        if any(
            a.get("activity_type") == "action_already_requested"
            and (a.get("details") or {}).get("run_id") == details["run_id"]
            and (a.get("details") or {}).get("action_id") == details["action_id"]
            for a in case.get("activities") or []
        ):
            return
        _add_activity(case_id, "action_already_requested", description, details)
    except Exception:  # noqa: BLE001 — the ask stands either way
        logger.exception("could not note %r on case %s", description, case_id)


# Once per run and index, so a re-sent terminal says nothing new. Neither the
# target nor any text from it is copied: the case reads an activity as fact, and
# the run's conclusion already holds what was asked.
def _record_rejection(
    case_id: str, run_id: str, index: int, raw: Any, code: str, kind: str
) -> None:
    from core.response.proposal_targets import ACTION_PHRASES, reason_sentence
    from core.storage.database_data_service import DatabaseDataService

    action_type = raw.get("action_type") if isinstance(raw, dict) else None
    if not isinstance(action_type, str) or action_type not in ACTION_PHRASES:
        action_type = None
    try:
        case = DatabaseDataService().get_case(case_id) or {}
        if any(
            a.get("activity_type") == "proposal_rejected"
            and (a.get("details") or {}).get("run_id") == run_id
            and (a.get("details") or {}).get("index") == index
            for a in case.get("activities") or []
        ):
            return
        asked = ACTION_PHRASES.get(action_type or "", "propose an action")
        _add_activity(
            case_id,
            "proposal_rejected",
            f"The run asked to {asked} and nothing was filed: {reason_sentence(code)}",
            {
                "run_id": run_id,
                "index": index,
                "action_type": action_type,
                "reason_code": code,
                "target_kind": kind,
            },
        )
    except Exception:  # noqa: BLE001 — the run ended either way
        logger.exception("could not record a refused proposal of %s", run_id)


# Once per run: a re-sent terminal finds the same approvals, and the case already
# says they were proposed.
def _record_proposals(case_id: str, run_id: str, action_ids: List[str]) -> None:
    from core.storage.database_data_service import DatabaseDataService

    try:
        case = DatabaseDataService().get_case(case_id) or {}
        if any(
            a.get("activity_type") == "actions_proposed"
            and (a.get("details") or {}).get("run_id") == run_id
            for a in case.get("activities") or []
        ):
            return
        count = len(action_ids)
        _add_activity(
            case_id,
            "actions_proposed",
            f"Run {run_id} recommended {count} action{'' if count == 1 else 's'}",
            {"run_id": run_id, "action_ids": action_ids},
        )
    except Exception:  # noqa: BLE001 — the approvals are filed either way
        logger.exception(
            "could not record the proposals of %s on case %s", run_id, case_id
        )


TITLE_MAX = 200
TITLE_REFUSED = "agent_run_retitled_refused"
# Scripts written without spaces between words: whitespace can't count their words.
UNSPACED = ("CJK UNIFIED", "CJK COMPATIBILITY IDEOGRAPH", "HIRAGANA", "KATAKANA")
UNSPACED += ("THAI", "LAO", "KHMER", "MYANMAR")


# Two words, or two characters of an unspaced script, so a filler like "OK" names
# nothing and a real title in any language still does.
def _names_something(title: str) -> bool:
    if len(title.split()) >= 2:
        return True
    return sum(unicodedata.name(c, "").startswith(UNSPACED) for c in title) >= 2


# The case is titled once, from its first alert, so after the run it still reads
# like that alert. A run's title, at its end or partway through, passes this one
# rule: a title a person has edited is never replaced, a closed case keeps the title
# it was closed under, and a title too short to describe anything is refused, with
# an entry on the case once per run. Returns why the title was not applied, None
# when it was or there was nothing to apply.
def _retitle_case(case_id: str, run_id: str, title: Optional[str]) -> Optional[str]:
    from core.cases.agent_closure import service_session
    from core.storage.models import Case
    from core.storage.service import OPEN, append_to_case, case_for_write, in_database

    new = " ".join((title or "").split())[:TITLE_MAX]
    if not new:
        return "the title was blank"
    try:
        # The case row stays locked from the read to the write, so a person's
        # edit made meanwhile is waited for and then seen, never overwritten.
        # A run's own write, so waited for without a limit; Postgres in demo mode too.
        with service_session() as session:
            # Not sealed: a closed case keeps its title by the rule below.
            case = case_for_write(in_database(session), case_id, wait=True, write=OPEN)
            if not isinstance(case, Case):
                return "the case is gone"
            if str(case.status or "").lower() == "closed":
                return "the case is closed"
            activities = list(case.activities or [])
            if any(a.get("activity_type") == TITLE_EDITED for a in activities):
                return "a person has edited the title"
            # A run from before a merge, or while one that came with it works (#7078).
            if why := merge_refusal.refusal(session, case_id, run_id):
                return why
            old = str(case.title or "")
            if new == old:
                return None
            if _names_something(new):
                # The title and its activity in one write, so the write is not
                # taken for a person's edit.
                entry = {
                    "activity_type": "agent_run_retitled",
                    "description": f"Retitled by the investigation: {old} \u2192 {new}",
                    "details": {"run_id": run_id, "from": old, "to": new},
                }
                changes: Dict[str, Any] = {"title": new}
                refusal = None
            else:
                refusal = (
                    "the title is too short to describe the case: use at least two "
                    "words, or two characters in a script written without spaces"
                )
                if any(
                    a.get("activity_type") == TITLE_REFUSED
                    and (a.get("details") or {}).get("run_id") == run_id
                    for a in activities
                ):
                    return refusal
                entry = {
                    "activity_type": TITLE_REFUSED,
                    "description": f"The run offered the title {new!r} and it was not applied: {refusal}",
                    "details": {"run_id": run_id, "title": new, "reason": refusal},
                }
                changes = {}
            entry = {
                "timestamp": utcnow().isoformat() + "Z",
                **entry,
                **activity_actor(session=session),
            }
            append_to_case(
                session,
                case_id,
                {"activities": entry},
                wait=True,
                write=OPEN,
                **changes,
            )
            return refusal
    except Exception:
        logger.exception("could not apply the title of %s to case %s", run_id, case_id)
        raise


# The verdicts that close a case where the run may act: (category, false-positive
# cause, step label, what the activity calls the close). Each closes with the
# outcome it found (#7007): ``benign`` was real, authorised activity, so expected
# activity; ``false_positive`` is a false alarm, the alert not the attack it
# looked like; a blocked attempt was a real attack that failed. None names a cause.
CLOSES: Dict[str, Tuple[ClosureCategory, Optional[FalsePositiveCause], str, str]] = {
    "benign": (
        ClosureCategory.EXPECTED_ACTIVITY,
        None,
        DISMISSAL,
        "Closed as expected activity: the investigation concluded benign",
    ),
    "false_positive": (
        ClosureCategory.FALSE_ALARM,
        None,
        DISMISSAL,
        "Closed as a false alarm: the investigation concluded false_positive",
    ),
    "blocked_attempt": (
        ClosureCategory.ATTACK_BLOCKED,
        None,
        BLOCKED_ATTEMPT,
        "Closed as attack blocked: the investigation verified a blocked attempt",
    ),
}


def _category(disposition: Optional[str]) -> ClosureCategory:
    """The outcome a run's close records; none stated is unspecified."""
    return CLOSES[disposition][0] if disposition else ClosureCategory.UNSPECIFIED


def _concluded(disposition: Optional[str]) -> str:
    return (
        f"the investigation concluded {disposition}"
        if disposition
        else "an agent closed the case with no conclusion"
    )


def _closure(case_id: str, run_id: Optional[str] = None) -> Optional[Any]:
    """The closure row of a case that is closed, and not by ``run_id`` itself (a
    retried delivery finds its own close); None otherwise. One read, so a caller
    decides "closed" and what the close said on the same view. Raises when unread:
    the delivery retries."""
    from core.cases.agent_closure import service_session
    from core.storage.models import Case, CaseClosureInfo

    with service_session() as session:
        row = session.execute(
            select(
                Case.status,
                CaseClosureInfo.closed_by,
                CaseClosureInfo.closure_category,
                CaseClosureInfo.close_channel,
                CaseClosureInfo.closed_at,
                CaseClosureInfo.concluded_at,
            )
            .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
            .where(Case.case_id == case_id)
        ).first()
    if row is None or row.status != "closed":
        return None
    return None if run_id is not None and row.closed_by == run_id else row


def _closed(case_id: str, run_id: Optional[str] = None) -> bool:
    return _closure(case_id, run_id) is not None


# What a person's conclusion says, as the closure vocabulary reads it: None when
# the close was not a person's or determined neither real nor not.
def _person_says_real(closure: Any) -> Optional[bool]:
    # The list's own test of a person (the dev-mode account counts), not a second one.
    from core.cases.disagreements import PERSON_CHANNELS

    if closure.close_channel not in PERSON_CHANNELS:
        return None
    return closure_says_real(closure.closure_category)


def _stopped_by(run_id: str, update: TerminalUpdate) -> Optional[str]:
    """Who stopped the run: the terminal's word, else the abort on its record
    (a close's stop, #6879). None when nobody did."""
    if isinstance(update.stopped_by, str) and update.stopped_by.strip():
        return update.stopped_by.strip()[:200]
    try:
        with get_db_manager().session_scope() as session:
            return session.execute(
                text(
                    "SELECT actor FROM agent_directives "
                    "WHERE CAST(run_id AS text) = :r AND kind = 'abort' "
                    "ORDER BY created_at DESC LIMIT 1"
                ),
                {"r": run_id},
            ).scalar()
    except Exception:  # noqa: BLE001 - the note says it ended, without who
        logger.exception("could not read who stopped run %s", run_id)
        return None


# What a run that delivers to a closed case leaves: one activity, once, and
# nothing else on the case. Its report, proposals and cited alerts stay with the run.
def _note_after_close(
    case_id: str,
    run_id: str,
    update: TerminalUpdate,
    opened: Optional[str] = None,
    decided: Optional[str] = None,
    closure: Any = None,
) -> None:
    from core.reporting.analytics_service import _NOT_REAL, _REAL
    from core.storage.service import OPEN

    stopped_by = _stopped_by(run_id, update) if update.outcome != "completed" else None
    link = f"/workflows?run={run_id}"
    lines = [
        (
            f"Run {run_id} was stopped by {stopped_by} and delivered after the case closed"
            if stopped_by
            else f"Run {run_id} finished ({update.outcome}) after the case closed"
        )
    ]
    if text_ := (update.summary or update.reason).strip():
        lines.append(text_)
    titles = [h.title for h in update.handoffs]
    if titles:
        lines.append("Handoff: " + "; ".join(titles))
    if update.proposed_actions:
        n = len(update.proposed_actions)
        lines.append(
            f"{n} proposed action{'s' if n != 1 else ''} not raised: the case is closed"
        )
    disposition = (update.disposition or "").strip().lower()
    if opened:
        lines.append(
            f"It ended in an alarm, raised on linked case {opened}"
            + {
                "corrected": "; this case's conclusion was corrected to attack confirmed",
                "questioned": "; this case's conclusion is in question",
            }.get(decided or "", "")
        )
    elif disposition == "malicious" or titles:
        lines.append(
            "It ended in an alarm and did not reopen the case: reopen it to act on this"
        )
    # A person's conclusion the run's disposition contradicts: marked, not answered.
    # Read with the close when the caller has it, else here.
    closure = closure or _closure(case_id)
    person = _person_says_real(closure) if closure else None
    run_says = (
        True if disposition in _REAL else False if disposition in _NOT_REAL else None
    )
    disagrees = None
    if person is not None and run_says is not None and person != run_says:
        said = disposition.replace("_", " ")
        category = str(closure.closure_category).replace("_", " ")
        lines.append(f"This run found {said}; a person closed the case as {category}")
        disagrees = {
            "category": closure.closure_category,
            "closed_by": closure.closed_by,
            "channel": closure.close_channel,
            "closed_at": _iso_utc(closure.closed_at),
            # When the person made the conclusion; an Agree moves it, not closed_at.
            "concluded_at": _iso_utc(closure.concluded_at),
            "answered": False,
        }
    # Each line a sentence: the Record shows the note on one line.
    lines = [line if line[-1] in ".!?" else f"{line}." for line in lines]
    lines.append(f"Open run: {link}")
    _add_activity(
        case_id,
        "agent_run_after_close",
        "\n".join(lines),
        {
            "run_id": run_id,
            "outcome": update.outcome,
            "stopped_by": stopped_by,
            "disposition": disposition or None,
            "handoffs": titles,
            "proposed_actions": len(update.proposed_actions),
            "run_link": link,
            **({"opened_case": opened, "conclusion": decided} if opened else {}),
            **({"disagrees": disagrees} if disagrees else {}),
        },
        once=True,
        write=OPEN,  # Vigil's note about ending the work: never sealed (#6967)
    )


# The case a late upheld attack opens (#7171), keyed on the run as a handoff's is.
def _late_case_id(run_id: str, case_id: str) -> str:
    return handoff_case_id(run_id, f"after-close:{case_id}")


def _late_reading(case_id: str, run_id: str, new_id: str) -> Dict[str, Any]:
    """What the late branch decides on: the closed case's standing conclusion,
    readers, title and alerts, whether it was merged away, whether this run's
    note is already on it, and whether ``new_id`` exists. Raises when unread:
    the delivery retries."""
    from sqlalchemy import select

    from core.cases.agent_closure import service_session
    from core.storage.case_merges import edges
    from core.storage.models import Case, CaseClosureInfo, case_findings

    with service_session() as session:
        case = session.get(Case, case_id)
        closure = session.get(CaseClosureInfo, case_id)
        return {
            "standing": closure.closure_category if closure else None,
            "readers": list(case.reader_principal_ids or []) or None,
            "reader_teams": list(case.reader_team_ids or []) or None,
            "title": case.title,
            # Read only: the new case gets its own rows, the sealed ones stay.
            "findings": list(
                session.execute(
                    select(case_findings.c.finding_id)
                    .where(case_findings.c.case_id == case_id)
                    .order_by(case_findings.c.added_at, case_findings.c.finding_id)
                ).scalars()
            ),
            # A merged-away case's survivor already holds its alerts.
            "merged": case_id in edges(session),
            "noted": any(
                isinstance(a, dict)
                and a.get("activity_type") == "agent_run_after_close"
                and (a.get("details") or {}).get("run_id") == run_id
                for a in case.activities or []
            ),
            "existed": session.get(Case, new_id) is not None,
        }


def _decided_from(case_id: str, new_id: str) -> Optional[str]:
    """What an earlier delivery did to the closed case from ``new_id``, if anything."""
    from core.cases.agent_closure import service_session
    from core.storage.models import CaseClosureInfo

    with service_session() as session:
        if (
            held_challenges._standing_close_entry(session, case_id).get("from_case")
            == new_id
        ):
            return "corrected"
        challenge = getattr(session.get(CaseClosureInfo, case_id), "challenge", None)
    if isinstance(challenge, dict) and new_id in {
        challenge.get("from_case"),
        *(
            p.get("from_case")
            for p in challenge.get("evidence") or []
            if isinstance(p, dict)
        ),
    }:
        return "questioned"
    return None


def _cited_findings(run_id: str) -> List[str]:
    """The alert ids the run's evidence rows cite, read on the app's loop."""
    from functools import partial

    from anyio import from_thread

    from core.agents.projections import read_projection
    from core.workflows.workflows_router import _cited_ids

    # Every evidence row, not a hunt's usual newest ones.
    folded = (
        from_thread.run(
            partial(read_projection, run_id, evidence_limit=10_000, strict=True)
        )
        or {}
    )
    rows = [r for r in folded.get("evidence") or [] if isinstance(r, dict)]
    return list(dict.fromkeys(one for r in rows for one in _cited_ids(r)))


# A run delivering to a closed case. An upheld attack the standing conclusion did
# not say opens one linked case with the alarm, whoever closed the old one, and a
# no-attack conclusion is corrected or put in question from it (#7171). An
# attack_blocked close stays note-only: the run cannot say the attack succeeded.
def _after_close(
    case_id: str, run_id: str, update: TerminalUpdate, closure: Any = None
) -> None:
    from core.cases.case_sla_service import case_title, open_case
    from core.cases.closure import closure_says_real
    from core.storage.database_data_service import DatabaseDataService

    new_id = _late_case_id(run_id, case_id)
    seen = _late_reading(case_id, run_id, new_id)
    # The note is written last: once it is there, this delivery already finished.
    if seen["noted"]:
        return
    data = DatabaseDataService()
    existed = seen["existed"]
    upheld = (
        update.outcome == "completed"
        and (update.disposition or "").strip().lower() == "malicious"
        and review_of_run_id(run_id) == "upheld"
    )
    if not existed and not (
        upheld
        and closure_says_real(seen["standing"]) is not True
        and not seen["merged"]
    ):
        _note_after_close(case_id, run_id, update, closure=closure)
        return
    cited = _cited_findings(run_id)
    if not existed:
        what = update.title or seen["title"]
        opened = open_case(
            data,
            title=case_title(f"Attack found after {case_id} closed: {what}"),
            # What the run cited, else the closed case's alerts (#7243); those
            # are not new evidence, so held_call below still gets only cited.
            # create_case links only the ids that name a finding.
            finding_ids=cited or seen["findings"],
            priority="high",
            description=(
                f"{update.summary}\n\n_Run {run_id} upheld this attack after "
                f"case {case_id} was closed as {seen['standing'] or 'unspecified'}._\n"
            ),
            case_id=new_id,
            readers=seen["readers"],
            reader_teams=seen["reader_teams"],
        )
        # Nothing back: a concurrent delivery won the insert, or it failed.
        if not opened and not _case_exists(data, new_id):
            raise RuntimeError(f"could not open {new_id} for run {run_id}")
    if not _link_handoff_case(
        new_id,
        case_id,
        run_id,
        notes=f"Run {run_id} upheld an attack after {case_id} was closed",
    ):
        raise RuntimeError(f"could not link {new_id} to {case_id}")
    try:
        case_alarm.confirm(new_id, run_id, conclusion=case_alarm.INVESTIGATED)
    except CaseClosed:
        # A person closed the new case since: no alarm, the rest still lands.
        logger.info("run %s: linked case %s is closed, no alarm", run_id, new_id)
    # Only a no-attack conclusion is acted on; an undecided one is left alone.
    decided = _decided_from(case_id, new_id)
    if decided is None and closure_says_real(seen["standing"]) is False:
        decided = held_challenges._decide(
            run_id,
            new_id,
            held_challenges.held_call(
                case_id,
                ClosureCategory.ATTACK_CONFIRMED.value,
                (update.summary or update.reason).strip(),
                cited,
                seen["standing"],
            ),
        )
    _note_after_close(case_id, run_id, update, new_id, decided, closure)


def _already_closed(case_id: str) -> bool:
    """True when the case is gone or closed; False when it can't be read, so
    the close path decides with its own read."""
    from core.cases.agent_closure import service_session
    from core.storage.models import Case

    try:
        with service_session() as session:
            status = session.query(Case.status).filter(Case.case_id == case_id).scalar()
    except Exception:  # noqa: BLE001 — the close path reads it again
        logger.exception("could not read the status of case %s", case_id)
        return False
    return status is None or status == "closed"


def _moved_on(case_id: str, run_id: str) -> bool:
    """True when a person closed the case and reopened it since this run began.
    False when unreadable: the close path reads the case itself."""
    from core.cases.agent_closure import service_session
    from core.storage.models import CaseClosureInfo, WorkflowRun

    try:
        with service_session() as session:
            started = (
                session.query(WorkflowRun.started_at)
                .filter(WorkflowRun.run_id == run_id)
                .scalar()
            )
            closed_at = (
                session.query(CaseClosureInfo.closed_at)
                .filter(CaseClosureInfo.case_id == case_id)
                .scalar()
            )
    except Exception:  # noqa: BLE001 — the close path reads it again
        logger.exception("could not tell whether case %s moved on", case_id)
        return False
    moved = closed_at is not None and started is not None and closed_at > started
    if moved:
        logger.info(
            "run %s: case %s was closed and reopened since, left alone", run_id, case_id
        )
    return moved


def _case_priority(case_id: str) -> Optional[str]:
    """The case's stored priority. Raises when unread: close_held holds the close."""
    from core.cases.agent_closure import service_session
    from core.storage.models import Case

    with service_session() as session:
        return session.query(Case.priority).filter(Case.case_id == case_id).scalar()


def _close_dismissed(case_id: str, run_id: str, update: TerminalUpdate) -> None:
    from core.cases.close_check import unsettled
    from core.response.ceiling import (
        BarHeld,
        CapHeld,
        close_held,
        finding_keys,
        read_ceiling,
        record_hold,
        workflow_bar,
        workflow_of,
    )
    from core.response.step_confidence import quote, safe_score

    disposition = (update.disposition or "").strip().lower()
    if disposition not in CLOSES:
        return
    category, _, step, closed_text = CLOSES[disposition]
    # close_case overwrites a standing false_positive close, an analyst's
    # included, so a case closed already, by anyone, is left as it is, and
    # with nothing said about leaving it open.
    if _already_closed(case_id):
        return
    # Decided once per run: a retried delivery finds the close, the hold that
    # left it open or the waiting close already on the case. The run's own
    # update_case close may have stored one already: it stands, not overwritten.
    # And a case a person closed and reopened since is theirs now.
    if any(
        a.get("activity_type")
        in ("agent_run_closed", "agent_run_left_open", WAITING_ACTIVITY)
        for a in _run_activities(case_id, run_id)
    ) or _moved_on(case_id, run_id):
        return
    # A waiting close stored without its activity (a write that failed): finished.
    if (hold := _hold_of(run_id)) is not None:
        score = hold["score"]
        hold_close(
            case_id,
            run_id,
            hold["disposition"],
            score.get("unsettled") or [],
            reason=score.get("close_reason"),
        )
        return
    # A person set the status since the run began: read here so the score is
    # not stored as a close; _close_by_run checks again under the lock.
    if said := _status_held(case_id, run_id):
        _left_open_by_person(case_id, run_id, disposition, said, None)
        return
    # A person's conclusion stands and this one differs (#7004): no agent is
    # left to read a refusal, so the case stays open and says why.
    if stands := _conclusion_held(case_id, category):
        _left_open_by_conclusion(case_id, run_id, disposition, stands, None)
        return
    # A merge keeps this run from closing the case (#7078): held for a person.
    if why := _merge_held(case_id, run_id):
        _left_open_by_merge(case_id, run_id, disposition, why)
        return
    # A person's conclusion a merge brought, nobody having chosen since (#7168).
    if why := _merged_conclusion_held(case_id, category):
        _left_open_by_merged_conclusion(case_id, run_id, disposition, why)
        return
    # Another run's waiting close stands: this run's ending agrees with it or drops
    # it (settle_case, after this), and the case closes on that stored conclusion.
    if any(other != run_id for _c, other in _waiting_runs(case_id)):
        return
    # A run served the case's Jira resolution closes only while it still stands (#6944).
    held: Any = None
    cited_by_jira: list = []
    try:
        held, cited_by_jira = ticket_resolution.recheck(case_id, run_id)
    except (
        Exception
    ):  # noqa: BLE001 — unread, the resolution the run weighed is unchecked
        logger.exception("could not read the Jira resolution of case %s", case_id)
        held = "the Jira resolution the run read could not be checked again"
    # A reopened case's ticket is read by the closing run itself (#7582).
    if not held:
        try:
            held = ticket_content.close_hold(case_id, run_id)
        except Exception:  # noqa: BLE001 — unread, so unchecked: held for a person
            logger.exception("could not check the ticket read of case %s", case_id)
            held = "whether the run read the reopened ticket could not be checked"
    # Scored whatever the tier (#5275); the workflow's bar reads it last (#5276).
    step_score = safe_score(step, case_id, update.standing())
    quoted = quote(step_score)
    # A look whose ended siblings did not all agree stays open (#7612).
    held = held or _looks_drop(run_id, disposition)
    # Closing is a reversible act; under Assist a person decides.
    held = held or close_held(
        run_id,
        lambda: finding_keys(case_id=case_id),
        (step_score or {}).get("value"),
        # The case's priority at the moment of the close (#5770).
        priority=lambda: _case_priority(case_id),
    )
    if isinstance(held, CapHeld):
        _store_step_score(
            run_id,
            step_score,
            {
                "check": "held_by_cap",
                "reason": held,
                "cap": held.cap,
                "priority": held.priority,
            },
        )
        record_hold(held, step, case_id, run_id)
    elif isinstance(held, BarHeld):
        _store_step_score(
            run_id,
            step_score,
            {"check": "held_by_bar", "reason": held, "bar": held.bar},
        )
        record_hold(held, step, case_id, run_id)
    elif held:
        _store_step_score(run_id, step_score, {"check": "held", "reason": held})
    if held:
        _add_activity(
            case_id,
            "agent_run_left_open",
            f"Left open for a person: the investigation concluded {disposition}, "
            f"and {held}",
            {
                "run_id": run_id,
                "disposition": disposition,
                "closure_category": category.value,
                "reason": held,
                "step_score": quoted,
            },
        )
        return
    # The suggestions it drops become Not taken first, so they hold nothing (#7149).
    not_dropped = _drop_named(case_id, run_id, update.dropped_suggestions)
    # Work still open on the case: the close waits for it, and settles by itself.
    if items := unsettled(
        case_id, closing_run=run_id, agent=True, outcome=category.value
    ):
        hold_close(
            case_id,
            run_id,
            disposition,
            items,
            step_score=step_score,
            not_dropped=not_dropped,
        )
        return
    # The bar the close passed, if any, beside the score on the run row.
    try:
        passed = workflow_bar(read_ceiling(), workflow_of(run_id))
    except Exception:  # noqa: BLE001 — close_held read it a moment ago
        passed = None
    details: Dict[str, Any] = {}
    if category is ClosureCategory.ATTACK_BLOCKED and update.proposed_actions:
        details["action_ids"] = _required_actions(_run_activities(case_id, run_id))
        closed_text = RESPONSE_CLOSED if details["action_ids"] else IN_FORCE_CLOSED
    closed_text, notes = _name_resolution(
        cited_by_jira, closed_text, update.summary or None, details
    )
    try:
        # Before the close: once closed, a redo returns at _already_closed and a
        # score that failed after it would never be retried. Stored once, so a redo is safe.
        _store_step_score(run_id, step_score, {"check": "closed", "bar": passed})
        _close_by_run(
            case_id,
            run_id,
            disposition,
            notes,
            quoted,
            closed_text,
            details,
        )
    except Exception:
        logger.exception(
            "could not close case %s on the disposition of %s", case_id, run_id
        )
        raise


def _name_resolution(
    cited: list, closed_text: str, notes: Optional[str], details: Dict[str, Any]
) -> Tuple[str, Optional[str]]:
    """The close's text and notes naming the Jira resolution the run weighed and who
    set it; the close stays the agent's. Adds it to ``details`` too."""
    if not cited:
        return closed_text, notes
    said = ticket_resolution.cited(cited)
    details["jira"] = [
        {k: i[k] for k in ("issue_key", "resolution", "resolver", "resolved_at")}
        for i in cited
    ]
    return f"{closed_text}. {said}", f"{notes}\n\n{said}." if notes else f"{said}."


def _status_held(case_id: str, run_id: str) -> Optional[Dict[str, Any]]:
    """The status a person set since the run began, with who and when; None
    when none, or unread: the close reads it again under the lock."""
    from core.cases import person_edits
    from core.cases.agent_closure import service_session
    from core.storage.models import Case

    try:
        with service_session() as session:
            case = session.get(Case, case_id)
            if case is None:
                return None
            held = person_edits.refused(session, case, run_id, {"status": "closed"})
    except Exception:  # noqa: BLE001
        logger.exception("could not read person edits of case %s", case_id)
        return None
    return held.get("status")


def _conclusion_held(
    case_id: str, category: Optional[ClosureCategory]
) -> Optional[Dict[str, Any]]:
    """A person's conclusion standing on the case that this close's differs
    from, or any while a challenge is open (``challenge``, #7005); None when
    none, or unread: the close checks again under the lock. A close with no
    conclusion (``category`` None) differs from none."""
    from core.cases.agent_closure import service_session
    from core.cases.case_workflow_service import standing_conclusion
    from core.cases.closure import conclusion_author, open_challenge, same_conclusion
    from core.storage.models import CaseClosureInfo

    try:
        with service_session() as session:
            closure = session.get(CaseClosureInfo, case_id)
            if open_challenge(closure) is not None:
                return {
                    "closure_category": closure.closure_category,
                    "closed_by": conclusion_author(closure),
                    "challenge": True,
                }
            stands = standing_conclusion(session, case_id)
    except Exception:  # noqa: BLE001
        logger.exception("could not read the conclusion of case %s", case_id)
        return None
    if (
        stands
        and category is not None
        and not same_conclusion(category.value, stands["closure_category"])
    ):
        return stands
    return None


def _left_open_by_conclusion(
    case_id: str,
    run_id: str,
    disposition: str,
    stands: Dict[str, Any],
    quoted: Optional[Dict[str, Any]],
) -> None:
    from core.cases.closure import CHALLENGE_TOOL

    standing = (stands.get("outcome") or stands["closure_category"]).replace("_", " ")
    challenged = bool(stands.pop("challenge", False))
    said = (
        f"a challenge to a person's {standing}, by {stands['closed_by']}, is open "
        "until a person answers it"
        if challenged
        else f"a person's conclusion stands: {standing}, by {stands['closed_by']}. "
        f"An agent disputes it only with {CHALLENGE_TOOL}"
    )
    from core.cases import case_trail
    from core.cases.agent_closure import service_session
    from core.cases.case_workflow_service import _stored_close
    from core.storage.models import Case, CaseClosureInfo
    from core.storage.service import EDIT, case_for_write

    activity = (
        "agent_run_left_open",
        f"Left open for a person: {_concluded(disposition)}, and {said}",
        {
            "run_id": run_id,
            "disposition": disposition,
            "closure_category": _category(disposition).value,
            "reason": (
                "a challenge is open" if challenged else "a person's conclusion stands"
            ),
            "standing_conclusion": stands,
            "step_score": quoted,
        },
    )
    # One transaction under the case lock: the activity and the trail entry land
    # together, once per run, whatever delivery or retry got here first.
    with service_session() as session:
        case = case_for_write(session, case_id, write=EDIT)
        if not isinstance(case, Case):
            # Demo's case dict, or a case this caller may not write: no trail entry.
            _add_activity(case_id, *activity)
            return
        if any(
            a.get("activity_type") == "agent_run_left_open"
            and (a.get("details") or {}).get("run_id") == run_id
            for a in case.activities or []
        ):
            return
        _add_activity(case_id, *activity, session=session)
        # The refusal on the trail for the disagreements list (#7115): what the run
        # wanted and the stored conclusion it ran into, the closer as an id only.
        closure = session.get(CaseClosureInfo, case_id)
        case_trail.append_case(
            session,
            REFUSED_AUDIT,
            case_id,
            run_id=run_id,
            disposition=disposition,
            wanted=_category(disposition).value,
            challenge=True if challenged else None,
            stood=_stored_close(session, closure) if closure else None,
        )


def _merge_held(case_id: str, run_id: str) -> Optional[str]:
    """Why a merge keeps this run from closing the case (#7078); None when it may,
    or unread: the close checks again under the lock."""
    from core.cases.agent_closure import service_session

    try:
        with service_session() as session:
            return merge_refusal.refusal(session, case_id, run_id)
    except Exception:  # noqa: BLE001
        logger.exception("could not read the merges of case %s", case_id)
        return None


def _merged_conclusion_held(
    case_id: str, category: Optional[ClosureCategory]
) -> Optional[str]:
    """Why a person's conclusion that came with a merge holds this close for a
    person (#7168); None when it may, or unread: the close checks again under
    the lock."""
    from core.cases.agent_closure import service_session
    from core.cases.closure import person_concluded
    from core.storage.models import CaseClosureInfo

    if category is None:
        return None
    try:
        with service_session() as session:
            closure = session.get(CaseClosureInfo, case_id)
            if person_concluded(session, closure):
                return None
            came = merge_refusal.merged_conclusion(
                session, case_id, closure, category.value
            )
    except Exception:  # noqa: BLE001
        logger.exception("could not read the merged conclusions of case %s", case_id)
        return None
    return merge_refusal.held_reason(category.value, came) if came else None


def _left_open_by_merged_conclusion(
    case_id: str, run_id: str, disposition: Optional[str], why: str
) -> None:
    """Stored as a held close Needs you lists at once, and said on the case."""
    _store_step_score(run_id, None, {"check": HELD_BY_MERGED_CONCLUSION, "reason": why})
    _add_activity(
        case_id,
        "agent_run_left_open",
        f"Left open for a person: {_concluded(disposition)}, but {why}",
        {
            "run_id": run_id,
            "disposition": disposition,
            "closure_category": _category(disposition).value,
            "reason": why,
        },
    )


def _left_open_by_merge(
    case_id: str, run_id: str, disposition: Optional[str], why: str
) -> None:
    """A merge keeps the run's close off the case: stored as a held close, which
    Needs you lists once the merge's look is over, and said on the case."""
    _store_step_score(run_id, None, {"check": HELD_BY_MERGE, "reason": why})
    _add_activity(
        case_id,
        "agent_run_left_open",
        f"Left open for a person: {_concluded(disposition)}, but {why}",
        {
            "run_id": run_id,
            "disposition": disposition,
            "closure_category": _category(disposition).value,
            "reason": why,
        },
    )


def _left_open_by_person(
    case_id: str,
    run_id: str,
    disposition: str,
    said: Dict[str, Any],
    quoted: Optional[Dict[str, Any]],
) -> None:
    _add_activity(
        case_id,
        "agent_run_left_open",
        f"Left open for a person: {_concluded(disposition)}, "
        f"and {said['set_by']} set the status to {said['current']} at "
        f"{said['set_at']}, after this run began",
        {
            "run_id": run_id,
            "disposition": disposition,
            "closure_category": _category(disposition).value,
            "reason": "a person set the status after this run began",
            "step_score": quoted,
        },
    )


# The one close a run makes of its case: the case row locked from the status
# re-check to the close, so two closes racing (a terminal and a receipt, or two
# receipts) close it once. True when this call closed it.
def _close_by_run(
    case_id: str,
    run_id: str,
    disposition: Optional[str],
    notes: Optional[str],
    quoted: Optional[Dict[str, Any]],
    closed_text: str,
    details: Dict[str, Any],
    reason: Optional[str] = None,
) -> bool:
    from core.cases import person_edits
    from core.cases.agent_closure import service_session
    from core.cases.case_workflow_service import CaseWorkflowService
    from core.cases.closure import (
        ChallengeOpen,
        ConclusionStands,
        MergedConclusionStands,
        MergeHeld,
    )
    from core.storage.models import Case
    from core.storage.service import OPEN, case_for_write

    # No disposition: update_case's close, which states no conclusion (#7149).
    category, cause = (
        CLOSES[disposition][:2] if disposition else (_category(None), None)
    )
    stood: Optional[Dict[str, Any]] = None
    merged: Optional[str] = None
    came: Optional[str] = None
    with service_session() as session:
        # A closed case is left as it stands, below: not refused, not retried.
        case = case_for_write(session, case_id, write=OPEN)
        # Checked again on the session that closes: it may have closed since.
        if not isinstance(case, Case) or case.status == "closed":
            return False
        # A person set the status since the run began: theirs stands (#6966).
        held = person_edits.refused(session, case, run_id, {"status": "closed"})
        if not held:
            try:
                # A cause only where the disposition names one; omitted, it stores null.
                CaseWorkflowService().close_case(
                    session,
                    case_id,
                    closure_category=category,
                    closed_by=run_id,
                    closure_notes=notes,
                    by_model=True,
                    run_id=run_id,
                    step_score=quoted,
                    reason=reason,
                    **({"false_positive_cause": cause.value} if cause else {}),
                )
            except MergedConclusionStands as exc:
                # A person's conclusion a merge brought, unchosen (#7168).
                came = merge_refusal.held_reason(
                    category.value,
                    {
                        "category": exc.category,
                        "closed_by": exc.author,
                        "case_id": exc.from_case,
                    },
                )
            except ConclusionStands as exc:
                # A person's differing conclusion stands (#7004), or a challenge
                # is open (#7005): nothing written.
                stood = {"closure_category": exc.category, "closed_by": exc.author}
                if isinstance(exc, ChallengeOpen):
                    stood["challenge"] = True
            except MergeHeld as exc:
                # A merge since the checks before the lock (#7078): nothing written.
                merged = exc.why
            else:
                # In the close's own transaction: an entry of the close, not after it.
                _add_activity(
                    case_id,
                    "agent_run_closed",
                    closed_text,
                    {
                        "run_id": run_id,
                        "disposition": disposition,
                        "closure_category": category.value,
                        "false_positive_cause": cause.value if cause else None,
                        "step_score": quoted,
                        **details,
                    },
                    session=session,
                )
    if stood:
        _left_open_by_conclusion(case_id, run_id, disposition, stood, quoted)
        return False
    if merged:
        _left_open_by_merge(case_id, run_id, disposition, merged)
        return False
    if came:
        _left_open_by_merged_conclusion(case_id, run_id, disposition, came)
        return False
    if held:
        _left_open_by_person(case_id, run_id, disposition, held["status"], quoted)
        return False
    return True


# ---- The waiting close (#7149) ----

# Marks a held score that is a waiting close: looked at again until it closes or drops.
WAITING_CLOSE = "close"
# #6153's held blocked attempt, stored before the upgrade: a waiting close as it is.
AWAITING = "response"
# A close a merge keeps off the case (#7078), held for a person like a cap's.
HELD_BY_MERGE = "held_by_merge"
# A close a person's conclusion that came with a merge holds (#7168): listed at once.
HELD_BY_MERGED_CONCLUSION = "held_by_merged_conclusion"
WAITING_ACTIVITY = "agent_run_waiting_to_close"
DROPPED_ACTIVITY = "agent_run_close_dropped"
# Why a waiting close a person kept open was dropped: their answer, asked no more.
KEPT_OPEN = "a person chose Keep open"
HELD_AUDIT = "case.close.held"
# A run's close a person's standing conclusion refused (#7115).
REFUSED_AUDIT = "case.close.refused"
RESPONSE_CLOSED = (
    "Closed as resolved: the investigation verified a blocked attempt, and its "
    "precautionary response was carried out"
)
IN_FORCE_CLOSED = (
    "Closed as resolved: the investigation verified a blocked attempt, and its "
    "precautionary response was already in force"
)


def _case_activities(case_id: str) -> List[Dict[str, Any]]:
    from core.storage.database_data_service import DatabaseDataService

    return (DatabaseDataService().get_case(case_id) or {}).get("activities") or []


def _run_activities(case_id: str, run_id: str) -> List[Dict[str, Any]]:
    return [
        a
        for a in _case_activities(case_id)
        if (a.get("details") or {}).get("run_id") == run_id
    ]


def _required_actions(activities: List[Dict[str, Any]]) -> List[str]:
    """The asks a run's response stands on, from its activities on the case: those
    it filed, and those it joined or found already acted on. Never from an ask's
    parameters, whose run_id a shared ask keeps from the first case."""
    ids: List[str] = []
    for a in activities:
        details = a.get("details") or {}
        if a.get("activity_type") == "actions_proposed":
            ids.extend(details.get("action_ids") or [])
        elif a.get("activity_type") == "action_already_requested" and details.get(
            "action_id"
        ):
            ids.append(details["action_id"])
    return list(dict.fromkeys(ids))


def _waiting(score: Any) -> bool:
    return (
        isinstance(score, dict)
        and score.get("check") == "held"
        and (
            score.get("awaiting") == WAITING_CLOSE
            or (
                score.get("awaiting") == AWAITING
                and score.get("step") == BLOCKED_ATTEMPT
            )
        )
    )


def _hold_of(run_id: str) -> Optional[Dict[str, Any]]:
    """The run's waiting close: its score, summary, conclusion (None: none stated)
    and when it was made. None when the run holds no waiting close."""
    from core.cases.agent_closure import service_session
    from core.storage.models import WorkflowRun

    with service_session() as session:
        row = (
            session.query(
                WorkflowRun.step_score,
                WorkflowRun.result_summary,
                WorkflowRun.finished_at,
            )
            .filter(WorkflowRun.run_id == run_id)
            .first()
        )
    if row is None or not _waiting(row[0]):
        return None
    score = row[0]
    legacy = score.get("awaiting") == AWAITING
    held_at = _parse_finished_at(score.get("held_at")) or row[2]
    return {
        "score": score,
        "summary": row[1],
        "disposition": "blocked_attempt" if legacy else score.get("disposition"),
        "held_at": held_at,
    }


def _drop_named(case_id: str, run_id: str, named: List[Any]) -> List[Dict[str, str]]:
    """Mark Not taken the agents' suggestions the run drops; the refusals."""
    from core.response.approval_service import drop_suggestions

    if not named:
        return []
    dropped, refused = drop_suggestions(
        case_id, named, run_id, proposer_principal_id(run_id)
    )
    if dropped:
        logger.info("run %s dropped %s on case %s", run_id, dropped, case_id)
    return refused


def hold_close(
    case_id: str,
    run_id: str,
    disposition: Optional[str],
    items: List[Dict[str, Any]],
    *,
    step_score: Optional[Dict[str, Any]] = None,
    reason: Optional[str] = None,
    not_dropped: Optional[List[Dict[str, str]]] = None,
) -> bool:
    """Store an agent's close as waiting on ``items`` (#7149), on the closing run's
    step score, with one "Waiting to close" activity and one ``case.close.held``
    audit entry, and queue the review of its unread alerts. Once per run: False
    when the run's score already says something else (a close it dropped)."""
    from core.cases import case_trail
    from core.cases.agent_closure import service_session
    from core.cases.close_check import said

    what = said(items)
    WorkflowRunService().set_step_score(
        run_id,
        {
            **(step_score or {"value": None, "unscored": True}),
            "check": "held",
            "awaiting": WAITING_CLOSE,
            "reason": what,
            "disposition": disposition,
            "close_reason": reason,
            "held_at": _iso_utc(utcnow()),
            "review_queued": False,
            "unsettled": items,
        },
    )
    hold = _hold_of(run_id)
    if hold is None:
        return False
    if not any(
        a.get("activity_type") == WAITING_ACTIVITY
        for a in _run_activities(case_id, run_id)
    ):
        details: Dict[str, Any] = {
            "run_id": run_id,
            "disposition": disposition,
            "closure_category": _category(disposition).value,
            "unsettled": items,
        }
        if not_dropped:
            details["not_dropped"] = not_dropped
        with service_session() as session:
            _add_activity(
                case_id,
                WAITING_ACTIVITY,
                f"Waiting to close: {_concluded(disposition)}. It closes by itself "
                f"once nothing is left. Waiting for: {what}",
                details,
                session=session,
            )
            # What held it, for the counts on the Cases screen; the text beside the hash.
            case_trail.append_case(
                session,
                HELD_AUDIT,
                case_id,
                operator_text=what,
                run_id=run_id,
                held_by=sorted({i["kind"] for i in items}),
            )
    _queue_review(case_id, run_id, hold["score"], items)
    return True


def _queue_review(
    case_id: str, run_id: str, score: Dict[str, Any], items: List[Dict[str, Any]]
) -> None:
    """The unread alerts to the existing review, once per waiting close."""
    from core.cases.agent_closure import service_session
    from core.cases.close_check import unread
    from core.storage.intake_queue import intake_severity_band, queue_case_review
    from core.storage.models import Case

    ids = unread(items)
    if not ids or score.get("review_queued"):
        return
    with service_session() as session:
        priority = session.query(Case.priority).filter(Case.case_id == case_id).scalar()
        queue_case_review(
            session, case_id, ids, intake_severity_band(None, priority=priority)
        )
    WorkflowRunService().update_held_score(run_id, {"review_queued": True})
    logger.info("case %s: review queued for %d unread alerts", case_id, len(ids))


def _dropped_by(case_id: str, run_id: str, hold: Dict[str, Any]) -> Optional[str]:
    """Why the waiting close no longer stands, or None while it does."""
    from core.cases.agent_closure import service_session
    from core.cases.close_check import kept_open_at
    from core.cases.closure import same_conclusion
    from core.storage.models import WorkflowRun

    disposition, held_at = hold["disposition"], hold["held_at"]
    if _moved_on(case_id, run_id):
        return "the case was closed and reopened since the run began"
    kept = kept_open_at(case_id)
    if kept is not None and held_at is not None:
        kept = (
            kept.astimezone(timezone.utc).replace(tzinfo=None) if kept.tzinfo else kept
        )
        if kept > held_at:
            return KEPT_OPEN
    if said := _status_held(case_id, run_id):
        return f"{said['set_by']} set the status to {said['current']}"
    if stands := _conclusion_held(
        case_id, _category(disposition) if disposition else None
    ):
        return (
            "a challenge to a person's conclusion is open"
            if stands.get("challenge")
            else f"a person's conclusion stands, by {stands['closed_by']}"
        )
    if held_at is None:
        return None
    # A look's close stands only when every look of its group agrees (#7612).
    if why := _looks_drop(run_id, disposition):
        return why
    # A run that finished after it and did not reach the same conclusion, whichever
    # started first. A failed or stopped run leaves it standing.
    with service_session() as session:
        later = session.query(WorkflowRun.run_id, WorkflowRun.ending).filter(
            WorkflowRun.trigger_context["case_id"].astext == case_id,
            WorkflowRun.deleted_at.is_(None),
            WorkflowRun.status == "completed",
            WorkflowRun.run_id != run_id,
            WorkflowRun.finished_at > held_at,
        )
        later = list(later)
    for other, ending in later:
        said_ = ((ending or {}).get("disposition") or "").strip().lower()
        if said_ not in CLOSES:
            return f"run {other} finished after it and concluded {said_ or 'nothing'}"
        # A close with no conclusion counts as not an attack (#7144, decision 31).
        if disposition and not same_conclusion(
            CLOSES[said_][0].value, CLOSES[disposition][0].value
        ):
            return f"run {other} finished after it and concluded {said_}"
    return None


def _looks_drop(run_id: str, disposition: Optional[str]) -> Optional[str]:
    """For a look (#7612): why its close cannot stand, naming each ended look that
    did not complete with a close agreeing with it. None for a plain run, and while
    the rest are still live (they hold the close as any live run does)."""
    from core.cases.closure import same_conclusion
    from core.workflows import looks

    first = looks.looks_of(run_id)
    if not first:
        return None
    against = [
        looks.said_of(one)
        for one in looks.join(first)["looks"]
        if one["run_id"] != run_id
        and one["status"] not in LIVE_RUN_STATUSES
        and not (
            one["status"] == "completed"
            and one["disposition"] in CLOSES
            and not one["proved"]
            and (
                not disposition
                or same_conclusion(
                    CLOSES[one["disposition"]][0].value, CLOSES[disposition][0].value
                )
            )
        )
    ]
    return "; ".join(against) or None


def _end_hold(
    case_id: str, run_id: str, disposition: Optional[str], why: str, check: str
) -> None:
    """The waiting close ends without closing: the case says why, once."""
    if not WorkflowRunService().update_held_score(
        run_id, {"check": check, "awaiting": None, "reason": why}
    ):
        return
    _add_activity(
        case_id,
        DROPPED_ACTIVITY,
        f"No longer waiting to close: {_concluded(disposition)}, and {why}. "
        "The case stays open for a person",
        {"run_id": run_id, "disposition": disposition, "reason": why},
    )


def settle_waiting(case_id: str, run_id: str) -> bool:
    """Look again at the run's waiting close: drop it, or close the case through
    ``_close_by_run`` once nothing is left and every check an agent's close gets
    passes again. True when it closed. Raises when unread."""
    from core.cases.close_check import unsettled
    from core.response.ceiling import (
        BarHeld,
        CapHeld,
        close_held,
        finding_keys,
        read_ceiling,
        record_hold,
        workflow_bar,
        workflow_of,
    )
    from core.response.step_confidence import quote

    hold = _hold_of(run_id)
    if hold is None or _already_closed(case_id):
        return False
    score, disposition = hold["score"], hold["disposition"]
    if why := _dropped_by(case_id, run_id, hold):
        _end_hold(case_id, run_id, disposition, why, "dropped")
        return False
    # A merge since the close was stored keeps it off the case (#7078).
    if why := _merge_held(case_id, run_id):
        _end_hold(case_id, run_id, disposition, why, HELD_BY_MERGE)
        return False
    # As does a person's conclusion one brought, unchosen (#7168).
    if why := _merged_conclusion_held(
        case_id, _category(disposition) if disposition else None
    ):
        _end_hold(case_id, run_id, disposition, why, HELD_BY_MERGED_CONCLUSION)
        return False
    items = unsettled(
        case_id,
        closing_run=run_id,
        agent=True,
        outcome=_category(disposition).value if disposition else None,
        since=hold["held_at"],
    )
    _queue_review(case_id, run_id, score, items)
    if items:
        return False
    # A Jira resolution the run read must still stand now, as at the run's own close.
    try:
        held, cited = ticket_resolution.recheck(case_id, run_id)
        held = held or ticket_content.close_hold(case_id, run_id)
    except Exception:  # noqa: BLE001 — unread: still waiting, looked at again
        logger.exception("could not read the Jira ticket checks of case %s", case_id)
        return False
    held = held or close_held(
        run_id,
        lambda: finding_keys(case_id=case_id),
        score.get("value"),
        priority=lambda: _case_priority(case_id),
    )
    if held:
        if isinstance(held, (CapHeld, BarHeld)):
            record_hold(held, score.get("step") or "close", case_id, run_id)
        _end_hold(case_id, run_id, disposition, str(held), "held")
        return False
    try:
        passed = workflow_bar(read_ceiling(), workflow_of(run_id))
    except Exception:  # noqa: BLE001 — close_held read it a moment ago
        passed = None
    details: Dict[str, Any] = {"waited_for": score.get("unsettled") or []}
    if disposition is None:
        closed_text = (
            "Closed with no conclusion: an agent closed the case, and it closed "
            "once nothing was left open"
        )
    else:
        closed_text = CLOSES[disposition][3]
        if disposition == "blocked_attempt":
            details["action_ids"] = _required_actions(_run_activities(case_id, run_id))
            if details["action_ids"]:
                closed_text = RESPONSE_CLOSED
    closed_text, notes = _name_resolution(cited, closed_text, hold["summary"], details)
    closed = _close_by_run(
        case_id,
        run_id,
        disposition,
        notes,
        quote(score),
        closed_text,
        details,
        reason=score.get("close_reason"),
    )
    if closed:
        WorkflowRunService().close_held_score(run_id, passed)
    return closed


def _waiting_runs(case_id: Optional[str] = None) -> List[Tuple[str, str]]:
    """``(case_id, run_id)`` of each waiting close on an open case."""
    from core.cases.agent_closure import service_session
    from core.storage.models import Case, WorkflowRun

    case_key = WorkflowRun.trigger_context["case_id"].astext
    with service_session() as session:
        query = (
            session.query(case_key, WorkflowRun.run_id, WorkflowRun.step_score)
            .join(Case, Case.case_id == case_key)
            .filter(
                Case.status != "closed",
                WorkflowRun.deleted_at.is_(None),
                WorkflowRun.step_score["check"].astext == "held",
            )
            .order_by(WorkflowRun.finished_at)
        )
        if case_id:
            query = query.filter(case_key == case_id)
        return [(c, r) for c, r, score in query if _waiting(score)]


def settle_case(case_id: str) -> None:
    """Each waiting close on the case, looked at again. Never raises: the
    daemon's tick looks again."""
    try:
        waiting = _waiting_runs(case_id)
    except Exception:  # noqa: BLE001
        logger.exception("could not read the waiting closes of case %s", case_id)
        return
    for _case, run_id in waiting:
        try:
            if settle_waiting(case_id, run_id):
                logger.info(
                    "case %s closed on the waiting close of %s", case_id, run_id
                )
        except Exception:  # noqa: BLE001
            logger.exception("could not settle case %s for %s", case_id, run_id)


def settle_waiting_closes() -> int:
    """The daemon's tick: every waiting close looked at again. How many closed."""
    from core.auth.permissions import builtin_reader

    closed = 0
    with builtin_reader():
        for case_id, run_id in _waiting_runs():
            try:
                closed += settle_waiting(case_id, run_id)
            except Exception:  # noqa: BLE001 - the next tick looks again
                logger.exception("could not settle case %s for %s", case_id, run_id)
    return closed


def settle_on_receipt(action: Any) -> None:
    """A step confirmed done: each case it is on looks at its waiting closes again.
    Raises; the caller swallows."""
    from core.response.approval_service import case_ids_for

    for case_id in dict.fromkeys(case_ids_for(action) + _noting_cases(action)):
        settle_case(case_id)


def _noting_cases(action: Any) -> List[str]:
    """Open cases that noted ``action`` as already approved or executed: a run
    that matched it, rather than joining a pending ask, is not on its case list."""
    import json

    from sqlalchemy import text

    from core.cases.agent_closure import service_session
    from core.storage.models import Case

    probe = json.dumps(
        [
            {
                "activity_type": "action_already_requested",
                "details": {"action_id": action.action_id},
            }
        ]
    )
    with service_session() as session:
        return [
            case_id
            for (case_id,) in session.query(Case.case_id).filter(
                Case.status != "closed",
                text("cases.activities @> CAST(:probe AS jsonb)").bindparams(
                    probe=probe
                ),
            )
        ]


# The close's score and what the close check did, once on the run's row. A
# score that could not be worked out is stored as null beside the check.
def _store_step_score(
    run_id: str, step_score: Optional[Dict[str, Any]], check: Dict[str, Any]
) -> None:
    # Raises: the close step then fails and the delivery is redone, rather than a
    # dismissal that has no score.
    WorkflowRunService().set_step_score(
        run_id, {**(step_score or {"value": None, "unscored": True}), **check}
    )


# The Vigil case a handoff opens (see handoff_cases), so the run page can name it too.
def _handoff_case_id(source_run_id: str, handoff: TerminalHandoff) -> str:
    return handoff_case_id(source_run_id, handoff.case_id)


def _case_exists(data: Any, case_id: str) -> bool:
    try:
        return bool(data.get_case(case_id))
    except Exception:  # noqa: BLE001 — a lookup that failed is not a case that exists
        logger.exception("could not check whether %s is already open", case_id)
        return False


# A hunt with no case of its own (one that started before every run got a case) opens
# the one that receives its handoff. The agent layer holds no case table, so the document travels and this
# side files it.
#
# Idempotent per handoff, and on its own account rather than the root-cause run's: a
# handoff that tees up no backward run still arrives twice, and the second arrival
# must find the case the first opened.
def _open_case(run_id: str, handoff: TerminalHandoff) -> Optional[str]:
    from core.cases.case_sla_service import case_title, open_case
    from core.storage.database_data_service import DatabaseDataService

    case_id = _handoff_case_id(run_id, handoff)
    data = DatabaseDataService()
    if _case_exists(data, case_id):
        # Again on a second arrival: each half is idempotent, and the alarm may not have landed.
        _record_handoff(case_id, run_id, handoff)
        return case_id

    try:
        opened = open_case(
            data,
            title=case_title(handoff.title),
            finding_ids=[],
            priority="high",
            description=f"{handoff.markdown}\n\n_Handed off by run {run_id}._\n",
            case_id=case_id,
        )
    except Exception:  # noqa: BLE001 — the run ended either way
        logger.exception("could not open %s handed off by %s", handoff.case_id, run_id)
        return None

    opened_id = (opened or {}).get("case_id", "")
    if opened_id:
        # Once only: the second arrival returned above.
        _record_handoff(opened_id, run_id, handoff)
        return opened_id

    # Nothing came back after the lookup said there was no such case: the concurrent
    # arrival lost on the primary key, which is the race working rather than failing.
    # The case is open either way, so it is still what the root-cause run files onto.
    return case_id if _case_exists(data, case_id) else None


def _source_is_hunt(run_id: str) -> bool:
    """True only when ``run_id``'s ledger opened as run_kind 'hunt' — the one kind
    whose handoff tees up a backward root-cause run. An RCA's own ledger opened as
    'root_cause' and returns False, so a root cause never spawns another.

    Read off the ledger rather than resolved through the run's workflow row, because
    the worker that pushes a handoff early decides to do so from this same value.
    Going through the row asks a different question and can get a different answer:
    a hunt started from file paths is filed under its loop ('hunt') rather than its
    definition ('threat-hunt'), so the definition lookup finds nothing and the run
    reads as not-a-hunt while the worker pushes its handoffs anyway.
    """
    from core.workflows.run_resume import run_kind_of
    from core.workflows.workflows_service import HUNT_RUN_KIND

    try:
        return run_kind_of(run_id) == HUNT_RUN_KIND
    except Exception:  # noqa: BLE001 — an unreadable ledger just means no RCA
        logger.exception("could not read the run kind of %s", run_id)
        return False


# The join key tying a backward root-cause run to the handoff it traces back from.
# One spelling, since both the dedup check and the enqueue key off it.
def _triggered_by(source_run_id: str, handoff: TerminalHandoff) -> str:
    return _rca_key(source_run_id, handoff.case_id)


def _rca_key(source_run_id: str, handoff_id: str) -> str:
    return f"handoff:{source_run_id}:{handoff_id}"


# A run row that exists but never ran. execute_workflow persists the row before it
# enqueues, and finalises it as failed when the queue refuses -- so a row alone does
# not mean a root-cause run happened, and counting one would retire the terminal's
# retry for the one outage the retry is there for.
DEAD_RUN_STATUSES = STOPPED_RUN_STATUSES


# Whether the backward run for this handoff was already teed up, keyed by the
# handoff it traces back from. The RCA's own gate and nothing else's: the case a
# handoff opens is keyed on the handoff (_handoff_case_id), so a second arrival is
# already a no-op there without asking this. Fail-open: a missed dedup is a second
# root-cause run, better than none at all.
def _rca_exists(
    source_run_id: str, handoff: TerminalHandoff, run_service: WorkflowRunService
) -> bool:
    return _live_rca(source_run_id, handoff.case_id, run_service) is not None


def _live_rca(
    source_run_id: str, handoff_id: str, run_service: WorkflowRunService
) -> Optional[Dict[str, Any]]:
    try:
        run = run_service.find_run_by_trigger(_rca_key(source_run_id, handoff_id))
    except Exception:  # noqa: BLE001 — a missed dedup is better than no RCA
        logger.exception("could not check for an existing root-cause run")
        return None
    return run if run and run.get("status") not in DEAD_RUN_STATUSES else None


# A look's handoff whose hypothesis shares a subject with one another look of its
# group already has a live RCA on: that RCA traces this attack too (#7612).
def _rca_joined(
    source_run_id: str, handoff: TerminalHandoff, run_service: WorkflowRunService
) -> Optional[Dict[str, Any]]:
    try:
        joined = hunt_looks.rca_joined(
            source_run_id,
            handoff.case_id,
            lambda run, hid: _live_rca(run, hid, run_service),
        )
    except Exception:  # noqa: BLE001 — unread, as today: its own RCA
        logger.exception("could not read the looks of %s", source_run_id)
        return None
    return {"reason": JOINED_RCA, **joined} if joined else None


# A proven hunt hands off; the RCA that traces how it started is teed up here rather
# than left for someone to remember. The finding rides in context. There is no
# hypothesis to approve. _process_handoff has already guarded on _rca_exists, so
# this is the sole tee-up.
def _start_root_cause(
    source_run_id: str,
    handoff: TerminalHandoff,
    case_id: Optional[str],
) -> None:
    params = {
        "context": _rca_context(handoff),
        # Files the RCA's report back onto the case the handoff was written to.
        "case_id": case_id,
    }
    try:
        result = asyncio.run(
            _enqueue_root_cause(
                params,
                _triggered_by(source_run_id, handoff),
                source_run_id=source_run_id,
            )
        )
    except Exception:  # noqa: BLE001 — the case it opened is the deliverable
        logger.exception(
            "could not tee up a root-cause run for handoff %s of %s",
            handoff.case_id,
            source_run_id,
        )
        return
    # Turned off under Workflows: refused before any run row, so the case says why.
    if result.get("disabled"):
        _record_root_cause_not_started(
            case_id, source_run_id, handoff, {"reason": WORKFLOW_DISABLED}
        )
        return
    # Read rather than assumed: execute_workflow refuses by returning, not by
    # raising, so nothing above catches a queue outage or a refused definition. The
    # row it left behind is finalised as failed, which _rca_exists does not count,
    # so the terminal that re-carries this handoff will try again.
    if not result.get("success"):
        logger.error(
            "root-cause run for handoff %s of %s was not queued: %s",
            handoff.case_id,
            source_run_id,
            result.get("error"),
        )


async def _enqueue_root_cause(
    params: Dict[str, Any], triggered_by: str, source_run_id: str
) -> Dict[str, Any]:
    from core.agents.queue import close_run_queue
    from core.workflows.workflows_service import WorkflowsService

    try:
        return await WorkflowsService().execute_workflow(
            "root-cause-analysis",
            params,
            triggered_by=triggered_by,
            # The join key is not a person. Without this the run event and the
            # approval an operator is asked to answer both name the escalation's
            # hash where every other run names api, watchdog or a username.
            actor="handoff",
            origin_kind="parent",
            origin_id=source_run_id,
        )
    finally:
        # asyncio.run closes the loop this ran on, and _run_queue caches one Queue
        # per loop. Without this the Queue's Redis connection is dropped unclosed,
        # once per handoff.
        await close_run_queue()


# What a confirmed finding is worth carrying into the backward run's brief. The
# handoff's markdown is the whole rendered case file, and renderCaseFile inlines
# every linked record's payload as pretty-printed JSON -- unbounded by anything on
# either side. It goes into trigger_context as jsonb and verbatim into the run's
# target context, so with no ceiling one escalation's evidence trail can be the
# whole of what the lead reads on turn 0. The head is the part that carries the
# claim and its verdict; the trail below it is what the run is about to re-derive
# for itself anyway.
_RCA_FINDING_CHARS = 8000


def _rca_finding(handoff: TerminalHandoff) -> str:
    finding = handoff.markdown.strip() or handoff.title
    if len(finding) <= _RCA_FINDING_CHARS:
        return finding
    # No id named: handoff.case_id is the agent's own, not the Vigil case anyone
    # could open. The IR case this run reports onto holds the file in full.
    return (
        f"{finding[:_RCA_FINDING_CHARS].rstrip()}\n\n"
        f"[truncated here: {len(finding) - _RCA_FINDING_CHARS} more characters of the "
        "case file, which the IR case this run reports onto carries in full]"
    )


def _rca_context(handoff: TerminalHandoff) -> str:
    finding = _rca_finding(handoff)
    return (
        "This run follows a CONFIRMED compromise handed to incident response. The "
        "confirmed finding:\n\n"
        f"{finding}\n\n"
        "The run traces backward from it to where it began."
    )


# Whether the case already carries this activity for this handoff. A handoff arrives
# pushed and again on the terminal, and on a hunt's own case there is no new case
# whose existence says it was already filed.
def _filed(
    case_id: str, activity_type: str, run_id: str, handoff: TerminalHandoff
) -> bool:
    from core.storage.database_data_service import DatabaseDataService

    case = DatabaseDataService().get_case(case_id) or {}
    return any(
        (a.get("details") or {}).get("handoff_id") == handoff.case_id
        and (a.get("details") or {}).get("run_id") == run_id
        for a in case.get("activities") or []
        if a.get("activity_type") == activity_type
    )


# Once per handoff.
# False when it could not be written, for a delivery to try again.
def _record_handoff(
    case_id: str, run_id: str, handoff: TerminalHandoff, write: Optional[str] = None
) -> bool:
    try:
        if not _filed(case_id, "agent_run_handoff", run_id, handoff):
            _add_activity(
                case_id,
                "agent_run_handoff",
                f"Handed off to incident response: {handoff.title}",
                {"run_id": run_id, "handoff_id": handoff.case_id},
                write=write,
            )
        # A handoff to incident response is a confirmed attack (#7019). Each
        # handoff is its own evidence; one already told sends nothing.
        case_alarm.confirm(
            case_id,
            run_id,
            conclusion=case_alarm.HANDED_OFF,
            evidence=[_triggered_by(run_id, handoff)],
            key=_triggered_by(run_id, handoff),
        )
        return True
    except Exception:  # noqa: BLE001 — the handoff is filed either way
        logger.exception("could not record the handoff of %s on %s", run_id, case_id)
        return False


# What the case says when a handoff's root-cause run was not started. Only
# telemetry_search needs an integration, so the words name a SIEM rather than a
# capability id. The retry is the start path every run has: the Run dialog on
# Workflows, with this case's id.
ROOT_CAUSE_NOT_STARTED = (
    "Root cause was not started: it needs a SIEM to search, and none is connected. "
    "Connect one, then run Root cause analysis on this case from Workflows."
)
# The reasons in place of the unbound capabilities. A person closed the case:
CASE_CLOSED = "case_closed"
ROOT_CAUSE_NOT_STARTED_CLOSED = (
    "Root cause was not started: a person closed this case before the hunt's "
    "handoff arrived. Reopen the case, then run Root cause analysis on it from "
    "Workflows."
)
# A SIEM is connected, but not one root cause can read (#7315):
SOURCE_UNREADABLE = "source_unreadable"
ROOT_CAUSE_NOT_STARTED_UNREADABLE = (
    "Root cause was not started: it can't read {sources} yet. Root cause reads "
    "only {reads} so far. Once a supported SIEM is connected, run Root cause "
    "analysis on this case from Workflows."
)
# Another look of the same hunt already has an RCA on the same attack (#7612):
JOINED_RCA = "joined_rca"
ROOT_CAUSE_JOINED = (
    "Root cause was not started for this handoff: look {look}'s root cause analysis "
    "(run {rca}) already traces the same attack, through {keys}."
)
# Root cause analysis is turned off on Workflows:
WORKFLOW_DISABLED = "workflow_disabled"
ROOT_CAUSE_NOT_STARTED_DISABLED = (
    "Root cause was not started: Root cause analysis is turned off under "
    "Workflows. Turn it on there, then run it on this case."
)


def _not_started_text(why: Dict[str, Any]) -> str:
    reason = why.get("reason")
    if reason == CASE_CLOSED:
        return ROOT_CAUSE_NOT_STARTED_CLOSED
    if reason == WORKFLOW_DISABLED:
        return ROOT_CAUSE_NOT_STARTED_DISABLED
    if reason == JOINED_RCA:
        return ROOT_CAUSE_JOINED.format(
            look=why.get("joined_look") or "?",
            rca=why["rca_run_id"],
            keys=_joined(why["shared_keys"]),
        )
    if reason == SOURCE_UNREADABLE:
        return ROOT_CAUSE_NOT_STARTED_UNREADABLE.format(
            sources=_joined(why["sources"]), reads=_joined(why["reads"])
        )
    return ROOT_CAUSE_NOT_STARTED


def _joined(names: List[str]) -> str:
    return names[0] if len(names) < 2 else f"{', '.join(names[:-1])} or {names[-1]}"


# Once per handoff, like the handoff itself: the terminal re-carries it, finds no
# root-cause run (none was started) and asks again.
def _record_root_cause_not_started(
    case_id: Optional[str], run_id: str, handoff: TerminalHandoff, why: Dict[str, Any]
) -> None:
    from core.storage.service import OPEN

    # ``why``: {"unbound": the capabilities this deployment lacks}, or a "reason"
    # with what it names. Carried into the entry's details as is.
    if not case_id:
        logger.warning(
            "root-cause run for handoff %s of %s not started (%s), and there is no "
            "case to say so on",
            handoff.case_id,
            run_id,
            why,
        )
        return
    try:
        if _filed(case_id, "agent_run_root_cause_not_started", run_id, handoff):
            return
        _add_activity(
            case_id,
            "agent_run_root_cause_not_started",
            _not_started_text(why),
            {"run_id": run_id, "handoff_id": handoff.case_id, **why},
            # Vigil's note about ending the work: never sealed (#6967).
            write=OPEN,
        )
    except Exception:  # noqa: BLE001 — the handoff is filed either way
        logger.exception(
            "could not record on %s why %s's root cause was not started",
            case_id,
            run_id,
        )


# What the analyst reads under a checkpoint's question. Never the class name or a
# threshold: those are config, not an explanation.
_CHECKPOINT_REASONS = {
    "hypothesis_approval": "Vigil wants your go-ahead on the explanations it will test.",
    "verdict_review": "Vigil wants your review before the hunt settles on a verdict.",
    "scope_extension": "Vigil wants your go-ahead to look beyond the scope you set.",
    "budget_anomaly": "Vigil's hunt lead is asking a person to look at this run.",
}


# A run parked on a checkpoint, as a question in the approvals inbox. Only the
# compose path raised these before, so a hunt parked where nobody could see it.
@router.post("/{run_id}/checkpoints", status_code=204)
def record_checkpoint(
    run_id: str,
    raised: CheckpointRaised,
    authorization: Optional[str] = Header(default=None),
    x_vigil_run_principal: Optional[str] = Header(
        default=None, alias="X-Vigil-Run-Principal"
    ),
    approvals: ApprovalService = Depends(provide_approvals),
) -> None:
    authorise_run(
        "run checkpoint", run_id, x_vigil_run_principal, authorization=authorization
    )

    # A tool call's question carries its arguments, which the card shows whole from
    # the parameters, so the title only names the tool rather than cutting them.
    tool = (raised.context or {}).get("tool")
    tool = tool if isinstance(tool, str) else ""
    # Idempotent per checkpoint inside raise_for_checkpoint, because a parked run
    # is announced on every sweep and would otherwise queue the question each time.
    raise_for_checkpoint(
        run_id=run_id,
        checkpoint_id=raised.checkpoint_id,
        title=(
            f"Approve {tool}"
            if tool
            else raised.question[:120] or raised.checkpoint_class
        ),
        description=raised.question,
        reason=_CHECKPOINT_REASONS.get(
            raised.checkpoint_class, "The run is waiting on your answer."
        ),
        parameters={
            "checkpoint_class": raised.checkpoint_class,
            "run_kind": raised.run_kind,
            **(raised.context or {}),
        },
        approvals=approvals,
    )


# The approvals table is the inbox. An analyst answers there, the agent layer
# reads the answer here, and that layer alone writes it onto the ledger.
@router.get("/{run_id}/decisions", response_model=Decisions)
def list_decisions(
    run_id: str,
    authorization: Optional[str] = Header(default=None),
    x_vigil_run_principal: Optional[str] = Header(
        default=None, alias="X-Vigil-Run-Principal"
    ),
    approvals: ApprovalService = Depends(provide_approvals),
) -> Decisions:
    from core.response.approval_service import ActionStatus
    from core.workflows.run_cancel import STOPPED_PREFIX

    authorise_run(
        "run decisions", run_id, x_vigil_run_principal, authorization=authorization
    )

    decided: List[Decision] = []
    for status, answer in (
        (ActionStatus.APPROVED, "approve"),
        (ActionStatus.REJECTED, "reject"),
    ):
        for action in approvals.list_actions(status=status, workflow_run_id=run_id):
            checkpoint = (action.parameters or {}).get("checkpoint_id")
            if not checkpoint:
                continue
            # A question a stop withdrew was never answered.
            if action.approved_by == "system" and (
                action.rejection_reason or ""
            ).startswith(STOPPED_PREFIX):
                continue
            decided.append(
                Decision(
                    checkpoint_id=str(checkpoint),
                    actor=action.approved_by or "analyst",
                    answer=answer,
                    text=action.rejection_reason or "",
                    resolved_at=action.approved_at or _iso_utc(utcnow()),
                )
            )
    return Decisions(decisions=decided)


# Named by the checkpoint the agent layer raised, so the decision travels back
# addressed to the step that is waiting and to no other.
def _raise_approval(
    run_id: str, update: PhaseUpdate, approvals: ApprovalService
) -> None:
    question = update.question or f"Approve {update.name}"
    # The title is the row's one line. A call's arguments go in the description,
    # where they can wrap, rather than stretching the line with the payload.
    title = f"Approve {update.tool}" if update.tool else question
    parameters: Dict[str, Any] = {"phase_id": update.phase_id, "agent_id": update.agent}
    if update.tool:
        parameters["tool"] = update.tool
    if update.args is not None:
        parameters["args"] = update.args
    reason = (
        "The call changes the estate and waits for approval"
        if update.tool
        else "The playbook marks this phase approval_required"
    )
    raise_for_checkpoint(
        run_id=run_id,
        checkpoint_id=str(update.checkpoint_id),
        title=title[:120],
        description=question,
        reason=reason,
        parameters=parameters,
        phase_id=update.phase_id,
        approvals=approvals,
    )
