"""Investigation, workflow, and agent ORM models."""

from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from core.shared_facts import INVESTIGATION_STATUS_PROPS
from core.storage.models.base import Base
from core.time import utcnow

# The senses of "live", kept together because they differ by one status and drift
# apart when they do not share a home; each is read from the declared properties in
# services/agent/contracts/facts.json. LIVE is the record the Case owns; IN_FLIGHT
# drops ``paused``, a run that goes nowhere until a person lets it; PARKED is the
# live statuses that wait on a person (``waiting_approval``, ``paused``); WORKING is
# the live statuses an agent is on, so neither parked nor waiting; STARTED drops
# ``assigned``, which has no run yet. Neither is the slot rule: only an ``executing``
# run holds an agent slot (RUNNING_INVESTIGATION_STATUSES in the orchestrator). A
# completed run no longer waits in review (#2324).
LIVE_INVESTIGATION_STATUSES = tuple(
    s for s, p in INVESTIGATION_STATUS_PROPS.items() if p["live"]
)
IN_FLIGHT_INVESTIGATION_STATUSES = tuple(
    s for s in LIVE_INVESTIGATION_STATUSES if s != "paused"
)
PARKED_INVESTIGATION_STATUSES = tuple(
    s for s, p in INVESTIGATION_STATUS_PROPS.items() if p["parked"]
)
WORKING_INVESTIGATION_STATUSES = tuple(
    s for s in LIVE_INVESTIGATION_STATUSES if s not in PARKED_INVESTIGATION_STATUSES
)
STARTED_INVESTIGATION_STATUSES = tuple(
    s for s in LIVE_INVESTIGATION_STATUSES if s != "assigned"
)
FINISHED_INVESTIGATION_STATUSES = tuple(
    s for s, p in INVESTIGATION_STATUS_PROPS.items() if not p["live"]
)
# An investigation that ended without a conclusion (a finished status that is not completed).
STOPPED_INVESTIGATION_STATUSES = tuple(
    s for s in FINISHED_INVESTIGATION_STATUSES if s != "completed"
)
# What a case's combined state may take from a run or an investigation.
LIVE_CASE_STATES = LIVE_INVESTIGATION_STATUSES


class Investigation(Base):
    """Tracks an autonomous investigation assignment managed by the orchestrator."""

    __tablename__ = "investigations"

    investigation_id: Mapped[str] = mapped_column(String(60), primary_key=True)
    case_id: Mapped[Optional[str]] = mapped_column(
        String(50), ForeignKey("cases.case_id", ondelete="SET NULL"), nullable=True
    )
    workflow_id: Mapped[str] = mapped_column(String(50), nullable=False)

    trigger_type: Mapped[str] = mapped_column(String(30), nullable=False)
    # Finding ids, not objects (#554). Both writers build a list of
    # ``findings.finding_id`` strings -- services/daemon/orchestrator.py:407
    # (``[f.get("finding_id") for f in findings ...]``) and :942
    # (``finding_ids[:10]``) -- and every reader treats the elements as those
    # strings: services/api/routers/orchestrator.py:484 tests them for set
    # membership against ``Finding.finding_id``, and orchestrator.py:1098 writes
    # ``trigger_ids[0]`` straight into ``AIDecisionLog.finding_id``, a
    # String(50) FK. The old ``List[dict]`` annotation matched no writer or
    # reader. Storage stays JSONB; promoting the column is deferred to #468.
    trigger_ids: Mapped[List[str]] = mapped_column(JSONB, nullable=False, default=list)

    # Claim writes assigned. queued died with the intake table (#909).
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="assigned")

    workdir: Mapped[str] = mapped_column(String(255), nullable=False)

    current_step: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_steps: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    iteration_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_iterations: Mapped[int] = mapped_column(Integer, nullable=False, default=50)

    input_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    max_cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=5.0)

    priority: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_activity_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )
    max_runtime_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=3600
    )

    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    proposed_actions: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    master_review_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    error_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    current_activity: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("idx_investigation_status", "status"),
        Index("idx_investigation_case_id", "case_id"),
        Index("idx_investigation_priority", "priority"),
        Index("idx_investigation_created_at", "created_at"),
        Index("idx_investigation_workflow_id", "workflow_id"),
    )


class IntakeTrigger(Base):
    """A trigger offered to the orchestrator. The row is the queue and its ledger."""

    __tablename__ = "intake_triggers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    state: Mapped[str] = mapped_column(String(20), nullable=False, default="queued")
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Pointer, not a snapshot: enrichment keeps moving on the finding row.
    finding_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    priority: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    payload: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    investigation_id: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
    # Set at Claim. No FK: a later case delete is a sibling, and an old row
    # pointing at a gone Case is history, not an error.
    case_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    # A cases.case_id as of #1002; overlap with a caseless run is not a merge.
    # Rows merged before it can hold an investigation_id, which is why the
    # column is still wide enough for one.
    merged_into: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    __table_args__ = (
        Index(
            "idx_intake_triggers_queued_created",
            "created_at",
            postgresql_where=text("state = 'queued'"),
        ),
        Index(
            "idx_intake_triggers_created_at",
            text("created_at DESC"),
        ),
        Index(
            "idx_intake_triggers_finding_id_id",
            "finding_id",
            text("id DESC"),
            postgresql_where=text("finding_id IS NOT NULL"),
        ),
        Index(
            "uq_intake_triggers_queued_finding",
            "finding_id",
            unique=True,
            postgresql_where=text("state = 'queued' AND finding_id IS NOT NULL"),
        ),
    )


class InvestigationLog(Base):
    """Append-only audit log for investigation agent actions."""

    __tablename__ = "investigation_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(
        String(60),
        # No cascade (#3309): deleting an investigation keeps its log rows.
        ForeignKey("investigations.investigation_id"),
        nullable=False,
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    event_type: Mapped[str] = mapped_column(String(30), nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, default={})
    tokens_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (
        Index("idx_inv_log_investigation_id", "investigation_id"),
        Index("idx_inv_log_timestamp", "timestamp"),
        Index("idx_inv_log_event_type", "event_type"),
    )


class CustomWorkflow(Base):
    """
    Custom Workflow Model - User-created multi-agent workflow definitions.

    File-based WORKFLOW.md definitions remain supported separately. This table
    holds workflows created in the console.
    """

    __tablename__ = "custom_workflows"

    workflow_id: Mapped[str] = mapped_column(String(100), primary_key=True)

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    use_case: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    trigger_examples: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    phases: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )

    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        server_default=text("now()"),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=text("now()"),
    )

    __table_args__ = (
        Index("idx_custom_workflows_active", "is_active"),
        Index("idx_custom_workflows_created_by", "created_by"),
        Index("idx_custom_workflows_name", "name"),
    )


class WorkflowRun(Base):
    """Per-invocation record of ``execute_workflow`` (#127).

    One row per `/api/workflows/{id}/execute` call, used for history +
    audit. The parent row always exists; `workflow_run_phases` rows are
    reserved for phase-by-phase execution (#128) and may be absent.
    """

    __tablename__ = "workflow_runs"

    run_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    workflow_id: Mapped[str] = mapped_column(Text, nullable=False)
    workflow_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    workflow_source: Mapped[str] = mapped_column(
        String(16), nullable=False, default="file", server_default="file"
    )
    workflow_name: Mapped[str] = mapped_column(Text, nullable=False)

    status: Mapped[str] = mapped_column(String(16), nullable=False)
    triggered_by: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    # Beside triggered_by. Null when the writer does not know the principal.
    triggered_by_principal_id: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True
    )
    trigger_context: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    duration_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    total_cost_usd: Mapped[float] = mapped_column(
        Numeric(10, 4), nullable=False, default=0, server_default="0"
    )
    result_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # The agent layer's own terminal, beside the three-value status. Null when
    # this side finalized the run (a cancel, a queue that refused the job).
    outcome: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Why the model path stopped the run, for the console's table to word. Null on a
    # run a model call did not stop, and on every run that ended before this column.
    stop_cause: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # How the run ended (#6503): its disposition as the terminal said it, and where
    # present the word it asked for, why the review held it, and who stopped it.
    # Every key is present only when known. Null on a run that said none of them.
    ending: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    # What the run's report stands on, from its terminal (#4962): whether the turn cap
    # ended it, the cited refs it holds, and its review's grounding. Null is unsaid,
    # never false: a run before these columns, or a plugin that does not cite or ground.
    capped: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    citation_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    grounded: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    # A dismissal's step score and what the close check did (#5275), written once.
    # Null on a run that dismissed nothing.
    step_score: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    # How far a hunt has got and the ceiling it runs under, as the agent layer last
    # reported them. Null for a run that never has (compose, or a hunt before its first
    # iteration lands), which the case list then reads from the trigger context.
    iteration_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    max_cost_usd: Mapped[Optional[float]] = mapped_column(Numeric(10, 4), nullable=True)
    # How far delivery of the ending got (#6304): 'pending' once the status is
    # written and the report, proposals and handoffs are still being filed, 'done'
    # once all are. Null is a row delivered before the column: never delivered again.
    delivery: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Set when an operator removes the run from History. The row and its ledger stay.
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # The sign-in the run started from (a handoff run inherits its source's), so a
    # compromise ending can find it. Null for schedule and alert runs and old rows.
    sign_in_id: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # A compose run's WMI steps, read from Defender's event data by the Caught pass
    # (#6452): the PsExec/WMI rule's block and audit rows, and per step whether the
    # read ran. Never Findings. Null on a run never searched.
    event_blocks: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    __table_args__ = (
        Index(
            "idx_workflow_runs_sign_in",
            "sign_in_id",
            postgresql_where=text("sign_in_id IS NOT NULL"),
        ),
        Index("idx_workflow_runs_workflow_id", "workflow_id", "started_at"),
        Index("idx_workflow_runs_started_at", "started_at"),
        # find_run_by_trigger reads this on every handoff a run hands over -- once
        # when the hunt journals it and again on the terminal that re-carries it --
        # to decide whether a root-cause run was already teed up. Without it that is
        # a sequential scan that grows with run history.
        Index("idx_workflow_runs_triggered_by", "triggered_by", "started_at"),
        # The case queue's run-only refs look a run up by its case (#3495).
        Index(
            "idx_workflow_runs_case_id",
            text("(trigger_context ->> 'case_id')"),
            postgresql_where=text("deleted_at IS NULL"),
        ),
    )


class WorkflowRunPhase(Base):
    """Per-phase record within a workflow run.

    Written by ``core.workflows.run_bridge_router.record_phase`` through
    ``WorkflowRunService.upsert_phase``. ``started_at`` is set when a phase
    first reports ``running`` and kept after that.
    """

    __tablename__ = "workflow_run_phases"

    run_id: Mapped[str] = mapped_column(
        String(80),
        ForeignKey("workflow_runs.run_id", ondelete="CASCADE"),
        primary_key=True,
    )
    phase_id: Mapped[str] = mapped_column(Text, primary_key=True)
    phase_order: Mapped[int] = mapped_column(Integer, nullable=False)
    agent_id: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)

    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    duration_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    input_context: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    output: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    approval_state: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    cost_usd: Mapped[float] = mapped_column(
        Numeric(10, 4), nullable=False, default=0, server_default="0"
    )
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    __table_args__ = (Index("idx_workflow_run_phases_run_id", "run_id", "phase_order"),)


class ApprovalAction(Base):
    """Pending human-in-the-loop approval (#128).

    Supersedes the JSON-file persistence that ApprovalService used to
    do. Workflow phase-level approvals link back to the paused run via
    ``workflow_run_id`` + ``workflow_phase_id``. Non-workflow approvals
    (daemon containment actions, etc.) leave those columns null.
    """

    __tablename__ = "approval_actions"

    action_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    action_type: Mapped[str] = mapped_column(String(40), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float] = mapped_column(
        Numeric(4, 3), nullable=False, default=0, server_default="0"
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    created_by: Mapped[str] = mapped_column(String(100), nullable=False)
    created_by_principal_id: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    requires_approval: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    # A stop holds an approved outside action until a person releases it.
    # The executor skips a held row. Default false: a new row is not held.
    held: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    approved_by: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    approved_by_principal_id: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    execution_result: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    rejection_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    parameters: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    workflow_run_id: Mapped[Optional[str]] = mapped_column(
        String(80),
        ForeignKey("workflow_runs.run_id", ondelete="SET NULL"),
        nullable=True,
    )
    workflow_phase_id: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Irreversible rows always need a human; default keeps isolate/block auto-approve.
    reversibility: Mapped[str] = mapped_column(
        String(16), nullable=False, default="reversible", server_default="reversible"
    )
    idempotency_key: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("idx_approval_actions_status_created", "status", "created_at"),
        Index("idx_approval_actions_workflow_run", "workflow_run_id"),
        # Unique among non-failed rows so a failed isolate can be retried (#827).
        Index(
            "uq_approval_actions_idempotency_key",
            "idempotency_key",
            unique=True,
            postgresql_where=text("idempotency_key IS NOT NULL AND status <> 'failed'"),
        ),
    )


class CustomAgent(Base):
    """An operator agent: a plugin manifest under a custom- id (#4023, #4024)."""

    __tablename__ = "custom_agents"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    # The operator manifest (plugin YAML) a run of this agent loads.
    manifest: Mapped[str] = mapped_column(Text, nullable=False)
    # Origin agent ID this row was forked from (a built-in id like "reporter").
    # Breadcrumb only: no FK, because built-ins live in code, not a table.
    forked_from: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_by: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=text("now()"),
    )
    # The current version's number in custom_agent_versions; null before the first save.
    version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    __table_args__ = (Index("idx_custom_agents_updated_at", "updated_at"),)


class CustomAgentVersion(Base):
    """Every saved file of a custom agent, by number (#5936). No foreign key to
    custom_agents: versions outlive a delete, and a re-save of the id keeps counting."""

    __tablename__ = "custom_agent_versions"

    agent_id: Mapped[str] = mapped_column(Text, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    manifest: Mapped[str] = mapped_column(Text, nullable=False)
    # The agent's updated_at for this save: the stale-save token names one version.
    saved_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    # A user id; empty for a version the upgrade could not attribute.
    saved_by: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # console, api or mcp; empty when not known.
    saved_via: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
