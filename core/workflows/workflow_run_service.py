from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional

from sqlalchemy import exists, func, select
from sqlalchemy.exc import SQLAlchemyError

from core.storage.config_service import write_config_audit
from core.storage.connection import get_db_manager
from core.storage.models import Case, WorkflowRun, WorkflowRunPhase
from core.storage.schemas import WorkflowRunPhaseSchema, WorkflowRunSchema
from core.telemetry import get_meter
from core.time import utcnow
from core.workflows.redecision_hold import MARK
from core.workflows.run_rating import RATED_STATUS
from core.workflows.run_status import (
    DURATION_MS_MAX,
    FINISHED_RUN_STATUSES,
    LIVE_RUN_STATUSES,
    StatusWrite,
    write_run_status,
)

logger = logging.getLogger(__name__)

# Same ceiling as GET /workflows/{workflow_id}/runs.
LIST_RUNS_MAX = 200

_runs_finished: Any = None


def _runs_finished_counter() -> Any:
    """Created on first use: ``get_meter`` before ``init_telemetry`` is a
    permanent no-op, and this module is imported at API boot."""
    global _runs_finished
    if _runs_finished is None:
        _runs_finished = get_meter("vigil.workflows.runs").create_counter(
            "vigil.runs.finished",
            description="Workflow runs reaching a terminal status, by run_kind",
            unit="1",
        )
    return _runs_finished


def generate_run_id() -> str:
    """Return a new run_id shaped ``wfr-YYYYMMDD-<uuid8>``."""
    return f"wfr-{utcnow().strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}"


def _as_naive_utc(value: datetime) -> datetime:
    """Match workflow_runs columns, which store naive UTC."""
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _clamp_reason(text: str, limit: int = 5_000) -> str:
    """``text`` within ``limit``, cut on a sentence or line end (else a space)
    and marked with what was dropped; the whole report is in result_summary."""
    if len(text) <= limit:
        return text
    marker = "\n\n... [truncated {} chars; full report in result_summary]"
    # The omitted count never has more digits than the full length.
    head = text[: limit - len(marker.format(len(text)))]
    cut = max(head.rfind(p) + 1 for p in (". ", "! ", "? ", "\n"))
    if cut < len(head) // 2:  # no sentence end late enough; take a word end
        cut = max(cut, head.rfind(" "), head.rfind("\t"))
    if cut <= 0:
        cut = len(head)
    head = head[:cut].rstrip()
    return head + marker.format(len(text) - len(head))


def _unreadable():
    """A run on a case the caller can't read (#4359). A run's case is
    ``trigger_context.case_id``; the read rule is the case's own. A run whose
    case was deleted is hidden too, since its readers went with it; only a
    reader of every case still sees it.

    A try files to no case but carries its source's text: it is hidden when its
    ``source_case_id`` is unreadable or gone, or its ``source_finding_id`` sits
    on a case the caller can't read. A try recorded before its source was kept
    has nothing to check against, so it is hidden from all but that reader."""
    from sqlalchemy import false

    from core.auth.permissions import case_read_clause, current_case_reader
    from core.storage.models import case_findings

    reader = current_case_reader()
    if reader.builtin:
        return false()
    ctx = WorkflowRun.trigger_context

    def unreadable_case(key: str):
        case_id = ctx[key].astext
        return (func.coalesce(case_id, "") != "") & ~exists().where(
            Case.case_id == case_id, case_read_clause(reader)
        )

    finding_id = ctx["source_finding_id"].astext
    finding_hidden = (func.coalesce(finding_id, "") != "") & exists().where(
        case_findings.c.finding_id == finding_id,
        Case.case_id == case_findings.c.case_id,
        ~case_read_clause(reader),
    )
    unsourced_try = (
        ctx["try"].astext.is_not_distinct_from("true")
        & (func.coalesce(ctx["source_case_id"].astext, "") == "")
        & (func.coalesce(finding_id, "") == "")
    )
    return (
        unreadable_case("case_id")
        | unreadable_case("source_case_id")
        | finding_hidden
        | unsourced_try
    )


def run_hidden(session, run_id: str) -> bool:
    """Whether ``run_id`` is a run on a case the caller can't read."""
    return bool(
        session.execute(
            select(exists().where(WorkflowRun.run_id == run_id, _unreadable()))
        ).scalar()
    )


def run_unreadable(run_id: str) -> bool:
    """``run_hidden`` in its own session, for a caller holding none. A run id
    read by a tool or forwarded to agent-serve, which keys reads by run id
    alone, is checked here first."""
    with get_db_manager().session_scope() as session:
        return run_hidden(session, run_id)


def _with_practice(trigger_context: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The context with ``practice`` set by this run's start alone: true when demo
    mode is on (core.ingestion.sample_alerts), since demo cases are not rows; a
    caller's own value is dropped. Runs on stored sample cases are not stamped:
    whether those are practice is read live from their findings."""
    from core.storage.database_data_service import get_database_data_service

    context = {k: v for k, v in (trigger_context or {}).items() if k != "practice"}
    if get_database_data_service().is_demo_mode():
        context["practice"] = True
    return context


class WorkflowRunService:
    """Persist and query workflow execution history."""

    def begin_run(
        self,
        *,
        workflow_id: str,
        workflow_name: str,
        workflow_source: str = "file",
        workflow_version: Optional[int] = None,
        trigger_context: Optional[Dict[str, Any]] = None,
        triggered_by: Optional[str] = None,
        triggered_by_principal_id: Optional[str] = None,
        run_id: Optional[str] = None,
        sign_in_id: Optional[str] = None,
    ) -> Optional[str]:
        """Create a ``workflow_runs`` row with ``status='running'``.

        Returns the new ``run_id`` on success, ``None`` if the DB
        write fails (the workflow still executes — run history is
        best-effort so a DB outage can't block operations).

        A caller may supply ``run_id`` when the run is already
        identified elsewhere, so one run carries one id everywhere.
        """
        run_id = run_id or generate_run_id()
        trigger_context = _with_practice(trigger_context)
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                row = WorkflowRun(
                    run_id=run_id,
                    workflow_id=workflow_id,
                    workflow_version=workflow_version,
                    workflow_source=workflow_source,
                    workflow_name=workflow_name,
                    status="running",
                    triggered_by=triggered_by,
                    triggered_by_principal_id=triggered_by_principal_id,
                    trigger_context=trigger_context or {},
                    sign_in_id=sign_in_id,
                    started_at=utcnow(),
                )
                session.add(row)
                session.flush()
            logger.info("Workflow run started: %s (workflow=%s)", run_id, workflow_id)
            return run_id
        except SQLAlchemyError as e:
            logger.error("Could not persist workflow run start: %s", e)
            return None

    def set_step_score(self, run_id: str, step_score: Mapping[str, Any]) -> bool:
        """Store a dismissal's step score (#5275) once: a re-sent terminal keeps the first."""
        db = get_db_manager()
        with db.session_scope() as session:
            # Locked, so two terminals arriving together store one score.
            row = session.get(WorkflowRun, run_id, with_for_update=True)
            if row is None or row.step_score is not None:
                return False
            row.step_score = dict(step_score)
        return True

    def update_held_score(self, run_id: str, changes: Mapping[str, Any]) -> bool:
        """Change a waiting close's stored score (#7149): mark its review queued, or
        end it with another ``check``. False when the score is no longer held."""
        db = get_db_manager()
        with db.session_scope() as session:
            row = session.get(WorkflowRun, run_id, with_for_update=True)
            score = row.step_score if row is not None else None
            if not isinstance(score, dict) or score.get("check") != "held":
                return False
            row.step_score = {**score, **changes}
        return True

    def close_held_score(self, run_id: str, bar: Any) -> bool:
        """Move a held score to closed, with the bar the close passed (#6153), at
        most once: a replayed or racing receipt finds it closed and does nothing."""
        db = get_db_manager()
        with db.session_scope() as session:
            row = session.get(WorkflowRun, run_id, with_for_update=True)
            score = row.step_score if row is not None else None
            if not isinstance(score, dict) or score.get("check") != "held":
                return False
            kept = {k: v for k, v in score.items() if k not in ("reason", "awaiting")}
            row.step_score = {**kept, "check": "closed", "bar": bar}
        return True

    def set_status(
        self,
        run_id: str,
        status: str,
        *,
        reason: Optional[str] = None,
        cost_usd: Optional[float] = None,
    ) -> bool:
        """Update ``workflow_runs.status`` without finalizing the run. Used by
        the phase loop to flip running→paused when a phase blocks on approval
        (#128), and by the agent layer for a hunt that parks or resumes.

        ``reason`` and ``cost_usd`` are written only when given; an empty
        ``reason`` clears it. A run already finished stays finished: a late
        write from a worker that was mid-iteration is refused by the owner
        (``run_status``) and must not reopen it.
        """
        if status not in LIVE_RUN_STATUSES:
            logger.error("set_status: invalid non-terminal status %r", status)
            return False

        def apply(row: WorkflowRun, was: str) -> None:
            if reason is not None:
                row.reason = reason[:5_000] or None
            if cost_usd is not None:
                row.total_cost_usd = cost_usd

        return write_run_status(run_id, status, apply).landed

    def set_case(self, run_id: str, case_id: str) -> bool:
        """File a run under the case it opened, so the case lists it.

        Only a run with no case of its own is filed: a run started on a case
        stays on that case. The rest of its trigger is kept as recorded.
        """
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                # Locked: a held challenge writes the same column (#7170).
                row = session.get(WorkflowRun, run_id, with_for_update=True)
                if row is None or (row.trigger_context or {}).get("case_id"):
                    return False
                # A new dict, so the JSONB column is written rather than mutated in place.
                row.trigger_context = {
                    **(row.trigger_context or {}),
                    "case_id": case_id,
                }
            return True
        except SQLAlchemyError as e:
            logger.error("Could not file run %s under case %s: %s", run_id, case_id, e)
            return False

    def mark_first_look(self, run_id: str) -> bool:
        """Make a plain hunt look 1 of its own group (#7611), before look 2 starts.

        ``looks_of`` on its own context freezes its memory reads at its start from
        here on. A run already in a group is left as it is."""
        from core.workflows.redecision_hold import LOOKS_OF

        try:
            db = get_db_manager()
            with db.session_scope() as session:
                row = session.get(WorkflowRun, run_id, with_for_update=True)
                if row is None or (row.trigger_context or {}).get(LOOKS_OF):
                    return False
                row.trigger_context = {
                    **(row.trigger_context or {}),
                    LOOKS_OF: run_id,
                    "look": 1,
                }
            return True
        except SQLAlchemyError as e:
            logger.error("Could not mark run %s as look 1: %s", run_id, e)
            return False

    def set_progress(self, run_id: str, *, iteration: int, max_cost_usd: float) -> bool:
        """Record how far a hunt has got, for the case list.

        Overwrites: the agent layer reports after every iteration, so the last
        write stands. A run already finished is left alone, as in ``set_status``.
        """
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                row = session.get(WorkflowRun, run_id)
                if row is None or row.status not in LIVE_RUN_STATUSES:
                    return False
                row.iteration_count = iteration
                row.max_cost_usd = max_cost_usd
            return True
        except SQLAlchemyError as e:
            logger.error("Could not set run progress %s: %s", run_id, e)
            return False

    def finalize_run(
        self,
        run_id: str,
        *,
        status: str,
        result_summary: Optional[str] = None,
        error: Optional[str] = None,
        cost_usd: Optional[float] = None,
        outcome: Optional[str] = None,
        reason: Optional[str] = None,
        stop_cause: Optional[str] = None,
        ending: Optional[Mapping[str, Any]] = None,
        finished_at: Optional[datetime] = None,
        facts: Optional[Mapping[str, Any]] = None,
    ) -> StatusWrite:
        """Mark a run terminal. ``status`` must be one of the check-
        constrained values: completed | failed | cancelled.

        The write goes through the status owner (``run_status``): a run already
        finished is not moved to another ending, and the result says so
        (``refused`` with ``already_finished``). The same ending again lands as a
        no-op that rewrites nothing. The result is truthy when it landed.

        ``outcome`` and ``reason`` are the agent layer's own terminal, written
        by the bridge. Callers that finalize a run themselves (a cancel, a
        queue that refused the job) omit them and they stay null.

        ``stop_cause`` always follows the latest terminal: a compose run told
        failed mid-retry can finish clean, and must not keep the old cause.

        ``ending`` is how the run ended (#6503): its disposition, the word it asked
        for, why it was held, who stopped it, each only when the terminal said it.
        Given nothing, the row keeps what it has, so a run finalized by its caller
        (a cancel, a queue refusal) does not wipe it.

        ``finished_at`` is the instant the agent sealed the report. Absent, the
        row is stamped when this write lands.

        ``facts`` is what the report stands on (``capped``, ``citation_count``,
        ``grounded``), from the bridge's terminal. When given, all three follow it,
        None included; a caller that finalizes the run itself leaves them as they are.
        """
        if status not in FINISHED_RUN_STATUSES:
            logger.error("finalize_run: invalid status %r", status)
            return StatusWrite("not_read")
        # The agent seals this with the report's Ended line. Arrival time
        # is the fallback, and it is a request later than that line.
        now = _as_naive_utc(finished_at) if finished_at is not None else utcnow()
        run_kind = "unknown"

        def apply(row: WorkflowRun, was: str) -> None:
            nonlocal run_kind
            # Only runs begun via the agent-runs or workflows start routes
            # carry it; anything else is labelled rather than dropped.
            run_kind = (row.trigger_context or {}).get("run_kind") or "unknown"
            # Truncate result_summary to avoid committing megabyte
            # prompt transcripts to the DB.
            if result_summary is not None:
                row.result_summary = result_summary[:50_000]
            if error is not None:
                row.error = str(error)[:5_000]
            if outcome is not None:
                row.outcome = str(outcome)[:80]
            if reason is not None:
                row.reason = _clamp_reason(str(reason))
            row.stop_cause = str(stop_cause)[:80] if stop_cause else None
            if ending:
                row.ending = dict(ending)
            if facts is not None:
                row.capped = facts.get("capped")
                row.citation_count = facts.get("citation_count")
                row.grounded = facts.get("grounded")
            if cost_usd is not None:
                row.total_cost_usd = cost_usd
            if outcome is not None:
                # The bridge's delivery of the run's terminal, the only writer of an
                # outcome: marked in the same write as the ending, so a delivery cut
                # short is found.
                row.delivery = "pending"

        write = write_run_status(
            run_id,
            status,
            apply,
            outcome=outcome,
            finished_at=now,
        )
        # After the commit, so a write that fails is not counted as an outcome; and
        # once per run, on the move from live (a repeat is not one).
        if write.landed and not write.repeat and write.was in LIVE_RUN_STATUSES:
            _runs_finished_counter().add(
                1, {"run_kind": str(run_kind), "status": status}
            )
            logger.info("Workflow run finalised: %s -> %s", run_id, status)
        return write

    def list_runs(
        self,
        *,
        workflow_id: Optional[str] = None,
        workflow_source: Optional[str] = None,
        status: Optional[str] = None,
        run_kind: Optional[str] = None,
        case_id: Optional[str] = None,
        started_at: Optional[datetime] = None,
        finished_at: Optional[datetime] = None,
        finished_after: Optional[datetime] = None,
        limit: int = 50,
        offset: int = 0,
        readable: bool = False,
        hidden: Optional[List[int]] = None,
    ) -> List[Dict[str, Any]]:
        """List runs, newest first. Does not include the (potentially
        large) ``result_summary`` field — use ``get_run`` for detail.

        ``readable`` leaves out runs on a case the caller can't read; pass a
        list as ``hidden`` and how many matched but were left out is appended.

        ``workflow_source`` filters by how the run was started (e.g. "agent"
        for runs enqueued through the agent-runs API). ``run_kind`` matches
        the ``run_kind`` key of ``trigger_context``, ``case_id`` its ``case_id``
        key. ``started_at`` is an
        inclusive lower bound on when the run started. ``finished_after`` /
        ``finished_at`` bound when it finished (inclusive).
        """
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                # Deleted rows are hidden here rather than dropped from the table:
                # the ledger behind a run is the only account of what an agent did.
                stmt = select(WorkflowRun).where(WorkflowRun.deleted_at.is_(None))
                # Re-decision runs stay out of every listing. A fetch by run id
                # still returns the ledger.
                stmt = stmt.where(
                    WorkflowRun.trigger_context[MARK].astext.is_distinct_from("true")
                )
                if workflow_id:
                    stmt = stmt.where(WorkflowRun.workflow_id == workflow_id)
                if workflow_source:
                    stmt = stmt.where(WorkflowRun.workflow_source == workflow_source)
                if status:
                    stmt = stmt.where(WorkflowRun.status == status)
                if run_kind:
                    stmt = stmt.where(
                        WorkflowRun.trigger_context["run_kind"].astext == run_kind
                    )
                if case_id:
                    stmt = stmt.where(
                        WorkflowRun.trigger_context["case_id"].astext == case_id
                    )
                if started_at is not None:
                    stmt = stmt.where(
                        WorkflowRun.started_at >= _as_naive_utc(started_at)
                    )
                if finished_after is not None:
                    stmt = stmt.where(
                        WorkflowRun.finished_at >= _as_naive_utc(finished_after)
                    )
                if finished_at is not None:
                    stmt = stmt.where(
                        WorkflowRun.finished_at <= _as_naive_utc(finished_at)
                    )
                if readable:
                    if hidden is not None:
                        left_out = stmt.where(_unreadable())
                        hidden.append(
                            session.execute(
                                select(func.count()).select_from(left_out.subquery())
                            ).scalar_one()
                        )
                    stmt = stmt.where(~_unreadable())
                stmt = (
                    stmt.order_by(WorkflowRun.started_at.desc())
                    .limit(limit)
                    .offset(offset)
                )
                rows = session.execute(stmt).scalars().all()
                return [WorkflowRunSchema.dump_summary(r) for r in rows]
        except SQLAlchemyError as e:
            logger.warning("Error listing workflow runs: %s", e)
            return []

    # Raises rather than swallowing, unlike the listings around it. Those serve
    # views, where an empty answer is a fair degraded one. A caller asking whether
    # a trigger has already produced a run needs "could not tell" to be a different
    # answer from "no" -- returning None on a failed query is the one that has it
    # act as though nothing had run.
    def find_run_by_trigger(self, triggered_by: str) -> Optional[Dict[str, Any]]:
        """The newest live run a ``triggered_by`` key produced, or None for none.

        Exact, rather than scanning the most recent runs of a workflow: the window
        such a scan would have to span is however long whatever fires the run takes
        to come back, which is not a number this side can pick.
        """
        db = get_db_manager()
        with db.session_scope() as session:
            stmt = (
                select(WorkflowRun)
                .where(
                    WorkflowRun.triggered_by == triggered_by,
                    WorkflowRun.deleted_at.is_(None),
                )
                .order_by(WorkflowRun.started_at.desc())
                .limit(1)
            )
            row = session.execute(stmt).scalars().first()
            return WorkflowRunSchema.dump_summary(row) if row else None

    def get_run(self, run_id: str, readable: bool = False) -> Optional[Dict[str, Any]]:
        """Get one run with the full ``result_summary`` attached. With
        ``readable``, a run on a case the caller can't read is None."""
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                stmt = select(WorkflowRun).where(WorkflowRun.run_id == run_id)
                if readable:
                    stmt = stmt.where(~_unreadable())
                row = session.execute(stmt).scalars().first()
                return WorkflowRunSchema.dump(row) if row else None
        except SQLAlchemyError as e:
            logger.warning("Error fetching workflow run %s: %s", run_id, e)
            return None

    def rated_statuses(self, run_ids: List[str]) -> Dict[str, str]:
        """``{run_id: status}`` as rates read it, so a console and a rate cannot disagree."""
        if not run_ids:
            return {}
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                rows = session.execute(
                    select(WorkflowRun.run_id, RATED_STATUS).where(
                        WorkflowRun.run_id.in_(run_ids)
                    )
                ).all()
                return {run_id: status for run_id, status in rows}
        except SQLAlchemyError as e:
            logger.warning("Error rating workflow runs: %s", e)
            return {}

    def delete_run(self, run_id: str, changed_by: Optional[str] = None) -> bool:
        """Hide ``run_id`` from the listings. False when there is no such live run.

        With ``changed_by``, the trail records who hid it, in the same transaction.
        A database or trail error raises, so a refused entry is never a "not found".
        """
        db = get_db_manager()
        with db.session_scope() as session:
            row = session.get(WorkflowRun, run_id)
            if row is None or row.deleted_at is not None:
                return False
            row.deleted_at = utcnow()
            if changed_by:
                write_config_audit(
                    session,
                    config_type="workflow_run",
                    config_key=run_id,
                    action="delete",
                    old_value={
                        "workflow_id": row.workflow_id,
                        "workflow_version": row.workflow_version,
                        "status": row.status,
                        "case_id": (row.trigger_context or {}).get("case_id"),
                    },
                    new_value={"deleted_at": row.deleted_at.isoformat()},
                    changed_by=changed_by,
                )
            return True

    def set_result_summary(self, run_id: str, summary: str) -> bool:
        """Re-render the stored account of a run that has already finished.

        Apart from ``finalize_run`` because the run is not ending again: its
        status, its cost and when it stopped all stand, and only the write-up
        is being replaced. Truncated on the same ceiling.
        """
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                row = session.get(WorkflowRun, run_id)
                if row is None:
                    return False
                row.result_summary = summary[:50_000]
                return True
        except SQLAlchemyError as e:
            logger.warning("Could not restate the summary of %s: %s", run_id, e)
            return False

    def mark_ending(self, run_id: str, key: str) -> None:
        """Add ``key: "true"`` to a finished run's ending, read at its delivery
        (#7022). Raises when it cannot be written, so the delivery stays pending."""
        with get_db_manager().session_scope() as session:
            row = session.get(WorkflowRun, run_id, with_for_update=True)
            if row is None or row.deleted_at is not None:
                return
            ending = dict(row.ending) if isinstance(row.ending, dict) else {}
            if ending.get(key) != "true":
                row.ending = {**ending, key: "true"}

    def set_delivered(self, run_id: str) -> bool:
        """Mark a run's ending delivered: its report, proposals and handoffs are
        filed. Only a row whose delivery is pending; one before the column stays null.
        """
        try:
            with get_db_manager().session_scope() as session:
                row = session.get(WorkflowRun, run_id)
                if row is None or row.delivery != "pending":
                    return False
                row.delivery = "done"
                return True
        except SQLAlchemyError as e:
            logger.warning("Could not mark the delivery of %s: %s", run_id, e)
            return False

    # ------------------------------------------------------------------
    # Phase-level helpers (#128)
    # ------------------------------------------------------------------

    def upsert_phase(
        self,
        run_id: str,
        phase_id: str,
        *,
        phase_order: int,
        agent_id: str,
        status: str,
        input_context: Optional[Dict[str, Any]] = None,
        output: Optional[Dict[str, Any]] = None,
        approval_state: Optional[str] = None,
        error: Optional[str] = None,
        started_at: Optional[datetime] = None,
        finished_at: Optional[datetime] = None,
    ) -> bool:
        """Insert or update a ``workflow_run_phases`` row.

        The phase loop in ``WorkflowsService.execute_workflow`` calls
        this at each state transition (pending → running → completed
        / failed / pending_approval). ``upsert`` semantics keep the
        call sites simple — they don't need to know whether a prior
        row exists on retry/resume.
        """
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                row = session.get(WorkflowRunPhase, (run_id, phase_id))
                if row is None:
                    row = WorkflowRunPhase(
                        run_id=run_id,
                        phase_id=phase_id,
                        phase_order=phase_order,
                        agent_id=agent_id,
                        status=status,
                        input_context=dict(input_context or {}),
                        output=dict(output or {}),
                        approval_state=approval_state,
                        error=error,
                        started_at=started_at,
                        finished_at=finished_at,
                    )
                    session.add(row)
                else:
                    row.phase_order = phase_order
                    row.agent_id = agent_id
                    row.status = status
                    if input_context is not None:
                        row.input_context = dict(input_context)
                    if output is not None:
                        row.output = dict(output)
                    if approval_state is not None:
                        row.approval_state = approval_state
                    if error is not None:
                        row.error = error
                    if started_at is not None:
                        row.started_at = started_at
                    if finished_at is not None:
                        row.finished_at = finished_at
                        if row.started_at:
                            ms = int(
                                (finished_at - row.started_at).total_seconds() * 1000
                            )
                            row.duration_ms = ms if ms <= DURATION_MS_MAX else None
            return True
        except SQLAlchemyError as e:
            logger.warning(
                "Could not upsert phase %s/%s: %s",
                run_id,
                phase_id,
                e,
            )
            return False

    def list_phases(self, run_id: str) -> List[Dict[str, Any]]:
        """Return all phase rows for a run, ordered by ``phase_order``."""
        try:
            db = get_db_manager()
            with db.session_scope() as session:
                stmt = (
                    select(WorkflowRunPhase)
                    .where(WorkflowRunPhase.run_id == run_id)
                    .order_by(WorkflowRunPhase.phase_order)
                )
                rows = session.execute(stmt).scalars().all()
                return WorkflowRunPhaseSchema.dump_many(rows)
        except SQLAlchemyError as e:
            logger.warning("Error listing phases for run %s: %s", run_id, e)
            return []
