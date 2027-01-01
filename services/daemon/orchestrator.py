"""Master agent orchestrator for autonomous SOC operations.

The orchestrator runs three loops:
  1. Intake loop: picks up new findings/tasks and creates investigations
  2. Supervision loop: monitors running agents, reconciles finished ones
  3. Distil loop: turns finished hunts and closed cases into memory

It does NOT maintain a persistent Claude conversation.
All routine operations are pure Python logic.
"""

import asyncio
import copy
import json
import logging
import time
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

from sqlalchemy import func, or_, select

from core.agents import live_runs
from core.agents.builtins import ORCHESTRATOR_ACTOR
from core.agents.lost_reports import deliver_lost_reports
from core.agents.lost_runs import Cursor, end_lost_start_jobs
from core.agents.manager import CUSTOM_AGENT_ID_PREFIX
from core.auth import sign_ins
from core.cases import jira_readback, slack_thread
from core.cases.case_handoff import record_conclusion_response
from core.cases.case_sla_service import (
    attach_default_sla,
    case_title,
    open_case_holding,
)
from core.config import get_settings, is_integration_enabled
from core.daemon_config import OrchestratorConfig
from core.storage.case_insert import insert_case
from core.storage.intake_queue import SEVERITY_BANDS, intake_severity_band
from core.time import utcnow

try:
    from opentelemetry.trace import SpanKind

    from core.telemetry import get_meter, get_tracer, inject_traceparent

    _tracer = get_tracer("vigil.daemon.orchestrator")
    _orch_meter = get_meter("vigil.daemon.orchestrator")
    _inv_created = _orch_meter.create_counter(
        "soc_daemon_orchestrator_investigations_created_total",
        description="Total investigations created",
        unit="1",
    )
    _inv_completed = _orch_meter.create_counter(
        "soc_daemon_orchestrator_investigations_completed_total",
        description="Total investigations completed",
        unit="1",
    )
    _inv_failed = _orch_meter.create_counter(
        "soc_daemon_orchestrator_investigations_failed_total",
        description="Total investigations failed",
        unit="1",
    )
    _dedup_prevented = _orch_meter.create_counter(
        "soc_daemon_orchestrator_dedup_prevented_total",
        description="Total investigations deduplicated",
        unit="1",
    )
    _stuck_agents = _orch_meter.create_counter(
        "soc_daemon_orchestrator_stuck_agents_total",
        description="Stuck agents detected and killed",
        unit="1",
    )

    def _observe_intake_queue_depth(_options: Any):
        try:
            from opentelemetry.metrics import Observation

            return [Observation(_count_queued_intake_rows())]
        except Exception as e:
            logger.debug("intake queue depth observation failed: %s", e)
            return []

    _intake_queue_depth = _orch_meter.create_observable_gauge(
        "soc_daemon_orchestrator_intake_queue_depth",
        callbacks=[_observe_intake_queue_depth],
        description="Queued intake triggers waiting for admission",
        unit="1",
    )
except Exception:
    _tracer = None  # type: ignore[assignment]
    _inv_created = _inv_completed = _inv_failed = _dedup_prevented = _stuck_agents = (
        _intake_queue_depth
    ) = None  # type: ignore[assignment]
from core.agents import projections as _projections
from core.agents.operator_manifest import added_request, operator_request
from core.agents.projections import (
    THREAT_HUNT_WORKFLOW_ID,
    read_projection,
    run_id_for,
)
from core.agents.queue import (
    QUEUED_JOB_STATES,
    RUN_KINDS,
    build_start_job,
    enqueue_run,
    job_state,
    workers_running,
)
from core.findings.exclusions import cached_active_exclusions, matching_exclusions
from core.memory.entity_keys import finding_entity_keys, normalise_keys
from core.orchestrator_settings import STALE_THRESHOLD_FLOOR
from core.reporting.kev_hunts import TRIGGER as KEV_TRIGGER
from core.response.checkpoints import raise_for_checkpoint
from core.response.completion_notice import completion_notice
from core.storage.connection import get_db_manager
from core.storage.models import (
    FINISHED_INVESTIGATION_STATUSES,
    IN_FLIGHT_INVESTIGATION_STATUSES,
    LIVE_INVESTIGATION_STATUSES,
    PARKED_INVESTIGATION_STATUSES,
    STARTED_INVESTIGATION_STATUSES,
    WORKING_INVESTIGATION_STATUSES,
    IntakeTrigger,
    Investigation,
)
from core.storage.shared_ioc_repository import (
    STORM_TRIGGER,
    CaseMatch,
    Detection,
    SharedIOCRepository,
    detection_rank,
    earlier_storm_case,
    open_storm_case,
    reconcile_case_safely,
)
from core.threat_intel.mitre_lookup import (
    iter_techniques,
    resolve_technique,
    top_technique,
)
from core.workflows.decoy_readers import MAX_SUBJECTS
from core.workflows.enablement import is_enabled
from core.workflows.hypothesis_subjects import (
    kept_subjects,
    statements_of,
    subject_refusal,
)
from core.workflows.routing import (
    EMULATE_WORKFLOW,
    FALLBACK_WORKFLOW,
    SHADOW_WORKFLOW_ID,
)
from core.workflows.run_cancel import (
    EMERGENCY_STOP_MARK,
    EMERGENCY_STOP_REASON,
    NO_WORKER,
    RUNTIME_BACKSTOP,
    escalate_overdue,
    force_terminal,
)
from core.workflows.run_status import (
    FINISHED_RUN_STATUSES,
    StatusWrite,
    write_investigation_status,
)
from core.workflows.workflow_run_service import WorkflowRunService
from core.workflows.workflows_service import (
    AGENT_RUN_PREFIX,
    WorkflowsService,
    is_hunt_like,
)
from services.daemon.plan_generator import (
    _infer_title,
    generate_initial_context,
    generate_initial_state,
    linked_closed_section,
    select_workflow,
)
from services.daemon.workdir import WorkdirManager

logger = logging.getLogger(__name__)

# A completion with no projection in hand: it reads its own.
_UNREAD = object()


def _count_queued_intake_rows() -> int:
    with get_db_manager().session_scope() as session:
        return session.query(IntakeTrigger).filter_by(state="queued").count()


# The share of slots and of the hourly budget kept for alerts: rows of any other
# kind stop at cap - alert_slots(cap) running, and at this fraction of the budget
# while any slot is kept. A cap below 2 keeps none.
ALERT_SHARE_COST_FRACTION = 0.75


def alert_slots(cap: int) -> int:
    return max(1, cap // 4) if cap >= 2 else 0


# A queued request the daemon dropped because its Case closed after it was queued.
CASE_CLOSED_REASON = "case_closed"
NOT_RUN_ALERTS_NAMED = 10
_NOT_RUN_KINDS = {
    "case_review": "A review",
    "human_ask": "A request",
    "schedule": "A scheduled run",
}

# Seconds between looks for runs whose start job was lost: the look scans the runs table.
LOST_CHECK_EVERY = 60


# A hunt parked out of turns or budget, waiting on Keep going. A park on an
# approval checkpoint ("awaiting ...") is not: it is waiting_approval while the
# checkpoint is open and resumes on its own once answered.
def _parked_on_a_person(projection: Dict[str, Any]) -> bool:
    reason = projection.get("reason") or ""
    return projection.get("status") == "parked" and not reason.startswith("awaiting ")


# What a running run is doing, as its row shows it: the tool of its newest call
# (both views list calls oldest first), else its newest move; None when neither.
def _activity_of(projection: Dict[str, Any]) -> Optional[str]:
    for key, field in (("calls", "tool"), ("decisions", "action")):
        rows = projection.get(key) or []
        newest = rows[-1] if rows and isinstance(rows[-1], dict) else {}
        if newest.get(field):
            return str(newest[field])[:200]
    return None


def _count_investigations_in_flight() -> int:
    with get_db_manager().session_scope() as session:
        return (
            session.query(Investigation)
            .filter(Investigation.status.in_(IN_FLIGHT_INVESTIGATION_STATUSES))
            .count()
        )


# Rows actually running. An `assigned` row is stranded or transient, never
# enqueued and waiting, so it must not count against the slot it needs freed:
# counting it deadlocks pickup once `assigned` rows fill the cap (#1874). A parked
# row has released its lease and calls no model, so unanswered approvals do not
# stop new alerts being looked at. An answer resumes the run whatever this count
# says: a step a person approved does not queue behind unrelated alerts.
RUNNING_INVESTIGATION_STATUSES = ("executing",)
ASSIGNED_INVESTIGATION_STATUSES = ("assigned",)
# The reasons an operator's stop gives the runs it ends.
PURGE_STOP_REASON = "Investigations purged"
# What the supervision loop reconciles: every live row but one not yet claimed.
SUPERVISED_INVESTIGATION_STATUSES = tuple(
    s for s in LIVE_INVESTIGATION_STATUSES if s != "assigned"
)


def _count_investigations_running() -> int:
    with get_db_manager().session_scope() as session:
        return (
            session.query(Investigation)
            .filter(Investigation.status.in_(RUNNING_INVESTIGATION_STATUSES))
            .count()
        )


# Running investigations launched from intake rows that are not alerts.
def _count_non_alert_runs() -> int:
    with get_db_manager().session_scope() as session:
        return (
            session.query(IntakeTrigger)
            .join(
                Investigation,
                Investigation.investigation_id == IntakeTrigger.investigation_id,
            )
            .filter(
                IntakeTrigger.kind != "detection",
                Investigation.status.in_(RUNNING_INVESTIGATION_STATUSES),
            )
            .count()
        )


# A CaseMatch key prefix: the alert named a ticket Vigil exported, ``ticket:<issue key>``.
TICKET_TRIGGER = "ticket"
TICKET_REASON = "ticket_on_open_case"
MAX_CLOSED_LINKS = 5
MAX_OPEN_LINKS = (
    5  # counted apart, so a long closed history can't crowd out an open Case
)


# Whether a notice's case is restricted, for a forward no reader check
# can gate. Unreadable counts as restricted: a missed post beats a leaked one.
# An investigation's case is found through its row; a run with no investigation
# names the case itself.
def _on_restricted_case(inv_id: Optional[str], case_id: Optional[str] = None) -> bool:
    from core.auth.permissions import case_restricted
    from core.storage.models import Case

    try:
        with get_db_manager().session_scope() as session:
            if inv_id:
                inv = (
                    session.query(Investigation)
                    .filter_by(investigation_id=inv_id)
                    .first()
                )
                case = session.get(Case, inv.case_id) if inv and inv.case_id else None
            else:
                case = session.get(Case, case_id) if case_id else None
            return case_restricted(case)
    except Exception:  # noqa: BLE001
        logger.warning(
            "could not read the case of %s", inv_id or case_id, exc_info=True
        )
        return True


# What send_chat did, kept on a handoff (#7018): no chat is switched on, the
# case is restricted, every chat delivered, or one did not.
CHAT_OFF, CHAT_RESTRICTED = "off", "restricted"
CHAT_DELIVERED, CHAT_NOT_DELIVERED = "delivered", "not_delivered"


async def _end_slack_warning() -> None:
    """Slack case messages are switched off, so nothing would ever end a warning."""
    try:
        await asyncio.to_thread(slack_thread.forget, "slack")
    except Exception:  # noqa: BLE001
        logger.warning("Slack delivery warning not ended", exc_info=True)


async def send_chat(
    inv_id: Optional[str],
    title: str,
    message: str,
    *,
    case_id: Optional[str] = None,
    run_id: Optional[str] = None,
    with_title: bool = True,
) -> str:
    """Forward a notice to Slack and Teams through their MCP tools (#6224).

    Never raises. Returns one of the ``CHAT_*`` outcomes.
    """
    try:
        slack = get_settings().daemon_slack_enabled is True
        teams = is_integration_enabled("microsoft-teams")
        if not slack:
            await _end_slack_warning()  # only the daemon sees this switch
        if not (slack or teams):
            return CHAT_OFF
        # No reader check is possible on a channel: a restricted case's
        # notices stay on its readers' bell (#4357).
        if await asyncio.to_thread(_on_restricted_case, inv_id, case_id):
            return CHAT_RESTRICTED
        slack = slack and is_integration_enabled("slack")
        if not (slack or teams):
            return CHAT_OFF
        outcomes = await slack_thread.send(
            inv_id,
            title,
            message,
            slack=slack,
            teams=teams,
            case_id=case_id,
            run_id=run_id,
            with_title=with_title,
        )
        delivered = all(o == "delivered" for o in outcomes)
        return CHAT_DELIVERED if delivered else CHAT_NOT_DELIVERED
    except Exception as e:
        logger.warning(
            "Chat notification for %s failed: %s", inv_id or run_id or case_id, e
        )
        return CHAT_NOT_DELIVERED


# related_to: the type the case screen labels and an analyst's link defaults to.
def _link_cases(case_a: str, case_b: str, notes: str) -> None:
    from core.auth.permissions import builtin_reader
    from core.cases.case_records_service import link_cases
    from core.storage.connection import get_db_manager
    from core.storage.service import OPEN, in_database

    # Intake's own work: the built-in reader, which links restricted cases too,
    # on the Postgres cases whatever the demo toggle (#2236); nothing retries it.
    # A link to a new case reaches a closed one too (#6967).
    with builtin_reader(), get_db_manager().session_scope() as session:
        link_cases(
            in_database(session),
            case_a,
            case_b,
            relationship_type="related_to",
            created_by=ORCHESTRATOR_ACTOR,
            notes=notes,
            wait=True,
            write=OPEN,
            keep_removed=True,  # a person's removal holds against intake
        )


def lift_ai_enrichment(finding: Dict) -> Dict:
    """Copy ``ai_enrichment`` keys onto the top level ``select_workflow`` reads."""
    nested = finding.get("ai_enrichment")
    if not isinstance(nested, dict) or not nested:
        return finding
    from core.storage.service import DAEMON_ENRICHMENT_KEYS

    lifted = dict(finding)
    for key in DAEMON_ENRICHMENT_KEYS:
        if key in nested and lifted.get(key) is None:
            lifted[key] = nested[key]
    return lifted


_BAND_RANK = {name: i for i, name in enumerate(SEVERITY_BANDS)}


def _as_naive_utc(value: Any) -> Optional[datetime]:
    """Parse a dump-string or datetime into the naive UTC ``utcnow`` uses."""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is not None:
        dt = dt.replace(tzinfo=None)
    return dt


def intake_age_seconds(row: Dict, now: datetime) -> float:
    """Age of a queued row. Missing ``created_at`` reads as new, not oldest."""
    created = _as_naive_utc(row.get("created_at"))
    if created is None:
        return 0.0
    return (now - created).total_seconds()


def intake_raised_by(row: Dict) -> Optional[Dict[str, Any]]:
    """What raises a detection row ahead of older ones in its band, or None.

    A crown jewel the applied site declares over one of the finding's Entity
    Keys, else a crown jewel one of them is a declared dependency or
    administrator of (``relation``, #5839), else vStrike enrichment that says
    ``criticality: critical``. Schedule and ask rows, and a row with no finding
    loaded, are never raised.
    """
    finding = row.get("_finding")
    if row.get("kind") != "detection" or not isinstance(finding, dict):
        return None
    from core.memory.entity_keys import entity_context_candidates, entity_key
    from core.site import applied_site, jewel_relations, match

    keys = [
        entity_key(kind, value) for kind, value in entity_context_candidates(finding)
    ]
    site_row = applied_site()
    jewel = next(
        (m for m in match(keys, site_row) if m["kind"] == "crown_jewels"), None
    )
    if jewel is None:
        jewel = next(iter(jewel_relations(keys, site_row)), None)
    if jewel is not None:
        raised = {
            "source": "crown_jewel",
            "name": jewel.get("name"),
            "file": jewel.get("file"),
            "line": jewel.get("line"),
            "revision": jewel.get("revision"),
            "selector": jewel.get("selector"),
            "key": jewel.get("key"),
        }
        if jewel.get("relation"):
            raised["relation"] = jewel["relation"]
        return raised
    context = finding.get("entity_context")
    vstrike = context.get("vstrike") if isinstance(context, dict) else None
    if isinstance(vstrike, dict) and vstrike.get("criticality") == "critical":
        return {"source": "enrichment", "criticality": "critical"}
    return None


def intake_rank_inputs(
    row: Dict,
    *,
    now: datetime,
    ttl_seconds: int,
    promote_fraction: float,
) -> tuple[str, bool, float, Optional[Dict[str, Any]]]:
    """``(band, promoted, age_seconds, raised_by)``: what ``rank_intake_row`` sorts on.

    Detection rows read current finding severity from ``_finding``;
    ``schedule`` and ``human_ask`` read the row's ``priority``.
    """
    age = intake_age_seconds(row, now)
    remaining = ttl_seconds - age
    promoted = 0 < remaining <= ttl_seconds * promote_fraction
    finding = row.get("_finding")
    finding_severity = finding.get("severity") if isinstance(finding, dict) else None
    band = intake_severity_band(
        row.get("kind"),
        finding_severity=finding_severity,
        priority=row.get("priority"),
    )
    return band, promoted, age, intake_raised_by(row)


def rank_intake_row(
    row: Dict,
    *,
    now: datetime,
    ttl_seconds: int,
    promote_fraction: float,
) -> tuple:
    """Sort key: last-quarter TTL promotion, then severity band, then raised
    (crown jewel or critical enrichment), then oldest.

    Lower sorts first. Never ``ORDER BY`` the severity string: alphabetically
    ``low`` precedes ``medium``.
    """
    band, promoted, _, raised = intake_rank_inputs(
        row, now=now, ttl_seconds=ttl_seconds, promote_fraction=promote_fraction
    )
    created = _as_naive_utc(row.get("created_at"))
    return (
        0 if promoted else 1,
        _BAND_RANK[band],
        0 if raised else 1,
        created if created is not None else now,
    )


def _caller(investigation_id: str) -> tuple[Optional[str], Optional[str]]:
    """The person a Human Ask named, as ``(username, principal)``.

    Both are absent for a detection or a schedule. A read that fails is the
    same answer: the run still starts, and its tools record an agent.
    """
    from core.agents.attribution import intake_payload
    from core.storage.connection import get_db_manager

    try:
        with get_db_manager().session_scope() as session:
            payload = intake_payload(session, investigation_id)
    except Exception:  # noqa: BLE001 — unreadable is not a person
        logger.warning("could not read the caller for %s", investigation_id)
        return None, None
    if not isinstance(payload, dict):
        return None, None
    name = payload.get("started_by")
    token = payload.get("principal")
    username = name if isinstance(name, str) and name else None
    principal = token if isinstance(token, str) and token else None
    return username, principal


def _case_status(case_id: str) -> Optional[str]:
    from core.storage.models import Case

    with get_db_manager().session_scope() as session:
        return session.query(Case.status).filter(Case.case_id == case_id).scalar()


def _starter_row(investigation_id: str, case_id: Optional[str]) -> Optional[int]:
    """A queued copy of the Human Ask that started the investigation, for a run
    started again as that person (``_caller`` reads it once launched). None for
    a run no person started: it starts as Vigil's again."""
    from core.storage.intake_queue import insert_intake_trigger
    from core.storage.models import IntakeTrigger

    with get_db_manager().session_scope() as session:
        row = (
            session.query(IntakeTrigger)
            .filter(IntakeTrigger.investigation_id == investigation_id)
            .order_by(IntakeTrigger.id.desc())
            .first()
        )
        payload = row.payload if row is not None else None
        if not isinstance(payload, dict) or not payload.get("started_by"):
            return None
        # On the case it is started on, should anything else launch it first.
        return insert_intake_trigger(
            kind=row.kind,
            priority=row.priority,
            payload={**payload, "case_id": case_id},
            session=session,
        )


def caseless_run_of(investigation_id: str) -> Optional[Dict[str, Any]]:
    """How to queue a rerun of a run that opened no Case: the daily gaps run (a
    schedule intake, with its gap proposals) or a person's Emulate (a Human Ask on
    the MITRE analyst). ``kind`` is the intake kind. None for any other run, or when
    the row is gone.

    A restart of either queues it as one, so it opens no Case, and the rules a gaps
    run saves still attach to the gaps it was handed.
    """
    from core.storage.connection import get_db_manager
    from core.storage.models import IntakeTrigger

    with get_db_manager().session_scope() as session:
        row = (
            session.query(IntakeTrigger)
            .filter(
                IntakeTrigger.investigation_id == investigation_id,
                IntakeTrigger.kind.in_(("schedule", "human_ask")),
            )
            .order_by(IntakeTrigger.id.desc())
            .first()
        )
        kind = row.kind if row is not None else None
        payload = row.payload if row is not None else None
    if not isinstance(payload, dict) or not payload.get("no_case"):
        return None
    if kind == "human_ask":
        if payload.get("workflow_id") != EMULATE_WORKFLOW:
            return None
        return {"kind": kind, "no_case": True}
    return {
        "kind": kind,
        "no_case": True,
        "gap_proposal_ids": [
            i for i in payload.get("gap_proposal_ids") or () if isinstance(i, str) and i
        ],
    }


def _stamp_phases(context: Dict[str, Any], workflow_id: str, workflows) -> None:
    """The phase agents as the definition names them now, stored on the run."""
    from core.agents.attribution import phase_actors

    try:
        workflow = workflows.get_workflow(workflow_id)
    except Exception:  # noqa: BLE001 - a run with no snapshot uses its plugin
        return
    if workflow is None:
        return
    agents = phase_actors(workflow.phases)
    if agents:
        context["phase_agents"] = agents


def _principal_of(started_by: Optional[str], principal: Optional[str]) -> Optional[str]:
    """The principal beside triggered_by. A person when the token names one, else system.

    ``started_by`` is the text column. orchestrator is not an agent principal.
    """
    del started_by
    from core.agents.attribution import principal_of_token

    return principal_of_token(principal)


def _sid_of(principal: Optional[str]) -> Optional[str]:
    """The sign-in a Human Ask's stored token names. Absent for anything else."""
    from core.auth import tool_principal

    try:
        return tool_principal.read(principal).sid if principal else None
    except tool_principal.InvalidPrincipal:
        return None


def _start_principal(
    run_id: str,
    run_kind: str,
    started_by: Optional[str],
    principal: Optional[str],
    trigger_type: Optional[str],
) -> tuple[str, str, str, Optional[str]]:
    """Token, actor principal, origin kind, person principal. The agent does not sign."""
    from core.agents.attribution import plugin_actor
    from core.auth import tool_principal

    actor = plugin_actor(run_kind)
    person_id: Optional[str] = None
    username: Optional[str] = None
    sid: Optional[str] = None
    if principal:
        try:
            claims = tool_principal.read(principal)
        except tool_principal.InvalidPrincipal:
            logger.warning("stored principal for %s did not verify", run_id)
            claims = None
        if claims is not None:
            person_id = claims.person_id
            username = claims.username
            sid = claims.sid
    if username and not person_id:
        from core.agents.attribution import principal_id_for_username

        person_id = principal_id_for_username(username)
    if person_id or username:
        origin = "person"
    elif trigger_type in (
        "schedule",
        "scheduled",
        "scheduled_emulation",
        "rollout",
        KEV_TRIGGER,
        # A Test row with no person on it (#7382); a person's click is theirs above.
        "weakness_test",
    ):
        origin = "schedule"
    else:
        origin = "alert"
    token = tool_principal.mint(
        username,
        person_id=person_id,
        agent_id=actor,
        run_id=run_id,
        origin=origin,
        ttl=tool_principal.RUN_TTL,
        sid=sid,
    )
    return token, actor, origin, person_id


def _record_start(
    run_id: str,
    actor: str,
    origin: str,
    person_id: Optional[str],
    spec: Dict[str, Any],
) -> None:
    from core.agents.attribution import TrailWriteError, note_run_start

    origin_value = (person_id or "") if origin == "person" else origin
    try:
        note_run_start(
            run_id=run_id,
            actor=actor,
            origin_kind=origin,
            origin=origin_value,
            spec=spec,
        )
    except TrailWriteError:
        raise
    except Exception:  # noqa: BLE001 - a database without the trail keeps today's path
        logger.warning("run %s started without a trail entry", run_id)


def _note_gap_run(proposal_ids: List[str], run_id: str) -> None:
    """Record on the gaps run's proposals the run they were handed to."""
    from core.detections.engineering import proposals

    try:
        proposals.gap_run_started(proposal_ids, run_id)
    except Exception as exc:  # noqa: BLE001 -- the run starts without the record
        logger.warning("could not record run %s on its gap proposals: %s", run_id, exc)


def insert_not_offered(
    *,
    finding_id: str,
    priority: str,
    reason: str,
    payload: Optional[Dict[str, Any]] = None,
) -> bool:
    """Put the gate's no on the ledger. The row is never queued, so nothing drains it.

    An alert with a row already keeps it: Triage reads the latest row, and a person
    sending the alert to triage is a later word than this one. True when it wrote one.
    """
    from core.storage.connection import get_db_manager
    from core.storage.models import IntakeTrigger

    try:
        with get_db_manager().session_scope() as session:
            if session.query(IntakeTrigger.id).filter_by(finding_id=finding_id).first():
                return False
            session.add(
                IntakeTrigger(
                    kind="detection",
                    state="not_offered",
                    reason=reason,
                    finding_id=finding_id,
                    priority=priority,
                    payload=payload or {},
                    decided_at=utcnow(),
                )
            )
        return True
    except Exception as e:
        # The reason is a note on the alert; a miss costs the note, not the triage.
        logger.error("Failed to record why %s was not offered: %s", finding_id, e)
        return False


@dataclass(frozen=True)
class CaseSpec:
    """Case to mint in the launch transaction. ``case_id`` is assigned before plan files."""

    title: str
    finding_ids: List[str]
    priority: str
    case_id: Optional[str] = None
    # Who reads it, set when the case opens restricted; ``note`` joins its timeline.
    readers: Optional[List[str]] = None
    reader_teams: Optional[List[str]] = None
    note: Optional[str] = None
    # One activity entry it opens with, ``(type, description, details)``.
    activity: Optional[tuple] = None
    # The closed case whose exported ticket an alert named: the new case gets its own link to it.
    ticket: Optional[jira_readback.Holder] = None


# What the lead list's findings run under: their own trigger type per kind, so
# the shadow run and the related-case links, which key on "finding", skip them.
LEAD_TRIGGER = "insider_lead"
DECOY_TRIGGER = "decoy_lead"
CREDENTIAL_TRIGGER = "credential_lead"
LEAD_TRIGGERS = {
    "insider": LEAD_TRIGGER,
    "decoy": DECOY_TRIGGER,
    "credential": CREDENTIAL_TRIGGER,
}

# Why a finding on the lead list started no hunt (#5873), kept on its intake row.
NOT_ON = "threat hunting is off"
ON_OPEN_CASE = "already on an open Case"
NO_READER = "no reader left"
CHECK_FAILED = "check failed"
NO_KEY = "no usable key"
NO_DECOY_KEY = "no usable agent, account or source address"
NO_IDENTITY_KEY = "names no identity (account, ARN or email)"
NO_KEYS = {"decoy": NO_DECOY_KEY, "credential": NO_IDENTITY_KEY}
# The intake state a decoy test read is decided with (#6354): it starts nothing.
TEST_READ_STATE = "test_read"


@dataclass(frozen=True)
class Lead:
    """A finding the lead list says to hunt on: its kind and matched entry
    (``{kind, by, value}``), the keys it hunts (accounts, a decoy's subjects, or
    a credential's identities),
    what the hunt asks, who reads the case."""

    kind: str
    entry: Dict[str, str]
    keys: List[str]
    hypothesis: str
    subjects: Dict[str, List[str]]
    readers: List[str]
    reader_teams: List[str]
    why: str
    # The closed Case holding an earlier read of this read's planted bait (#7592).
    link_to: Optional[str] = None
    link_note: Optional[str] = None


# Readers that are subjects of one Case's decoy hunt; later ones are listed (#7592).
MAX_BAIT_SUBJECTS = MAX_SUBJECTS
BAIT_WAIT = "waiting for the hunt on the planted bait's case to start"


@dataclass(frozen=True)
class BaitRead:
    """The newest restricted decoy Case holding a read of a planted bait, and
    that read. ``known``: this read's readers already read it there."""

    bait: str
    case_id: str
    open: bool
    decoy: str
    readers: List[str]
    at: str
    known: bool


def _read_at(finding: Optional[Dict], fallback: str = "an unknown time") -> str:
    return str((finding or {}).get("timestamp") or fallback)


def _bait_note(bait: str, readers: List[str], at: str, entry: Dict, b: BaitRead) -> str:
    """What a bait join says: who had the value, when, and no more."""
    return (
        f"{', '.join(readers)} read the planted bait {bait} (decoy "
        f"{entry.get('decoy')}) at {at}; {', '.join(b.readers) or 'an earlier reader'} "
        f"read it (decoy {b.decoy}) at {b.at}, on {b.case_id}. Each of these readers "
        "had the value the site planted there. That does not make them one actor: "
        "a bait can be published, and anyone can then use it."
    )


def _bait_case(
    entry: Dict,
    keys: List[str],
    finding_id: Optional[str],
    exclude: Optional[str] = None,
) -> Optional[BaitRead]:
    """The newest restricted decoy Case holding a read of any decoy planted as
    this read's bait, skipping ``exclude``, a Case this finding was taken off and
    a Case a read naming one of ``keys`` was taken off. None without a bait.
    Raises on a failed read."""
    from core.auth.permissions import builtin_reader, case_restricted
    from core.decoys import bait_of, sharing_bait
    from core.storage.models import Case

    bait = bait_of(entry.get("decoy"))
    if not bait:
        return None
    names = set(sharing_bait(bait))
    removed = _removed_from(finding_id) if finding_id else set()
    removed |= _reader_removed_from(keys)
    with builtin_reader(), get_db_manager().session_scope() as session:
        cases = session.scalars(
            select(Case)
            .where(
                or_(
                    *(
                        Case.activities.contains(
                            [{"activity_type": "lead", "details": {"decoy": n}}]
                        )
                        for n in names
                    )
                )
            )
            .order_by(Case.created_at.desc())
        )
        for case in cases:
            if (
                case.case_id == exclude
                or case.case_id in removed
                or not case_restricted(case)
                or _case_lead_kind(case) != "decoy"
            ):
                continue
            leads = [
                a
                for a in case.activities or []
                if isinstance(a, dict)
                and a.get("activity_type") == "lead"
                and isinstance(a.get("details"), dict)
            ]
            mine = [a for a in leads if a["details"].get("decoy") in names]
            earlier = mine[-1]["details"]
            read = (
                _load_finding(earlier["finding_id"])
                if earlier.get("finding_id")
                else None
            )
            on_case = {k for a in leads for k in a["details"].get("readers") or []}
            return BaitRead(
                bait=bait,
                case_id=case.case_id,
                open=case.status != "closed",
                decoy=earlier.get("decoy") or "",
                readers=list(earlier.get("readers") or []),
                at=_read_at(read, mine[-1].get("timestamp") or "an unknown time"),
                known=set(keys) <= on_case,
            )
    return None


# A burst (#7593): past this many different readers of one decoy that is not
# planted in one clock hour, a later reader is listed on the newest of their
# Cases, up to BURST_LISTED reads; past that a read is only counted there.
BURST_READERS = 5
BURST_LISTED = 200
BURST_REASON = "decoy_burst"
BURST_ACTIVITY = "decoy_burst"


@dataclass(frozen=True)
class Burst:
    """The newest open Case of this hour's first readers of a decoy, and how
    many listed reads it holds for that decoy and hour."""

    case_id: str
    hour: str
    listed: int


def _reader(keys: List[str]) -> str:
    return ", ".join(sorted(keys))


def _burst_case(
    decoy: str, keys: List[str], finding_id: Optional[str]
) -> Optional[Burst]:
    """A burst Case for a read of ``decoy`` by ``keys``: the newest open
    restricted decoy Case among those whose ``lead`` entries opened for
    ``BURST_READERS`` different readers of it this clock hour, when ``keys``
    are none of them. None otherwise. Raises on a failed read."""
    from core.auth.permissions import builtin_reader, case_restricted
    from core.storage.models import Case

    now = utcnow()
    hour = now.strftime("%Y-%m-%dT%H")
    start = now.replace(minute=0, second=0, microsecond=0)
    removed = _removed_from(finding_id) if finding_id else set()
    openers: set = set()
    target: Optional[Any] = None
    with builtin_reader(), get_db_manager().session_scope() as session:
        cases = session.scalars(
            select(Case)
            .where(
                Case.created_at >= start - timedelta(minutes=5),
                Case.activities.contains(
                    [{"activity_type": "lead", "details": {"decoy": decoy}}]
                ),
            )
            .order_by(Case.created_at.desc())
        )
        for case in cases:
            if not case_restricted(case) or _case_lead_kind(case) != "decoy":
                continue
            opened = [
                a["details"]
                for a in case.activities or []
                if isinstance(a, dict)
                and a.get("activity_type") == "lead"
                and isinstance(a.get("details"), dict)
                and a["details"].get("decoy") == decoy
                and not a["details"].get("joined")
                and not a["details"].get("listed")
                and str(a.get("timestamp") or "").startswith(hour)
            ]
            if not opened:
                continue
            openers |= {_reader(d.get("readers") or []) for d in opened}
            if (
                target is None
                and case.status != "closed"
                and case.case_id not in removed
            ):
                target = case
        if len(openers) < BURST_READERS or _reader(keys) in openers or target is None:
            return None
        listed = sum(
            1
            for a in target.activities or []
            if isinstance(a, dict)
            and a.get("activity_type") == "lead"
            and (a.get("details") or {}).get("decoy") == decoy
            and (a.get("details") or {}).get("burst") == hour
        )
        return Burst(case_id=target.case_id, hour=hour, listed=listed)


def _clock(at: str) -> str:
    """``HH:MM:SS`` of an ISO time, else the time as given."""
    try:
        return datetime.fromisoformat(at.replace("Z", "+00:00")).strftime("%H:%M:%S")
    except ValueError:
        return at


def _burst_line(d: Dict) -> str:
    """What a Case says about the readers of a burst listed on it, the counts
    first (a record row shows two lines)."""
    n = len(d["readers"])
    readers = f"more than {n}" if d.get("more_readers") else str(n)
    hour = d["hour"].replace("T", " ")
    past = (
        f" Past {BURST_LISTED} listed reads, a read is counted here and not attached."
        if d["reads"] > BURST_LISTED
        else ""
    )
    return (
        f"Decoy burst on {d['decoy']}: {d['reads']} reads by {readers} different "
        f"readers listed here, not hunted, between {_clock(d['first'])} and "
        f"{_clock(d['last'])} UTC ({hour}:00 hour). The readers are grouped by decoy "
        f"and hour; no relation between them is shown. The hour's first "
        f"{BURST_READERS} readers each have a hunt.{past} A listed reader is not a "
        "subject; the agent on the hunt can make one a subject "
        "(make_listed_reader_subject)."
    )


def _note_burst(
    case_id: str, decoy: str, hour: str, keys: List[str], at: str, listed: bool
) -> None:
    """Count one burst read on the Case's ``decoy_burst`` entry for ``decoy``
    and ``hour``, kept in place under the case's lock. ``listed``: the read
    was attached, so its reader is known by name. Raises on failure."""
    from core.auth.permissions import builtin_reader
    from core.cases.agent_closure import activity_actor
    from core.storage.models import Case
    from core.storage.service import OPEN, case_for_write, in_database, write_case

    with builtin_reader(), get_db_manager().session_scope() as session:
        in_database(session)
        case = case_for_write(session, case_id, wait=True, write=OPEN)
        if not isinstance(case, Case):
            raise LookupError(f"case {case_id} is gone")
        acts = list(case.activities or [])
        i = next(
            (
                i
                for i, a in enumerate(acts)
                if isinstance(a, dict)
                and a.get("activity_type") == BURST_ACTIVITY
                and (a.get("details") or {}).get("decoy") == decoy
                and (a.get("details") or {}).get("hour") == hour
            ),
            None,
        )
        d = (
            {**acts[i]["details"], "readers": list(acts[i]["details"]["readers"])}
            if i is not None
            else {
                "decoy": decoy,
                "hour": hour,
                "reads": 0,
                "readers": [],
                "more_readers": False,
                "first": at,
                "last": at,
            }
        )
        d["reads"] += 1
        d["first"], d["last"] = min(d["first"], at), max(d["last"], at)
        if (reader := _reader(keys)) not in d["readers"]:
            if listed:
                d["readers"].append(reader)
            else:
                d["more_readers"] = True  # past the limit: no longer known by name
        entry = {
            "timestamp": utcnow().isoformat() + "Z",
            "activity_type": BURST_ACTIVITY,
            "description": _burst_line(d),
            "details": d,
            **activity_actor(ORCHESTRATOR_ACTOR, session),
        }
        if i is None:
            acts.append(entry)
        else:
            acts[i] = entry
        write_case(session, case, {"activities": acts})


def _lead_readers(kind: str = "insider") -> tuple[List[str], List[str]]:
    """The kind's readers and teams still there. No actor is re-checked: nobody acts.

    Empty when no live person (named, or on a listed team) could read the case.
    """
    from core.auth import principals
    from core.cases.case_readers import live_person
    from core.storage.models import Principal, Team, TeamMembership
    from core.workflows.insider_lead import configured_readers

    names, team_ids = configured_readers(kind)
    with get_db_manager().session_scope() as session:
        live = set(
            session.scalars(
                select(Principal.principal_id).where(
                    Principal.principal_id.in_(names),
                    Principal.deleted_at.is_(None),
                    Principal.kind.in_((principals.PERSON, principals.SERVICE_ACCOUNT)),
                )
            )
        )
        teams = set(
            session.scalars(
                select(Team.team_id).where(
                    Team.team_id.in_(team_ids),
                    Team.archived_at.is_(None),
                    Team.is_default.is_(False),
                )
            )
        )
        # The no_active_reader() test: a restricted case needs one live person.
        can_read = session.scalars(
            select(Principal.principal_id)
            .where(
                live_person(),
                or_(
                    Principal.principal_id.in_(names),
                    Principal.principal_id.in_(
                        select(TeamMembership.principal_id).where(
                            TeamMembership.team_id.in_(teams)
                        )
                    ),
                ),
            )
            .limit(1)
        ).first()
    if not can_read:
        return [], []
    return [n for n in names if n in live], [t for t in team_ids if t in teams]


def _matched(entry: Dict[str, str]) -> str:
    return f"{entry['by'].replace('_', ' ')} {entry['value']}"


def _lead_activity(
    entry: Dict[str, str],
    finding_id: Optional[str],
    joined: bool,
    readers: List[str],
    extra: Optional[Dict] = None,
) -> tuple[str, str, Dict]:
    """The ``lead`` Case activity entry: ``(type, description, details)``.
    ``readers`` are the keys the read was taken to be by (#7592); ``extra``
    may add ``listed`` and a bait ``note`` to the description."""
    verb = "Joined" if joined else "Opened"
    extra = dict(extra or {})
    note = extra.pop("note", None)
    return (
        "lead",
        f"{verb} as {'an' if entry['kind'] == 'insider' else 'a'} {entry['kind']} "
        f"lead: {_matched(entry)} (finding {finding_id})"
        + (f". {note}" if note else ""),
        {
            **entry,
            "finding_id": finding_id,
            "joined": joined,
            "readers": list(readers),
            **extra,
        },
    )


def _case_lead_kind(case: Any) -> str:
    """The kind of the newest ``lead`` entry on a Case; none is insider."""
    for activity in reversed(case.activities or []):
        if isinstance(activity, dict) and activity.get("activity_type") == "lead":
            return (activity.get("details") or {}).get("kind") or "insider"
    return "insider"


def _lead_note(payload: Optional[Dict], reason: Optional[str]) -> Optional[str]:
    """``reason`` prefixed with why the row's lead started no hunt, when it didn't."""
    lead = (payload or {}).get("lead") or {}
    if not lead.get("not_started"):
        return reason
    note = (
        f"Not started as {'an' if lead.get('kind') == 'insider' else 'a'} "
        f"{lead.get('kind')} lead ({_matched(lead)}): {lead['not_started']}"
    )
    return f"{note}; {reason}" if reason else note


def _note_lead(
    trigger_id: Optional[int], entry: Dict[str, str], not_started: Optional[str]
) -> None:
    """Merge ``{lead: {kind, by, value, decoy, not_started}}`` into a queued row's
    payload; ``decoy`` only when the read is tied to one (#6353). Written only
    when it changes, so a row held queued is noted once. A start clears a note
    left by an earlier tick. Never raises."""
    if trigger_id is None:
        return
    try:
        with get_db_manager().session_scope() as session:
            row = session.get(IntakeTrigger, trigger_id)
            if row is None or row.state != "queued":
                return
            payload = dict(row.payload or {})
            old = payload.get("lead")
            keep = ("kind", "by", "value", "decoy")
            new: Dict[str, str] = {k: entry[k] for k in keep if k in entry}
            if not_started:
                new["not_started"] = not_started
            if old == new or (old is None and not not_started):
                return
            row.payload = {**payload, "lead": new}
    except Exception as e:
        logger.error("Failed to note the lead on intake row %s: %s", trigger_id, e)


def _arrived(trigger_id: Optional[int]) -> Optional[str]:
    """When an intake row reached Vigil, as a decoy test window is stamped;
    None for no row. Raises on a failed read."""
    if trigger_id is None:
        return None
    from core.decoys import stamp

    with get_db_manager().session_scope() as session:
        row = session.get(IntakeTrigger, trigger_id)
        return stamp(row.created_at) if row is not None else None


def _new_case_id() -> str:
    return f"case-{utcnow().strftime('%Y-%m-%d')}-{uuid.uuid4().hex[:8]}"


def _human_ask_case_title(
    hypothesis: Optional[str], findings: List[Dict], workflow_id: str
) -> str:
    """Title for a Case minted from a Human Ask: hypothesis first, else the finding."""
    if hypothesis and str(hypothesis).strip():
        return case_title(str(hypothesis), 200)
    if findings:
        return _infer_title(findings[0], workflow_id)[:200]
    return _infer_title({}, workflow_id)[:200]


# Shadow adjudication (#880). The second run over an admitted finding is addressed
# from the investigation id like the real one, so the pair joins by recomputing
# rather than by a column. A uuid5 of the suffixed id rather than a suffixed uuid:
# agent_events.run_id is a uuid column and would refuse the string.
SHADOW_HYPOTHESIS_FILE = "shadow_hypothesis.txt"
# The detection proposals the daily gaps run opened for the run it queued.
GAP_PROPOSALS_FILE = "gap_proposals.json"


def shadow_run_id_for(investigation_id: str) -> str:
    return run_id_for(f"{investigation_id}-shadow")


def _shadow_hypothesis(findings: List[Dict]) -> str:
    """One line the adjudicator puts on its board: what intake read into the finding.

    The definition declares ``hypotheses: []`` and the hunt loop refuses a run with
    none stated, so this is required, not decorative. Title, the entities the
    finding names, and the tactic of its top predicted technique -- the same
    reading ``_infer_title`` makes, spelled out as a claim."""
    if not findings:
        return ""
    finding = findings[0]
    title = str(finding.get("title") or finding.get("description") or "").strip()
    subject = title or "the admitted finding"

    # All of them, because the same keys become the claim's subjects: a subject
    # set wider than what the line names would be a guess, not a statement.
    entities = finding_entity_keys([finding])
    where = f" involving {', '.join(entities)}" if entities else ""

    # iter_techniques spans every shape mitre_predictions is stored in.
    top = top_technique(iter_techniques(finding))
    intent = ""
    if top:
        tid, name, tactic = resolve_technique(top)
        if tid:
            technique = f"{tid} {name}" if name and name != tid else tid
            # The tactic when the taxonomy knows it; the technique alone when not.
            intent = (
                f" and is {technique} activity"
                if tactic == "Unknown"
                else f" and is {tactic} activity ({technique})"
            )
    return f"{subject}{where} is what intake says it is{intent}"


def _mint_case(session, spec: CaseSpec) -> str:
    """Insert a Case and its finding links on the caller's session. Does not commit."""
    from core.cases.agent_closure import activity_actor

    case_id = spec.case_id or _new_case_id()
    now = utcnow()
    case = insert_case(
        session,
        case_id=case_id,
        title=(spec.title or "Investigation")[:200],
        description="",
        status="open",
        priority=spec.priority,
        timeline=[
            {"timestamp": now.isoformat() + "Z", "event": "Case created"},
            *(
                [{"timestamp": now.isoformat() + "Z", "event": spec.note}]
                if spec.note
                else []
            ),
        ],
        activities=(
            [
                {
                    "timestamp": now.isoformat() + "Z",
                    "activity_type": spec.activity[0],
                    "description": spec.activity[1],
                    "details": spec.activity[2],
                    **activity_actor(ORCHESTRATOR_ACTOR, session),
                }
            ]
            if spec.activity
            else None
        ),
        finding_ids=spec.finding_ids,
        readers=spec.readers,
        reader_teams=spec.reader_teams,
    )
    if spec.ticket is not None:
        # In this transaction: no case opens without the link that keeps its ticket read.
        jira_readback.reopen_link(session, case.case_id, spec.ticket)
    return case.case_id


# Intake rows only ever name Postgres findings, so these read Postgres directly
# rather than through DatabaseDataService, which answers from the demo service
# in demo mode and would never see them (#2236).
def _load_finding(finding_id: str) -> Optional[Dict]:
    """The finding as ``FindingSchema`` dumps it, or None if missing or unreadable."""
    from core.storage.schemas import FindingSchema
    from core.storage.service import DatabaseService

    try:
        finding = DatabaseService().get_finding(finding_id)
    except Exception as e:
        logger.error("Failed to read finding %s: %s", finding_id, e)
        return None
    return FindingSchema.dump(finding) if finding else None


def _reindex_case(case_id: Optional[str]) -> None:
    """Reconcile the Case's index rows in their own transaction; never raises."""
    if not case_id:
        return
    try:
        with get_db_manager().session_scope() as session:
            reconcile_case_safely(session, case_id)
    except Exception as e:
        logger.error("Failed to index IOCs for case %s: %s", case_id, e)


def _matching_cases(finding: Dict, *, open: bool) -> List[CaseMatch]:
    """Cases the finding belongs with, newest first. Raises on a failed read.

    A failed read must not become an empty answer: an empty answer opens a new Case.
    """
    with get_db_manager().session_scope() as session:
        return SharedIOCRepository(session).matching_cases(finding, open=open)


def _removed_from(finding_id: str) -> set:
    """Ids of the Cases a person removed this finding from. Raises on a failed read."""
    from core.storage.models import CaseFindingRemoval

    with get_db_manager().session_scope() as session:
        return set(
            session.scalars(
                select(CaseFindingRemoval.case_id).where(
                    CaseFindingRemoval.finding_id == finding_id
                )
            )
        )


def _reader_removed_from(keys: List[str]) -> set:
    """Ids of the Cases a person took one of these readers off, by removing a
    read whose ``lead`` entry names it (#7592). Raises on a failed read."""
    from core.auth.permissions import builtin_reader
    from core.storage.models import Case, CaseFindingRemoval

    if not keys:
        return set()
    out = set()
    with builtin_reader(), get_db_manager().session_scope() as session:
        for case_id, activities, finding_id in session.execute(
            select(Case.case_id, Case.activities, CaseFindingRemoval.finding_id)
            .join(CaseFindingRemoval, CaseFindingRemoval.case_id == Case.case_id)
            .where(
                or_(
                    *(
                        Case.activities.contains(
                            [{"activity_type": "lead", "details": {"readers": [k]}}]
                        )
                        for k in keys
                    )
                )
            )
        ):
            if any(
                isinstance(a, dict)
                and a.get("activity_type") == "lead"
                and isinstance(a.get("details"), dict)
                and a["details"].get("finding_id") == finding_id
                and set(a["details"].get("readers") or []) & set(keys)
                for a in activities or []
            ):
                out.add(case_id)
    return out


class Storm(NamedTuple):
    """A finding's storm: its detection hour, and that hour's open storm case if any."""

    detection: Detection
    case_id: Optional[str]


def _storm_detection(
    session, finding_id: Optional[str], threshold: int
) -> Optional[Detection]:
    """The detection hour this finding is a storm member of, or None.

    A member is past the threshold and was never taken off a Case; that it is
    not a lead is the caller's to check.
    """
    from core.storage.models import CaseFindingRemoval

    if threshold <= 0 or not finding_id:
        return None
    ranked = detection_rank(session, finding_id)
    if ranked is None or ranked[1] <= threshold:
        return None
    if session.scalar(
        select(CaseFindingRemoval.finding_id)
        .where(CaseFindingRemoval.finding_id == finding_id)
        .limit(1)
    ):
        return None
    return ranked[0]


def is_storm_member(finding_id: Optional[str], threshold: int) -> bool:
    """Whether the finding is a storm member (triage skips these). Raises on a failed read."""
    if threshold <= 0 or not finding_id:
        return False
    with get_db_manager().session_scope() as session:
        return _storm_detection(session, finding_id, threshold) is not None


def _storm_of(finding: Dict, threshold: int) -> Optional[Storm]:
    """The storm this finding is a member of, or None. Raises on a failed read."""
    finding_id = finding.get("finding_id")
    if threshold <= 0 or not finding_id:
        return None
    with get_db_manager().session_scope() as session:
        detection = _storm_detection(session, finding_id, threshold)
        if detection is None:
            return None
        return Storm(detection, open_storm_case(session, detection))


def _storm_hour(d: Detection) -> str:
    return f"{d.hour:%Y-%m-%d %H}:00 UTC"


def _storm_match(case_id: str, d: Detection) -> CaseMatch:
    """A storm join in the shape merge notes take."""
    return CaseMatch(case_id, f"{STORM_TRIGGER}:{_storm_hour(d)}")


def _link_note(match: CaseMatch) -> str:
    """What matched, without the key's kind prefix: the phrasing of attach notes and Triage."""
    kind, _, value = match.key.partition(":")
    if kind == STORM_TRIGGER:
        return f"the same detection past the storm threshold for {value}"
    if kind == TICKET_TRIGGER:
        return f"the ticket {value} was named"
    if match.finding_type:
        return f"same GuardDuty finding type {match.finding_type} on {value}"
    if match.same_alert:
        return f"same alert on {value}"
    if kind == "src_ip":
        return f"same source IP {value}"
    if kind == "dst_ip":
        return f"{value} was a destination there"
    if kind == "ip":  # an attach recorded before roles were
        return f"IP {value} matched before roles were recorded"
    return f"same {kind} {value}"


def _related_note(match: CaseMatch, new_case: str) -> str:
    """The note on a related-Case link; true read from either Case."""
    kind, _, value = match.key.partition(":")
    seen = {
        "src_ip": "was a source",
        "dst_ip": "was a destination",
        "ip": "was seen, its role not recorded,",
    }.get(kind)
    if kind == TICKET_TRIGGER:
        return (
            f"an alert on {new_case} named the ticket {value}, "
            f"which {match.case_id} holds"
        )
    if match.same_alert or seen is None:
        return _link_note(match)
    return (
        f"{value} {seen} on {match.case_id} and is the source of an alert on {new_case}"
    )


def _record_case_activity(
    case_id: str, activity_type: str, description: str, details: Dict
) -> None:
    """Add an entry to the Case's activity. Raises on failure."""
    from core.auth.permissions import builtin_reader
    from core.cases.agent_closure import activity_actor
    from core.storage.service import OPEN, append_to_case, in_database

    # Intake reaches a restricted case too, as the attach does (#4354). Nothing
    # retries this note, so it waits for the case however long it is held.
    # Vigil's note about an alert or a new linked case: a closed case takes it,
    # marked After close (#6967).
    with builtin_reader(), get_db_manager().session_scope() as session:
        in_database(session)
        entry = {
            "timestamp": utcnow().isoformat() + "Z",
            "activity_type": activity_type,
            "description": description,
            "details": details,
            **activity_actor(ORCHESTRATOR_ACTOR, session),
        }
        if (
            append_to_case(
                session, case_id, {"activities": entry}, wait=True, write=OPEN
            )
            is None
        ):
            raise LookupError(f"case {case_id} is gone")


def _record_merge_activity(
    case_id: str, finding: Dict, match: CaseMatch, review: Optional[str] = None
) -> None:
    """Note on the Case that an alert joined it, and why a new look was queued
    when one was. Raises on failure."""
    title = finding.get("title") or finding.get("finding_id") or "alert"
    queued = f"; a new look was queued ({review})" if review else ""
    _record_case_activity(
        case_id,
        "alert_added",
        f"Alert `{title}` added: {_link_note(match)}{queued}",
        {
            "finding_id": finding.get("finding_id"),
            "matched_key": match.key,
            "same_alert": match.same_alert,
            **({"finding_type": match.finding_type} if match.finding_type else {}),
            **({"review_queued": review} if review else {}),
        },
    )


def _record_failure(case_id: str, description: str, details: Dict) -> None:
    """Put a failure where an analyst reads it: the Case's activity. Never raises."""
    try:
        _record_case_activity(case_id, "intake_failure", description, details)
    except Exception:
        logger.exception("Could not record on case %s: %s", case_id, description)


def _record_not_run(
    case_id: str,
    kind: Optional[str],
    finding_ids: List[str],
    merged_into: Optional[str] = None,
) -> None:
    """Note on the Case that a request queued before its close was not run, naming
    the alerts it did not review; or, with ``merged_into``, one that followed a merge
    to a closed Case. Never raises: a failed note is a failure note."""
    names = []
    for finding_id in finding_ids[:NOT_RUN_ALERTS_NAMED]:
        title = (_load_finding(finding_id) or {}).get("title")
        names.append(f"`{title}` ({finding_id})" if title else f"`{finding_id}`")
    more = len(finding_ids) - len(names)
    alerts = (
        "; alerts not reviewed: "
        + ", ".join(names)
        + (f" and {more} more" if more > 0 else "")
        if names
        else ""
    )
    what = _NOT_RUN_KINDS.get(kind or "", "A request")
    if merged_into:
        description = (
            f"{what} for this case did not run, because the case was merged into "
            f"{merged_into}, which is closed{alerts}. Start a run on that case if "
            "they matter."
        )
    else:
        description = (
            f"{what} queued before this case was closed did not run, because the "
            f"case closed first{alerts}. Start a run on the case if they matter."
        )
    details = {"kind": kind, "finding_ids": finding_ids}
    try:
        _record_case_activity(case_id, "request_not_run", description, details)
    except Exception:
        logger.exception("Could not note unrun request on case %s", case_id)
        _record_failure(case_id, description, details)


def _notify_joined(case_id: str, finding: Dict, match: CaseMatch) -> None:
    """Tell the Case's assignee and watchers an alert joined it. Raises on failure.

    One notice per person while an earlier join notice on this Case is unread.
    A watcher who switched ``alert_joined`` off gets none, and a person who may
    not read the Case gets none (``notify``'s ``about_case``). A Case with
    neither assignee nor watchers tells the active people on its team instead.
    """
    from urllib.parse import quote

    from core.cases.case_notification_service import principal_of
    from core.platform.notices import notify, send_notices
    from core.storage.models import Case, CaseNotification, CaseWatcher
    from core.teams import members_of

    title = finding.get("title") or finding.get("finding_id") or "alert"
    with get_db_manager().session_scope() as session:
        case = session.get(Case, case_id)
        if case is None:
            raise LookupError(f"case {case_id} is gone")
        names = [case.assignee] if case.assignee else []
        watchers = list(
            session.scalars(select(CaseWatcher).where(CaseWatcher.case_id == case_id))
        )
        for watcher in watchers:
            if (watcher.notification_preferences or {}).get("alert_joined", True):
                names.append(watcher.user_id)
        # A person who is assignee and watcher is told once.
        principals = dict.fromkeys(
            p for name in names if (p := principal_of(session, name))
        )
        if not case.assignee and not watchers:
            # Nobody owns it: tell the team, active people only.
            principals = dict.fromkeys(
                u.principal_id
                for u in members_of(session, case.team_id)
                if u.is_active and not u.service_account
            )
        sent = []
        for principal in principals:
            unread = session.scalar(
                select(CaseNotification.notification_id)
                .where(
                    CaseNotification.user_id == principal,
                    CaseNotification.notification_type == "alert_joined",
                    CaseNotification.is_read.is_(False),
                    CaseNotification.notification_metadata["case_id"].astext == case_id,
                )
                .limit(1)
            )
            if unread is not None:
                continue
            notice_id = notify(
                principal,
                "alert_joined",
                f"Case {case_id}",
                f"Alert `{title}` joined this case: {_link_note(match)}.",
                link=f"/cases?case={quote(case_id, safe='')}",
                metadata={
                    "case_id": case_id,
                    "finding_id": finding.get("finding_id"),
                },
                session=session,
                about_case=case_id,
            )
            if notice_id is not None:
                sent.append(notice_id)
    # Mail goes out only once the rows have committed.
    send_notices(sent)


def _notify_holders(
    permission: str,
    kind: str,
    title: str,
    message: str,
    priority: str,
    metadata: Dict[str, Any],
    case_id: Optional[str] = None,
    link: Optional[str] = None,
    alarm_run: Optional[str] = None,
) -> None:
    """Write a notice for each active person holding ``permission``. A notice
    ``case_id`` is about goes only to that case's readers (``notify``'s
    ``about_case``). The case id stays in the metadata: a row with a case column
    is hidden from the bell. ``link`` is the bell's Open. Whoever already got the
    alarm notice for ``alarm_run`` is skipped (#7019). Blocking: call from a
    thread."""
    from core.auth.permissions import holders
    from core.cases.case_alarm import suppressed_for_run
    from core.platform.notices import notify, send_notices

    with get_db_manager().session_scope() as session:
        told = suppressed_for_run(session, alarm_run) if alarm_run else set()
        sent = [
            notify(
                principal,
                kind,
                title,
                message,
                link=link,
                priority=priority,
                metadata=metadata,
                session=session,
                about_case=case_id,
            )
            for principal in holders(permission)
            if principal not in told
        ]
    # Mail goes out only once the rows have committed.
    send_notices([i for i in sent if i is not None])


def _raise_case_priority(case_id: str, severity: Optional[str]) -> bool:
    """Raise the Case to the alert's severity when that is higher; never lowers it.
    True when it raised it."""
    from core.auth.permissions import builtin_reader
    from core.cases.case_workflow_service import preferred_merge_priority
    from core.exceptions import CaseClosed
    from core.storage import case_trail_hook
    from core.storage.models import Case
    from core.storage.service import case_for_write

    rated = (severity or "").strip().lower()
    # Intake reaches a restricted case too, as the attach does (#4354).
    with builtin_reader(), get_db_manager().session_scope() as session:
        try:
            case = case_for_write(session, case_id)
        except CaseClosed:
            return False  # closed since intake chose it: sealed (#6967)
        if not isinstance(case, Case):
            return False
        # Judged against the priority under the lock: a person's Critical saved
        # while this waited stands.
        before = case.priority
        current = (before or "").strip().lower() or "unknown"
        raised = preferred_merge_priority(current, rated)
        if raised == current:
            return False
        case.priority = raised
        session.flush()
        if writer := case_trail_hook.writer(session):
            writer.append_update(
                session, case_id, {"priority": before}, {"priority": raised}
            )
        return True


def _repeats_a_detection(case_id: str, finding: Dict) -> bool:
    """Whether another finding on the Case has this one's ``data_source`` and
    trimmed, case-insensitive ``title``, as ``matching_cases`` compares them."""
    from core.storage.models import Finding, case_findings

    title = (finding.get("title") or "").strip().lower()
    with get_db_manager().session_scope() as session:
        return (
            session.scalar(
                select(case_findings.c.finding_id)
                .join(Finding, Finding.finding_id == case_findings.c.finding_id)
                .where(
                    case_findings.c.case_id == case_id,
                    case_findings.c.finding_id != finding.get("finding_id"),
                    Finding.data_source == finding.get("data_source"),
                    func.lower(func.btrim(Finding.title, " \t\r\n")) == title,
                )
                .limit(1)
            )
            is not None
        )


def _intake_payload(trigger_id: Optional[int]) -> Optional[Dict]:
    """A queued row's payload as stored now; None when it is gone, decided, or unreadable."""
    try:
        with get_db_manager().session_scope() as session:
            row = session.get(IntakeTrigger, trigger_id)
            if row is None or row.state != "queued":
                return None
            return dict(row.payload or {})
    except Exception as e:
        logger.error(f"Failed to read intake row {trigger_id}: {e}")
        return None


def _route_workflow(finding: Dict) -> tuple[str, List[str]]:
    """The workflow for an alert: a custom agent's route first, then the built-in
    rules (``select_workflow``, incident-response when that one is off). Also a
    note for each route skipped because its agent can't run."""
    from core.workflows import agent_routes

    try:
        routed, notes = agent_routes.match(finding)
    except Exception:
        logger.exception(
            "Could not match finding %s to agent routes; using the built-in rules",
            finding.get("finding_id"),
        )
        routed, notes = None, []
    if routed:
        return routed, notes
    workflow_id = select_workflow(finding)
    if not is_enabled(workflow_id):
        logger.info(
            "workflow %s is turned off; routing finding %s to %s",
            workflow_id,
            finding.get("finding_id"),
            FALLBACK_WORKFLOW,
        )
        workflow_id = FALLBACK_WORKFLOW
    return workflow_id, notes


def _agent_cannot_run(agent_id: str) -> Optional[str]:
    """Why a custom agent can't take a retried run; a read that fails lets it."""
    from core.workflows.agent_routes import cannot_run

    try:
        return cannot_run(agent_id)
    except Exception:
        logger.exception("Could not check whether agent %s can run", agent_id)
        return None


def _attach_finding(case_id: str, finding_id: str) -> Optional[bool]:
    """Link the finding to the case. False on any failure, never raises. None
    when the case closed after intake chose it: nothing is linked, and the
    finding goes on as an unmatched one, linked to that case (#6966)."""
    from core.auth.permissions import builtin_reader
    from core.storage.service import DatabaseService

    try:
        # Intake attaches to a restricted case too: a built-in reader (#4354).
        with builtin_reader():
            result = DatabaseService().add_finding_to_case(
                case_id, finding_id, open_only=True
            )
        if getattr(result, "case_closed", False):
            logger.info(
                "Case %s closed before finding %s was attached", case_id, finding_id
            )
            return None
        return bool(result)
    except Exception as e:
        logger.error(
            "Failed to attach finding %s to case %s: %s", finding_id, case_id, e
        )
        return False


def _record_human_ask_document(
    session, case_id: Optional[str], document: Optional[str]
) -> None:
    """Record the Human Ask's document on the Case. No-op when either is missing.

    The string is opaque, so it goes in ``description`` (Text) and never in
    ``file_path``: that column is resolved against the evidence store and
    hashed, which is wrong for a URL and worse for a path a caller chose.

    Written straight onto the launch session rather than through
    ``CaseEvidenceService``: this path stores no file, so it has no use for the
    evidence store, and the row is the same either way.
    """
    if not case_id or not document:
        return
    from core.auth.permissions import builtin_reader
    from core.exceptions import CaseClosed
    from core.storage.models import Case, CaseEvidence
    from core.storage.service import case_for_write, in_database

    # Through the gate (#6965), a restricted case included, as intake reaches it.
    # A closed case takes no document (#6967); the launch goes on without it.
    with builtin_reader():
        try:
            taken = case_for_write(in_database(session), case_id, wait=True)
        except CaseClosed:
            return
        if not isinstance(taken, Case):
            return
    now = utcnow()
    session.add(
        CaseEvidence(
            case_id=case_id,
            evidence_type="document",
            name="Document on the Human Ask",
            description=str(document),
            collected_by="human_ask",
            collected_at=now,
            chain_of_custody=[
                {
                    "timestamp": now.isoformat(),
                    "action": "collected",
                    "user": "human_ask",
                    "notes": "Document supplied on the Human Ask",
                }
            ],
        )
    )


class _TriggerAlreadyDecided(Exception):
    """The CAS on a queued trigger matched zero rows."""


class Orchestrator:
    """Master agent that manages autonomous SOC investigations."""

    def __init__(
        self,
        config: OrchestratorConfig,
        workflows: Optional[WorkflowsService] = None,
    ):
        self.config = config
        self._enabled = config.enabled
        self._shutdown_event: Optional[asyncio.Event] = None
        # Set by the daemon: watch(name, task, shutdown_event) for /status loops.
        self.watch_loop: Optional[Callable[..., None]] = None
        # Set by the daemon: counts one intake-loop pass on /health.
        self.note_pass: Optional[Callable[[], None]] = None
        # Read for the run_kind a definition declares; the file cache needs no DB.
        self._workflows = workflows or WorkflowsService()

        self.workdir = WorkdirManager(config.workdir_base)

        self._hourly_paused = False

        self.stats = {
            "investigations_created": 0,
            "investigations_completed": 0,
            "investigations_failed": 0,
            "stuck_agents_killed": 0,
            "dedup_prevented": 0,
            "total_cost_usd": 0.0,
        }
        self._intake_surge_active = False
        self._storm_rows: Dict[Detection, List[Dict]] = {}
        # Decoy reads that opened or joined a hunt, each proposed a step once its
        # row is decided (#6421): (case, run or None, finding, entry, keys, joined).
        self._steps_due: List[tuple] = []
        self._hunts_due: List[tuple] = []
        # Where the last look for lost start jobs stopped, and when it ran.
        self._lost_cursor: Optional[Cursor] = None
        self._lost_checked_at = 0.0
        # Where the pass over runs with no investigation stopped.
        self._runs_cursor: Optional[live_runs.Cursor] = None
        self._reports_checked_at = 0.0
        # When workers were last seen running, continuously (monotonic): a run is
        # unheld only after workers have run, and not taken it, for a full bound.
        self._workers_live_since: Optional[float] = None

    @property
    def enabled(self) -> bool:
        return self._enabled

    async def kill(self, actor: str = "operator"):
        """Emergency stop: ask every live run to stop, whoever started it. A run that
        does not stop itself is ended for it after ``ESCALATE_AFTER_S``."""
        self._enabled = False
        stopped = await asyncio.to_thread(
            self._stop_in_flight, EMERGENCY_STOP_REASON, actor, True
        )
        logger.warning("Orchestrator KILLED - %d runs asked to stop", stopped)

    async def run(self, shutdown_event: asyncio.Event):
        """Main orchestrator entry point, called by SOCDaemon."""
        self._shutdown_event = shutdown_event
        if get_settings().daemon_slack_enabled is not True:
            await _end_slack_warning()

        # The loops run whether AutoOps is on or off; only a launch reads the switch.
        loops = {
            "_intake_loop": self._intake_loop,
            "_supervision_loop": self._supervision_loop,
            "_distil_loop": self._distil_loop,
            "_run_retry_loop": self._run_retry_loop,
            "_indicator_catchup_loop": self._indicator_catchup_loop,
        }
        tasks = []
        for name, loop in loops.items():
            task = asyncio.create_task(loop(shutdown_event))
            if self.watch_loop:
                self.watch_loop(name, task, shutdown_event)
            tasks.append(task)

        was_enabled: Optional[bool] = None
        while not shutdown_event.is_set():
            self._sync_enabled_from_db()

            if self._enabled != was_enabled:
                was_enabled = self._enabled
                if self._enabled:
                    await self._on_enabled()
                else:
                    logger.info(
                        "Orchestrator disabled - bookkeeping only, no launches until re-enabled"
                    )

            await self._sleep(shutdown_event, 5)

        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

        # A run belongs to the worker: shutdown writes nothing to any row, and the
        # next supervision pass reads the records.
        logger.info("Orchestrator shutdown complete")

    async def _on_enabled(self) -> None:
        logger.info("Orchestrator starting...")
        logger.info(f"  Max concurrent agents: {self.config.max_concurrent_agents}")
        logger.info(
            f"  Max cost/investigation: ${self.config.max_cost_per_investigation}"
        )
        logger.info(f"  Dry run: {self.config.dry_run}")

        try:
            await self._complete_legacy_review_rows()
        except Exception as e:
            logger.error("Completing legacy review rows failed: %s", e, exc_info=True)

    def _sync_enabled_from_db(self):
        """Read the enabled state from the single ``orchestrator.settings``
        SystemConfig row (set by the API/UI toggle or the Settings page)."""
        try:
            from core.storage.connection import get_db_manager
            from core.storage.models import SystemConfig

            with get_db_manager().session_scope() as session:
                cfg = (
                    session.query(SystemConfig)
                    .filter_by(key="orchestrator.settings")
                    .first()
                )
                if cfg and isinstance(cfg.value, dict):
                    db_enabled = bool(cfg.value.get("enabled", False))
                    if db_enabled != self._enabled:
                        self._enabled = db_enabled
                        logger.info(
                            f"Orchestrator {'ENABLED' if db_enabled else 'DISABLED'} (synced from DB)"
                        )
        except Exception:
            pass

    # -------------------------------------------------------------------------
    # Intake Loop
    # -------------------------------------------------------------------------

    async def _intake_loop(self, shutdown_event: asyncio.Event):
        """Drain queued trigger rows and create new investigations."""
        while not shutdown_event.is_set():
            # Intake only. The bookkeeping loop in run, and supervision and
            # distil, do not count as this component making progress.
            if self.note_pass is not None:
                self.note_pass()
            try:
                await self._drain_intake(shutdown_event)
                if self._enabled:
                    await self._pickup_assigned_investigations(shutdown_event)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Intake loop error: {e}", exc_info=True)

            await self._sleep(shutdown_event, self._loop_interval())

    async def _drain_intake(self, shutdown_event: asyncio.Event):
        """Merge and expire every queued row, then, with AutoOps on, launch in rank order while a slot is free."""
        now = utcnow()
        launchable: List[Dict] = []
        # This drain's storm members with no open storm case, by detection hour:
        # the first to launch opens the case with the rest.
        self._storm_rows: Dict[Detection, List[Dict]] = {}
        for row in self._queued_intake_triggers():
            kept = self._resolve_intake_row(row, now)
            if kept is not None:
                launchable.append(kept)
        await self._start_hunts_due()
        await self._propose_steps()

        launchable.sort(
            key=lambda r: rank_intake_row(
                r,
                now=now,
                ttl_seconds=self.config.intake_ttl_seconds,
                promote_fraction=self.config.intake_ttl_promote_fraction,
            )
        )
        # While the hour is at the cap, rows wait here; any that reach the TTL
        # expire above, and the rest launch once old spend rolls out of the window.
        spent = self._hourly_cost() if self._enabled else None
        if self._enabled and not self._hourly_budget_exhausted(spent):
            non_alert_runs = self._non_alert_runs()
            # Unknown spend reads as over, as it does for the whole budget.
            alert_budget = (
                spent is None
                or spent >= ALERT_SHARE_COST_FRACTION * self._hourly_cost_limit()
            )
            for row in launchable:
                if row.get("_decided"):  # merged into a storm case this drain
                    continue
                # Read fresh: turning AutoOps off stops the next launch, not the next tick.
                self._sync_enabled_from_db()
                cap = self._max_agents()
                if not self._enabled or self._running(cap) >= cap:
                    break
                is_alert = row.get("kind") == "detection"
                reserved = alert_slots(cap)
                # Skipped, not a break: rows behind it may be detections.
                if not is_alert and (
                    non_alert_runs >= cap - reserved or (reserved and alert_budget)
                ):
                    continue
                # A second look waits for the run already on its Case to end.
                if row.get("kind") == "case_review" and self._case_run_live(
                    (row.get("payload") or {}).get("case_id")
                ):
                    continue
                await self._process_intake_row(row, shutdown_event)
                if not is_alert:
                    non_alert_runs += 1

        depth = self._queued_intake_depth()
        if depth is not None:
            await self._record_intake_depth(depth)

    def _closed_after_queued(self, trigger_id: Optional[int], case_id: str) -> bool:
        """Whether the Case is closed now and this row was queued before that close.
        A reopened Case keeps its closure row, so the status is what says closed.
        Raises when unread."""
        from core.auth.permissions import builtin_reader
        from core.storage.models import Case, CaseClosureInfo
        from core.storage.service import in_database

        with builtin_reader(), get_db_manager().session_scope() as session:
            in_database(session)
            closed_at = (
                session.query(CaseClosureInfo.closed_at)
                .join(Case, Case.case_id == CaseClosureInfo.case_id)
                .filter(Case.case_id == case_id, Case.status == "closed")
                .scalar()
            )
            queued_at = (
                session.query(IntakeTrigger.created_at)
                .filter(IntakeTrigger.id == trigger_id)
                .scalar()
            )
        return closed_at is not None and queued_at is not None and queued_at < closed_at

    def _merged_away(self, case_id: str) -> Optional[Tuple[str, bool]]:
        """``(survivor, survivor is open)`` for a Case that is closed and was merged
        into another (#7080); None for any other Case, a reopened one included.
        A survivor that is gone counts as closed. Raises when unread."""
        from core.auth.permissions import builtin_reader
        from core.storage import case_merges
        from core.storage.models import Case
        from core.storage.service import in_database

        with builtin_reader(), get_db_manager().session_scope() as session:
            in_database(session)
            status = session.query(Case.status).filter(Case.case_id == case_id).scalar()
            if status != "closed":
                return None
            home = case_merges.homes(case_merges.edges(session)).get(case_id)
            if home is None:
                return None
            survivor = session.query(Case.status).filter(Case.case_id == home).scalar()
            return home, survivor is not None and survivor != "closed"

    def _move_request(self, trigger_id: Optional[int], case_id: str, home: str):
        """Move one queued request off a merged-away Case onto its open survivor.
        Returns the row's payload as it stands, or None when it is no longer queued."""
        from core.storage.intake_queue import move_queued_requests

        with get_db_manager().session_scope() as session:
            moved = move_queued_requests(session, case_id, home, trigger_id)
            return dict(moved[0].payload or {}) if moved else None

    async def _dropped_for_closed_case(self, row: Dict) -> bool:
        """Decide a queued request that names a Case closed since it was queued, and
        note the alerts it did not review on the Case once. A request made after the
        close, or a Case reopened since, starts as before. Unread stays queued.

        A request that names a merged-away Case follows the merge, whenever it was
        made: it moves to the survivor when that is open, and is dropped with a note
        when it is closed (#7080)."""
        trigger_id = row.get("id")
        case_id = (row.get("payload") or {}).get("case_id")
        if not case_id:
            return False
        merged_into = None
        try:
            merged = await asyncio.to_thread(self._merged_away, case_id)
            if merged is not None and merged[1]:
                moved = await asyncio.to_thread(
                    self._move_request, trigger_id, case_id, merged[0]
                )
                # A review joined the survivor's own; an ask or a schedule runs there.
                if moved is None or row.get("kind") == "case_review":
                    return True
                row["payload"] = moved
                return False
            if merged is not None:
                merged_into = merged[0]
            closed = merged is not None or await asyncio.to_thread(
                self._closed_after_queued, trigger_id, case_id
            )
        except Exception:
            logger.exception(
                "intake row %s stays queued: case %s could not be read",
                trigger_id,
                case_id,
            )
            return True
        if not closed:
            return False
        # Read fresh: this drain's merges may have added alerts to a review.
        payload = _intake_payload(trigger_id)
        if payload is None:
            return True
        decided = await asyncio.to_thread(
            self._decide_trigger, trigger_id, state="expired", reason=CASE_CLOSED_REASON
        )
        if decided:
            await asyncio.to_thread(
                _record_not_run,
                case_id,
                row.get("kind"),
                payload.get("finding_ids") or [],
                merged_into,
            )
        return True

    def _case_run_live(self, case_id: Optional[str]) -> bool:
        """Whether a run on the Case is live, as ``run_liveness`` reads it. Read
        per row, so a run launched earlier this drain counts. Unreadable is live."""
        from core.cases.case_records_service import run_liveness

        if not case_id:
            return False
        try:
            with get_db_manager().session_scope() as session:
                return run_liveness(session, [case_id]).get(case_id, False)
        except Exception as e:
            logger.error(f"Failed to read live runs on case {case_id}: {e}")
            return True

    def _non_alert_runs(self) -> float:
        try:
            return _count_non_alert_runs()
        except Exception as e:
            # Unknown reads as full: hold other rows rather than risk the alerts' share.
            logger.error(f"Failed to count running non-alert runs: {e}")
            return float("inf")

    def _queued_intake_depth(self) -> Optional[int]:
        try:
            return _count_queued_intake_rows()
        except Exception as e:
            logger.error(f"Failed to count intake queue: {e}")
            return None

    async def _record_intake_depth(self, depth: int) -> None:
        """Notify once when queued depth crosses the surge constant."""
        threshold = self.config.intake_surge_depth
        was_active = getattr(self, "_intake_surge_active", False)
        now_active = depth > threshold
        self._intake_surge_active = now_active
        if now_active and not was_active:
            await self._write_intake_surge_notification(depth)

    async def _write_intake_surge_notification(self, depth: int) -> None:
        try:
            await asyncio.to_thread(
                _notify_holders,
                "automation.read",
                "intake_surge",
                "Intake queue surge",
                f"Intake queue depth is {depth}",
                "high",
                {"queue_depth": depth},
            )
            logger.info("Intake surge notification written at depth %s", depth)
        except Exception as e:
            logger.error(f"Failed to create intake surge notification: {e}")

    def _resolve_intake_row(self, row: Dict, now: datetime) -> Optional[Dict]:
        """Expire or merge a queued row. Capacity does not wait on this pass."""
        if intake_age_seconds(row, now) >= self.config.intake_ttl_seconds:
            self._decide_trigger(
                row.get("id"),
                state="expired",
                reason="ttl_expired" if self._enabled else "ttl_expired_autoops_off",
                # The open Case it matched, so the expiry names what a link would have.
                merged_into=self._open_case_matched(row),
            )
            return None
        if row.get("kind") == "detection":
            finding = self._hydrate_detection_finding(row)
            row["_finding"] = finding
            # A detection queued before it matched an exclusion must not open
            # a case now; an unhydrated finding stays queued as before.
            if finding is not None and matching_exclusions(
                finding, cached_active_exclusions()
            ):
                self._decide_trigger(
                    row.get("id"), state="expired", reason="excluded"
                )
                return None
            if finding is not None:
                held, lead = self._lead_or_attach(finding, row.get("id"))
                row["_lead"] = lead
                # A lead is never merged into an open case: it opens its own.
                if held:
                    return None
                # An alert that named an exported ticket joins only the case holding
                # it, and never a storm case: with none open, it launches a new one.
                ticket = (row.get("payload") or {}).get(jira_readback.ROW_KEY)
                if lead is None and ticket:
                    held, closed = self._join_ticket_case(
                        finding, row.get("id"), ticket
                    )
                    if held:
                        return None
                    if closed is not None:
                        return row
                if lead is None and self._merge_if_overlaps(finding, row.get("id")):
                    return None
                # An entity match wins; a storm member joins its storm case.
                if lead is None:
                    held, storm = self._join_storm(finding, row.get("id"))
                    if held:
                        return None
                    if storm is not None:
                        self._storm_rows.setdefault(storm.detection, []).append(row)
        return row

    def _storm_threshold(self) -> int:
        return self._live_setting("storm_threshold", int, self.config.storm_threshold)

    def _join_storm(
        self,
        finding: Dict,
        trigger_id: Optional[int],
        links: Optional[List[CaseMatch]] = None,
    ) -> tuple[bool, Optional[Storm]]:
        """``(held, storm)``. ``held``: the row is not launching (it joined its
        open storm case, or a read or attach failed and it stays queued).
        ``storm``: a member with no open storm case, which opens one at launch.
        A join tells nobody: one storm is one case, not a notice per alert."""
        finding_id = finding.get("finding_id", "unknown")
        try:
            storm = _storm_of(finding, self._storm_threshold())
        except Exception as e:
            logger.error(
                "Failed to rank finding %s for a storm; leaving queued: %s",
                finding_id,
                e,
            )
            return True, None
        if storm is None or storm.case_id is None:
            return False, storm
        case_id = storm.case_id
        attached = _attach_finding(case_id, finding_id)
        if attached is None:
            # Closed since: a new storm case, linked to it.
            if links is not None:
                links.append(_storm_match(case_id, storm.detection))
            return False, storm._replace(case_id=None)
        if not attached:
            logger.warning(
                "Finding %s belongs to storm case %s but could not be attached; leaving queued",
                finding_id,
                case_id,
            )
            return True, None
        logger.info("Finding %s joined storm case %s", finding_id, case_id)
        match = _storm_match(case_id, storm.detection)
        review = self._queue_review_if_new(case_id, finding)
        try:
            _record_merge_activity(case_id, finding, match, review)
        except Exception as e:
            logger.exception(
                "Finding %s joined storm case %s but could not note it",
                finding_id,
                case_id,
            )
            _record_failure(
                case_id,
                f"Alert `{finding.get('title') or finding_id}` was added "
                f"({_link_note(match)}) but its note could not be written: {e}",
                {"finding_id": finding_id, "matched_key": match.key},
            )
        self._count_dedup_prevented()
        self._decide_trigger(
            trigger_id, state="merged", reason=STORM_TRIGGER, merged_into=case_id
        )
        return True, None

    def _join_ticket_case(
        self, finding: Dict, trigger_id: Optional[int], ref: str
    ) -> tuple[bool, Optional[jira_readback.Holder]]:
        """For a row whose alert named an exported ticket: ``(held, closed)``.

        The holders are read again here, not taken from the gate. ``held``: the row
        is not launching (it joined the open case holding the ticket, or a read or
        attach failed and it stays queued). ``closed``: no open case holds it, and this
        is the closed one to open a linked case from; None when nothing holds it, and
        the row goes the ordinary way. Never joins a case by entity, nor a storm case.
        """
        finding_id = finding.get("finding_id", "unknown")
        try:
            holding = open_case_holding(finding_id)
            found = None if holding else jira_readback.holders(ref)
        except Exception as e:
            logger.error(
                "Failed to read cases for ticket %s of finding %s; leaving queued: %s",
                ref,
                finding_id,
                e,
            )
            return True, None
        if holding:
            self._count_dedup_prevented()
            self._decide_trigger(
                trigger_id,
                state="merged",
                reason="finding_on_open_case",
                merged_into=holding,
            )
            return True, None
        if not found.open:
            return False, (found.closed or [None])[0]
        target = found.open[0]
        attached = _attach_finding(target.case_id, finding_id)
        if attached is None:
            return False, target  # closed since: a new case, linked to it
        if not attached:
            logger.warning(
                "Finding %s names ticket %s on case %s but could not be attached; leaving queued",
                finding_id,
                ref,
                target.case_id,
            )
            return True, None
        match = CaseMatch(target.case_id, f"{TICKET_TRIGGER}:{target.ref}")
        logger.info(
            "Finding %s attached to case %s, %s",
            finding_id,
            target.case_id,
            _link_note(match),
        )
        # One look at the case's own priority, whatever the alert repeats.
        review = self._queue_review_if_new(target.case_id, finding, target.priority)
        for what, write in (
            (
                "note it on the case",
                lambda: _record_merge_activity(target.case_id, finding, match, review),
            ),
            (
                "tell the people on it",
                lambda: _notify_joined(target.case_id, finding, match),
            ),
        ):
            try:
                write()
            except Exception as e:
                logger.exception(
                    "Finding %s merged into case %s but could not %s",
                    finding_id,
                    target.case_id,
                    what,
                )
                if what == "note it on the case":
                    _record_failure(
                        target.case_id,
                        f"Alert `{finding.get('title') or finding_id}` was added "
                        f"({_link_note(match)}) but its note could not be written: {e}",
                        {"finding_id": finding_id, "matched_key": match.key},
                    )
        self._count_dedup_prevented()
        self._decide_trigger(
            trigger_id, state="merged", reason=TICKET_REASON, merged_into=target.case_id
        )
        return True, None

    def _lead_or_attach(
        self, finding: Dict, trigger_id: Optional[int]
    ) -> tuple[bool, Optional[Lead]]:
        """Whether the lead list makes this finding a lead: ``(held, lead)``.

        ``held`` is True when the row is not launching this tick (attached to a
        hunt already running on its keys, or to a decoy Case that still covers
        them, or a read failed and the row stays queued). ``(False, None)`` is an
        ordinary finding. A lead matches an entry of any kind and names a key
        that kind hunts, with ``threat-hunt`` on, the finding on no open case, and
        a reader of that kind left to open the case to. A match that starts
        nothing says why on its intake row.
        """
        from core.workflows import insider_lead

        finding_id = finding.get("finding_id", "unknown")
        entry = None
        try:
            entry = insider_lead.lead_entry(finding)
            if entry is None:
                return False, None
            kind = entry["kind"]
            if kind == "decoy":
                # Tied before any return, so every path carries the decoy it hit.
                from core.decoys import tie

                if decoy := tie(finding, entry):
                    entry = {**entry, "decoy": decoy}

            def not_started(why: str) -> tuple[bool, None]:
                logger.info(
                    "Finding %s matches the %s lead list; not started: %s",
                    finding_id,
                    kind,
                    why,
                )
                _note_lead(trigger_id, entry, why)
                return False, None

            if kind == "decoy":
                keys = insider_lead.decoy_subjects(finding, None, entry.get("decoy"))
            elif kind == "credential":
                keys = insider_lead.credential_subjects(finding)
            else:
                keys = insider_lead.account_keys(finding)
            if kind == "decoy" and keys and entry.get("decoy"):
                from core.decoys import TEST_READ, test_read

                # A read by a test's named reader in its window: no hunt, no case.
                if test := test_read(entry["decoy"], keys, _arrived(trigger_id)):
                    logger.info(
                        "Finding %s is a test read of decoy %s by %s",
                        finding_id,
                        test["decoy"],
                        test["reader"],
                    )
                    _note_lead(trigger_id, entry, TEST_READ)
                    self._decide_trigger(trigger_id, state=TEST_READ_STATE)
                    return True, None
            if not is_enabled(THREAT_HUNT_WORKFLOW_ID):
                return not_started(NOT_ON)
            if not keys:
                return not_started(NO_KEYS.get(kind, NO_KEY))
            if open_case_holding(finding_id):
                return not_started(ON_OPEN_CASE)  # the merge path decides it
            lead = insider_lead.lead_for(finding_id, finding, kind, entry)
            if self._attach_if_hunting(finding, keys, trigger_id, entry):
                return True, None
            closed = None
            if kind == "decoy":
                held, closed = self._attach_by_bait(finding, keys, trigger_id, entry)
                if held:
                    return True, None
            if kind == "decoy" and self._attach_if_covered(
                finding, keys, trigger_id, entry
            ):
                return True, None
            if kind == "decoy" and self._attach_by_burst(
                finding, keys, trigger_id, entry
            ):
                return True, None
            readers, teams = _lead_readers(kind)
            if not readers and not teams:
                # Not an unrestricted case: the row goes on as an ordinary finding.
                return not_started(NO_READER)
            _note_lead(trigger_id, entry, None)
            proposal = lead["proposal"]
            return False, Lead(
                kind=kind,
                entry=entry,
                keys=keys,
                hypothesis=proposal["hypothesis"],
                subjects=proposal["hypothesis_subjects"],
                readers=readers,
                reader_teams=teams,
                why=f"The {kind} lead list opened this: its {_matched(entry)} matched"
                + (f". {closed[1]}" if closed else ""),
                link_to=closed[0] if closed else None,
                link_note=closed[1] if closed else None,
            )
        except Exception as e:
            logger.error(
                "Failed to check finding %s against the lead list; leaving queued: %s",
                finding_id,
                e,
            )
            if entry is not None:
                _note_lead(trigger_id, entry, CHECK_FAILED)
            return True, None

    def _join_lead_case(
        self,
        case_id: str,
        finding: Dict,
        trigger_id: Optional[int],
        entry: Dict[str, str],
        reason: str,
        keys: List[str],
        then: Optional[Callable[[], Dict]] = None,
    ) -> Optional[bool]:
        """Attach a lead's finding to ``case_id``, write its ``lead`` entry and
        decide the row merged; a decoy read's step is then due on the case.
        ``then``, once attached, returns more for the ``lead`` entry.
        False when the attach failed (the row stays queued); None when the case
        closed since (the lead goes on as if it had matched none)."""
        finding_id = finding.get("finding_id", "unknown")
        attached = _attach_finding(case_id, finding_id)
        if attached is None:
            return None
        if not attached:
            logger.warning(
                "Finding %s leads to case %s but could not be attached; leaving queued",
                finding_id,
                case_id,
            )
            _note_lead(trigger_id, entry, CHECK_FAILED)
            return False
        _note_lead(trigger_id, entry, None)  # a join is no non-start
        logger.info("Finding %s joined case %s: %s", finding_id, case_id, reason)
        extra = None
        if then is not None:
            try:
                extra = then()
            except Exception as e:
                logger.exception(
                    "Finding %s joined case %s; bait step failed", finding_id, case_id
                )
                extra = {
                    "note": f"The reader could not be made a subject of the hunt: {e}"
                }
        try:
            _record_case_activity(
                case_id, *_lead_activity(entry, finding_id, True, keys, extra)
            )
        except Exception:
            logger.exception(
                "Finding %s joined case %s but could not note it", finding_id, case_id
            )
        if entry["kind"] == "decoy":
            # Filed under the case's own decoy hunt run.
            self._steps_due.append((case_id, None, finding, entry, keys, True))
        self._count_dedup_prevented()
        self._decide_trigger(
            trigger_id, state="merged", reason=reason, merged_into=case_id
        )
        return True

    def _attach_if_hunting(
        self,
        finding: Dict,
        keys: List[str],
        trigger_id: Optional[int],
        entry: Dict[str, str],
    ) -> bool:
        """Put a lead on the restricted case of its kind whose hunt is already
        running on one of its keys, and start nothing. True: the row is not
        launching (a failed read or attach leaves it queued). Asked again at
        launch, so two leads on one key in one drain start one hunt."""
        from core.auth.permissions import builtin_reader, case_restricted
        from core.decoys import bait_of
        from core.memory.prior_hunts import list_prior_hunts
        from core.storage.models import Case

        finding_id = finding.get("finding_id", "unknown")
        try:
            # A Case this lead was taken off is not one to rejoin. A failed
            # read leaves it queued: attaching would also clear the removal.
            removed = _removed_from(finding_id) if finding.get("finding_id") else set()
            if bait_of(entry.get("decoy")):
                removed |= _reader_removed_from(keys)
            # The built-in reader: a restricted run is what this must see.
            with builtin_reader():
                hunts = list_prior_hunts(keys)["in_flight"]
                with get_db_manager().session_scope() as session:
                    case_id = next(
                        (
                            h["case_id"]
                            for h in hunts
                            if h["matched_keys"]
                            and h["case_id"]
                            and h["case_id"] not in removed
                            and (case := session.get(Case, h["case_id"])) is not None
                            and case_restricted(case)
                            # A lead joins only a hunt of its own kind.
                            and _case_lead_kind(case) == entry["kind"]
                        ),
                        None,
                    )
        except Exception as e:
            logger.error(
                "Failed to read hunts on %s for finding %s; leaving queued: %s",
                keys,
                finding_id,
                e,
            )
            _note_lead(trigger_id, entry, CHECK_FAILED)
            return True
        if case_id is None:
            return False
        reason = (
            f"Alert `{finding.get('title') or finding_id}` added: a hunt on "
            f"{', '.join(keys)} is already running"
        )
        joined = self._join_lead_case(case_id, finding, trigger_id, entry, reason, keys)
        if joined:
            self._link_bait_case(case_id, finding, keys, entry)
        return joined is not None

    def _bait_links(self, finding: Dict, keys: List[str], entry: Dict) -> bool:
        """Whether this read may link readers by its bait: tied to a planted
        decoy, by no reader noisy for it (#7592). Raises on a failed read."""
        from core.decoys import bait_of
        from core.workflows.insider_lead import decoy_noisy

        if entry.get("kind") != "decoy" or not bait_of(entry.get("decoy")):
            return False
        return not set(keys) & set(decoy_noisy(entry, entry["decoy"]))

    def _link_bait_case(
        self, case_id: str, finding: Dict, keys: List[str], entry: Dict
    ) -> None:
        """A read that joined its reader's own hunt: link that Case to the
        bait's, both ways, with the bait and both times. Never raises."""
        try:
            if not self._bait_links(finding, keys, entry):
                return
            b = _bait_case(entry, keys, finding.get("finding_id"), exclude=case_id)
            if b is None or b.known:
                return
            _link_cases(
                case_id,
                b.case_id,
                _bait_note(b.bait, keys, _read_at(finding), entry, b),
            )
        except Exception as e:
            logger.warning("Failed to link case %s by its bait", case_id, exc_info=True)
            _record_failure(
                case_id,
                f"Could not link to the case holding the same planted bait: {e}",
                {"finding_id": finding.get("finding_id")},
            )

    def _attach_by_bait(
        self,
        finding: Dict,
        keys: List[str],
        trigger_id: Optional[int],
        entry: Dict[str, str],
    ) -> tuple[bool, Optional[tuple[str, str]]]:
        """A read of a planted bait by a new reader joins the open decoy Case
        holding an earlier read of it (#7592): ``(True, None)``, or held queued
        while that Case's hunt is starting. ``(False, (closed case, note))``
        when the newest such Case is closed: the new Case links to it.
        ``(False, None)``: no bait join. Raises on a failed read."""
        if not self._bait_links(finding, keys, entry):
            return False, None
        b = _bait_case(entry, keys, finding.get("finding_id"))
        if b is None or b.known:
            return False, None
        note = _bait_note(b.bait, keys, _read_at(finding), entry, b)
        if not b.open:
            return False, (b.case_id, f"{note} {b.case_id} is closed.")
        if self._hunt_starting(b.case_id):
            _note_lead(trigger_id, entry, BAIT_WAIT)
            return True, None

        def then() -> Dict:
            added = self._add_reader(b.case_id, keys, finding, entry, note)
            if added == "listed":
                return {
                    "bait": b.bait,
                    "listed": True,
                    "note": f"{note} Listed, not a subject: the hunt already has "
                    f"{MAX_BAIT_SUBJECTS} readers.",
                }
            if added == "hunt":
                return {
                    "bait": b.bait,
                    "note": f"{note} A hunt starts on this case for {', '.join(keys)}.",
                }
            return {
                "bait": b.bait,
                "note": f"{note} Added as a subject of the running hunt.",
            }

        reason = (
            f"Alert `{finding.get('title') or finding.get('finding_id')}` added: "
            f"it read the planted bait {b.bait}, read earlier on this case"
        )
        joined = self._join_lead_case(
            b.case_id, finding, trigger_id, entry, reason, keys, then
        )
        return joined is not None, None

    def _attach_by_burst(
        self,
        finding: Dict,
        keys: List[str],
        trigger_id: Optional[int],
        entry: Dict[str, str],
    ) -> bool:
        """A read of a decoy that is not planted, past its hour's first
        ``BURST_READERS`` readers, is listed on the newest of their Cases and
        starts nothing (#7593); past ``BURST_LISTED`` listed reads it is only
        counted there. True: the row is not launching. Raises on a failed read."""
        from core.decoys import bait_of

        decoy = entry.get("decoy")
        if entry.get("kind") != "decoy" or not decoy or bait_of(decoy):
            return False
        b = _burst_case(decoy, keys, finding.get("finding_id"))
        if b is None:
            return False
        at = _read_at(finding, utcnow().isoformat() + "Z")
        if b.listed >= BURST_LISTED:
            _note_lead(trigger_id, entry, None)
            # Counted once the row is decided, so a row left queued is not counted twice.
            if self._decide_trigger(
                trigger_id,
                state="merged",
                reason=BURST_REASON,
                merged_into=b.case_id,
                attached=False,
            ):
                _note_burst(b.case_id, decoy, b.hour, keys, at, listed=False)
            return True

        def then() -> Dict:
            try:
                _note_burst(b.case_id, decoy, b.hour, keys, at, listed=True)
            except Exception:
                logger.exception("burst read not counted on %s", b.case_id)
            return {
                "listed": True,
                "burst": b.hour,
                "note": f"Listed, not a subject: {decoy} already had "
                f"{BURST_READERS} readers with hunts of their own this hour.",
            }

        reason = (
            f"Alert `{finding.get('title') or finding.get('finding_id')}` added: "
            f"{BURST_REASON}, {BURST_READERS} readers of {decoy} this hour already "
            "have hunts; later readers are listed on this case"
        )
        joined = self._join_lead_case(
            b.case_id, finding, trigger_id, entry, reason, keys, then
        )
        return joined is not None

    def _live_hunt(self, session: Any, case_id: str) -> tuple[Any, Any]:
        """``(live run, live Investigation)`` of the threat hunt on ``case_id``."""
        from core.workflows.decoy_readers import live_hunt

        return live_hunt(session, case_id)

    def _hunt_starting(self, case_id: str) -> bool:
        """The Case's hunt is claimed and its run has not yet begun, or begun
        with nothing yet to take a note. Raises on a failed read."""
        from sqlalchemy import text

        with get_db_manager().session_scope() as session:
            run, inv = self._live_hunt(session, case_id)
            if run is None:
                return inv is not None and inv.status != "assigned"
            return not session.execute(
                text(
                    "SELECT 1 FROM agent_events WHERE run_id = CAST(:r AS uuid) LIMIT 1"
                ),
                {"r": run.run_id},
            ).first()

    def _add_reader(
        self,
        case_id: str,
        keys: List[str],
        finding: Dict,
        entry: Dict[str, str],
        note: str,
    ) -> str:
        """Make ``keys`` subjects of the decoy hunt on ``case_id`` (#7592), the
        claims a decoy lead on them would put up: ``subject``, added to the
        live run's ``hypothesis_subjects`` with one ``note`` directive saying
        ``note``, or to a hunt assigned and not yet launched; ``listed`` when
        that would take the hunt past ``MAX_BAIT_SUBJECTS`` keys; ``hunt`` when
        the Case's hunt has ended, and a new one on ``keys`` is due on it. The
        burst of #7593 calls this to promote a listed reader. Raises on a
        failed read or write."""
        from core.agents.directives import RunAlreadyEnded
        from core.workflows.decoy_readers import (
            add_to_live_run,
            merged_subjects,
            reader_claims,
        )

        proposal, new = reader_claims(finding, entry, keys)
        if not new:
            return "listed"

        with get_db_manager().session_scope() as session:
            run, inv = self._live_hunt(session, case_id)
            if run is not None:
                try:
                    added = add_to_live_run(session, run, new, note, ORCHESTRATOR_ACTOR)
                except RunAlreadyEnded:
                    session.rollback()
                    return self._hunt_due(case_id, finding, entry, keys, proposal)
                return "subject" if added else "listed"
            if inv is not None and inv.status == "assigned":
                # Not yet launched: its workdir is what the launch reads.
                inv_id = inv.investigation_id
                asked = statements_of(self.workdir.read_file(inv_id, "hypotheses.txt"))
                held = self._read_sidecar_json(inv_id, "hypothesis_subjects.json")
                subjects = merged_subjects(held if isinstance(held, dict) else {}, new)
                if subjects is None:
                    return "listed"
                self.workdir.write_file(
                    inv_id,
                    "hypotheses.txt",
                    "\n".join(asked + [c for c in new if c not in asked]),
                )
                self.workdir.write_file(
                    inv_id, "hypothesis_subjects.json", json.dumps(subjects)
                )
                return "subject"
            if inv is not None:
                # Claimed, no run yet: the join's pre-check holds this; past it,
                # a hunt of its own once that one ends would race. List it.
                return "listed"
        return self._hunt_due(case_id, finding, entry, keys, proposal)

    def _hunt_due(
        self, case_id: str, finding: Dict, entry: Dict, keys: List[str], proposal: Dict
    ) -> str:
        """A threat hunt on ``keys`` due on ``case_id``, started after this pass.
        One hunt per Case: a later reader joins the one already due, up to the
        cap, else is ``listed``."""
        for i, (due_case, first, held, asked) in enumerate(self._hunts_due):
            if due_case != case_id:
                continue
            subjects = {
                **asked["hypothesis_subjects"],
                **proposal["hypothesis_subjects"],
            }
            if len({k for ks in subjects.values() for k in ks}) > MAX_BAIT_SUBJECTS:
                return "listed"
            lines = statements_of(asked["hypothesis"])
            more = [c for c in statements_of(proposal["hypothesis"]) if c not in lines]
            self._hunts_due[i] = (
                case_id,
                first,
                list(dict.fromkeys(held + keys)),
                {
                    "hypothesis": "\n".join(lines + more),
                    "hypothesis_subjects": subjects,
                },
            )
            return "hunt"
        self._hunts_due.append((case_id, finding, keys, proposal))
        return "hunt"

    async def _start_hunts_due(self) -> None:
        """Start each hunt ``_add_reader`` found due on a Case whose hunt had
        ended. Never raises: the read is on the Case either way."""
        due, self._hunts_due = self._hunts_due, []
        for case_id, finding, keys, proposal in due:
            try:
                inv = await self._create_investigation(
                    workflow_id=THREAT_HUNT_WORKFLOW_ID,
                    findings=[finding],
                    trigger_type=DECOY_TRIGGER,
                    priority=intake_severity_band(
                        "detection", finding_severity=finding.get("severity")
                    ),
                    case_id=case_id,
                    hypothesis=proposal["hypothesis"],
                    hypothesis_subjects=proposal["hypothesis_subjects"],
                    trigger_reason=f"A new reader of the case's planted bait: {', '.join(keys)}",
                )
                if inv is None:
                    raise RuntimeError("the hunt was not saved")
            except Exception as e:
                logger.exception("no bait hunt started on %s", case_id)
                await asyncio.to_thread(
                    _record_failure,
                    case_id,
                    f"Could not start a hunt on {', '.join(keys)}, a new reader of "
                    f"the planted bait: {e}",
                    {"finding_id": finding.get("finding_id")},
                )

    def _attach_if_covered(
        self,
        finding: Dict,
        keys: List[str],
        trigger_id: Optional[int],
        entry: Dict[str, str],
    ) -> bool:
        """A decoy lead on subjects a decoy hunt recently concluded: attach it to
        the newest such Case and start nothing. Only coverage from runs on Cases
        with a decoy ``lead`` entry counts; any subject due starts the hunt on all.
        True: the row is not launching. Raises on a failed read."""
        from sqlalchemy import String, cast

        from core.auth.permissions import builtin_reader
        from core.decoys import bait_of
        from core.memory.hunt_coverage import due_at
        from core.storage.models import Case, WorkflowRun
        from core.storage.models.episodic import EpisodicCoverageEntry as E

        finding_id = finding.get("finding_id", "unknown")
        removed = _removed_from(finding_id) if finding.get("finding_id") else set()
        if bait_of(entry.get("decoy")):
            removed |= _reader_removed_from(keys)
        run_case = WorkflowRun.trigger_context["case_id"].astext
        with builtin_reader(), get_db_manager().session_scope() as session:
            # A hunt entry's Case is its run's; a Case entry names its Case; a
            # reopen entry names none and counts wherever it lands.
            rows = [
                (
                    row,
                    run
                    or (
                        row.investigation_id
                        if row.investigation_kind == "case"
                        else None
                    ),
                )
                for row, run in session.execute(
                    select(E, run_case)
                    .outerjoin(
                        WorkflowRun, WorkflowRun.run_id == cast(E.run_id, String)
                    )
                    .where(E.key.in_(keys))
                    .order_by(E.concluded_at.desc(), E.id.desc())
                )
            ]
            cases = list(
                session.scalars(
                    select(Case).where(Case.case_id.in_({c for _, c in rows if c}))
                )
            )
            decoy = {c.case_id: c for c in cases if _case_lead_kind(c) == "decoy"}
            by_key: Dict[str, List[Any]] = {key: [] for key in keys}
            for row, case_id in rows:
                if case_id in decoy or row.method == "reopen":
                    by_key[row.key].append(row)
            due = [due_at(key, by_key[key]) for key in keys]
            if not decoy or any(until is None for until in due):
                return False
            newest = max(
                (c for c in decoy.values() if c.case_id not in removed),
                key=lambda c: c.created_at,
                default=None,
            )
        if newest is None:
            return False
        until = min(due)
        reason = f"covered until {until.date().isoformat()}"
        joined = self._join_lead_case(
            newest.case_id, finding, trigger_id, entry, reason, keys
        )
        return joined is not None

    def _open_case_matched(self, row: Dict) -> Optional[str]:
        """The newest open Case a queued detection matches, or None. Never raises."""
        if row.get("kind") != "detection":
            return None
        try:
            finding = self._hydrate_detection_finding(row)
            matches = _matching_cases(finding, open=True) if finding else []
            # A Case the alert was taken off is not what an expiry may name.
            if finding and finding.get("finding_id") and matches:
                removed = _removed_from(finding["finding_id"])
                matches = [m for m in matches if m.case_id not in removed]
        except Exception:
            logger.warning(
                "Failed to match expiring row %s", row.get("id"), exc_info=True
            )
            return None
        return matches[0].case_id if matches else None

    def _merge_if_overlaps(
        self,
        finding: Dict,
        trigger_id: Optional[int],
        links: Optional[List[CaseMatch]] = None,
    ) -> bool:
        """True when this row is not launching this tick (merged, or held).

        Open Cases the finding matches without attaching (an IP that was only a
        destination there, or whose role was never recorded) are added to
        ``links``, for the new Case to link to once it exists.

        A failed read or attach is not a merge: no ``dedup_prevented`` bump, no
        ``_decide_trigger``. Returning True still skips launch so the row
        stays ``queued`` and the next tick retries.

        A finding already on a not-closed Case merges into it (#2245), and so
        does one that matches an open Case's entities (``matching_cases``) as a
        source, hash or hostname, whether or not that Case's run has finished. A closed Case does not
        count: the finding reopens.
        """
        finding_id = finding.get("finding_id", "unknown")
        try:
            holding = open_case_holding(finding_id)
        except Exception as e:
            logger.error(
                "Failed to read open cases for finding %s; leaving queued: %s",
                finding_id,
                e,
            )
            return True
        if holding:
            self._count_dedup_prevented()
            self._decide_trigger(
                trigger_id,
                state="merged",
                reason="finding_on_open_case",
                merged_into=holding,
            )
            return True

        try:
            # A Case a person took this finding off is not a match: the next
            # match, or none, and the finding launches as it would unmatched.
            removed = _removed_from(finding_id)
            matches = [
                m
                for m in _matching_cases(finding, open=True)
                if m.case_id not in removed
            ]
        except Exception as e:
            logger.error(
                "Failed to match finding %s to open cases; leaving queued: %s",
                finding_id,
                e,
            )
            return True
        match = next((m for m in matches if m.attaches), None)
        if match is None:
            if links is not None:
                links += matches[:MAX_OPEN_LINKS]
            return False
        attached = _attach_finding(match.case_id, finding_id)
        if attached is None:
            # Closed since intake chose it: unmatched, and the new case links to it.
            if links is not None:
                links += [match, *(m for m in matches[:MAX_OPEN_LINKS] if m != match)]
            return False
        if not attached:
            logger.warning(
                "Finding %s matches case %s but could not be attached; leaving queued",
                finding_id,
                match.case_id,
            )
            return True
        logger.info(
            "Finding %s attached to case %s, %s",
            finding_id,
            match.case_id,
            _link_note(match),
        )
        # The merge stands whatever happens below: the finding is on the Case.
        review = self._queue_review_if_new(match.case_id, finding)
        for what, write in (
            (
                "note it on the case",
                lambda: _record_merge_activity(match.case_id, finding, match, review),
            ),
            (
                "tell the people on it",
                lambda: _notify_joined(match.case_id, finding, match),
            ),
        ):
            try:
                write()
            except Exception as e:
                logger.exception(
                    "Finding %s merged into case %s but could not %s",
                    finding_id,
                    match.case_id,
                    what,
                )
                if what == "note it on the case":
                    _record_failure(
                        match.case_id,
                        f"Alert `{finding.get('title') or finding_id}` was added "
                        f"({_link_note(match)}) but its note could not be written: {e}",
                        {"finding_id": finding_id, "matched_key": match.key},
                    )
        self._count_dedup_prevented()
        self._decide_trigger(
            trigger_id,
            state="merged",
            reason="entity_on_open_case",
            merged_into=match.case_id,
        )
        return True

    def _queue_review_if_new(
        self, case_id: str, finding: Dict, ticket_priority: Optional[str] = None
    ) -> Optional[str]:
        """Raise the Case's priority to the merged alert's, and queue a second look
        when the alert is a new detection there, raised it, or brought the alerts
        since the last run to ``case_review_threshold`` with the Case doubled. A
        ``ticket_priority`` (the alert named the Case's ticket) always queues one, at
        that priority. Why it was queued, or None. Never raises: the merge stands
        either way."""
        finding_id = finding.get("finding_id", "unknown")
        reasons = ["ticket named"] if ticket_priority else []
        try:
            if not _repeats_a_detection(case_id, finding):
                reasons.append("new detection")
        except Exception:
            logger.exception(
                "Finding %s merged into case %s but its rule could not be compared",
                finding_id,
                case_id,
            )
        try:
            if _raise_case_priority(case_id, finding.get("severity")):
                reasons.append("severity above the Case")
        except Exception:
            logger.exception(
                "Finding %s merged into case %s but could not raise the case priority",
                finding_id,
                case_id,
            )
        try:
            unread = self._unread_due(case_id, finding_id)
            if unread is not None:
                reasons.append(
                    f"{unread} alert{'' if unread == 1 else 's'} since the last run"
                )
        except Exception:
            logger.exception(
                "Finding %s merged into case %s but its unread alerts could not be counted",
                finding_id,
                case_id,
            )
        if not reasons:
            return None
        try:
            from core.storage.intake_queue import queue_case_review

            with get_db_manager().session_scope() as session:
                _, skipped = queue_case_review(
                    session,
                    case_id,
                    [finding_id],
                    (
                        intake_severity_band("case", priority=ticket_priority)
                        if ticket_priority
                        else intake_severity_band(
                            "detection", finding_severity=finding.get("severity")
                        )
                    ),
                    route=lambda: _route_workflow(finding),
                )
        except Exception:
            logger.exception(
                "Finding %s merged into case %s but its review could not be queued",
                finding_id,
                case_id,
            )
            return None
        # A route skipped choosing the review's workflow rides in the merge note.
        review = "; ".join([" and ".join(reasons), *skipped])
        logger.info(
            "Queued a review of case %s for finding %s: %s", case_id, finding_id, review
        )
        return review

    def _unread_due(self, case_id: str, finding_id: str) -> Optional[int]:
        """Alerts since the Case's last run when they call for a review on volume,
        else None. The joining alert counts: its ledger row is decided after."""
        from core.cases.case_records_service import review_volume_due

        threshold = self._live_setting(
            "case_review_threshold", int, self.config.case_review_threshold
        )
        with get_db_manager().session_scope() as session:
            return review_volume_due(session, case_id, threshold, [finding_id])

    def _count_dedup_prevented(self) -> None:
        self.stats["dedup_prevented"] += 1
        if _dedup_prevented is not None:
            _dedup_prevented.add(1)

    async def _propose_steps(self) -> None:
        """The decoy step rule for each read that opened or joined a hunt
        (``core.workflows.decoy_steps``). Never raises: a read may lose its
        step, never its hunt."""
        import anyio

        from core.workflows.decoy_steps import propose

        due, self._steps_due = self._steps_due, []
        for case_id, run_id, finding, entry, keys, joined in due:
            try:
                await anyio.to_thread.run_sync(
                    propose, case_id, run_id, finding, entry, keys, joined
                )
            except Exception:  # noqa: BLE001 — the hunt goes on either way
                logger.exception("no decoy step proposed on %s", case_id)

    async def _process_intake_row(self, row: Dict, shutdown_event: asyncio.Event):
        try:
            await self._process_intake(row, shutdown_event)
        finally:
            await self._start_hunts_due()
            await self._propose_steps()

    async def _process_intake(self, row: Dict, shutdown_event: asyncio.Event):
        kind = row.get("kind")
        trigger_id = row.get("id")
        if kind in ("case_review", "human_ask", "schedule") and (
            await self._dropped_for_closed_case(row)
        ):
            return
        if kind == "detection":
            finding = (
                row["_finding"]
                if "_finding" in row
                else self._hydrate_detection_finding(row)
            )
            if finding is None:
                logger.warning(
                    "intake row %s has no finding to launch; leaving queued", trigger_id
                )
                return
            if await self._explained_by_emulation(row, finding):
                return
            if "_lead" in row:
                lead = row["_lead"]
            else:
                held, lead = self._lead_or_attach(finding, trigger_id)
                if held:
                    return
            # An earlier row this drain may have started the hunt on its keys.
            if lead is not None and self._attach_if_hunting(
                finding, lead.keys, trigger_id, lead.entry
            ):
                return
            if lead is not None and lead.kind == "decoy":
                try:
                    held, closed = self._attach_by_bait(
                        finding, lead.keys, trigger_id, lead.entry
                    )
                except Exception as e:
                    logger.error(
                        "Failed to check bait for %s; leaving queued: %s", trigger_id, e
                    )
                    return
                if held:
                    return
                # An earlier row this drain may have opened the burst's fifth Case.
                try:
                    if self._attach_by_burst(
                        finding, lead.keys, trigger_id, lead.entry
                    ):
                        return
                except Exception as e:
                    logger.error(
                        "Failed to check burst for %s; leaving queued: %s",
                        trigger_id,
                        e,
                    )
                    return
                if closed and closed[0] != lead.link_to:
                    lead = replace(
                        lead,
                        why=f"The decoy lead list opened this: its "
                        f"{_matched(lead.entry)} matched. {closed[1]}",
                        link_to=closed[0],
                        link_note=closed[1],
                    )
            await self._create_investigation_for_finding(
                finding,
                shutdown_event,
                trigger_id=trigger_id,
                lead=lead,
                ticket=(row.get("payload") or {}).get(jira_readback.ROW_KEY),
                lifo=kind == "detection",
            )
        elif kind == "case_review":
            # Read again: this drain's merges may have added alerts to it.
            payload = _intake_payload(trigger_id)
            if payload is None:
                return
            await self._create_manual_investigation(
                {
                    "case_id": payload.get("case_id"),
                    "finding_ids": payload.get("finding_ids") or [],
                    "workflow_id": payload.get("workflow_id") or FALLBACK_WORKFLOW,
                    "trigger_type": "case_review",
                    "priority": row.get("priority") or "medium",
                },
                shutdown_event,
                trigger_id=trigger_id,
            )
        elif kind in ("schedule", "human_ask"):
            item = dict(row.get("payload") or {})
            item["priority"] = row.get("priority") or item.get("priority") or "medium"
            if kind == "schedule":
                item.setdefault("trigger_type", "scheduled")
            else:
                # Only the daily gaps run hands a run its gap proposals. A person's
                # Emulate (the MITRE analyst) is the one Human Ask with no Case.
                item.pop("gap_proposal_ids", None)
                if item.get("workflow_id") != EMULATE_WORKFLOW:
                    item.pop("no_case", None)
            await self._create_manual_investigation(
                item, shutdown_event, trigger_id=trigger_id
            )
        else:
            logger.warning(f"Unknown intake kind: {kind}")

    async def _explained_by_emulation(self, row: Dict, finding: Dict) -> bool:
        """Settle a row the gate queued as not offered when an emulated step
        explains its finding (#6773). A row a person queued is their later word;
        a check that fails launches as before."""
        from core.detections.inventory import emulated

        if not (row.get("payload") or {}).get(emulated.GATE_KEY):
            return False
        try:
            mark = await emulated.explain(finding)
        except Exception as e:  # noqa: BLE001 - never holds an alert back
            logger.warning(
                "Emulation check failed for %s: %s", finding.get("finding_id"), e
            )
            return False
        if not mark:
            return False
        self._decide_trigger(
            row.get("id"), state="not_offered", reason=emulated.reason_of(mark)
        )
        return True

    async def _create_investigation_for_finding(
        self,
        finding: Dict,
        shutdown_event: asyncio.Event,
        trigger_id: Optional[int] = None,
        lead: Optional[Lead] = None,
        ticket: Optional[str] = None,
        lifo: bool = False,
    ):
        """Create an investigation for a finding, with dedup checks. A ``lead`` (the
        row's, checked before any merge) hunts on its keys in a case of its own. A
        ``ticket`` (the exported one the alert named) takes the place of the entity
        and storm matches: it joins the open case holding it, else opens a case
        linked to the closed one. ``lifo`` (an alert's row) queues its run ahead of hunts.
        """
        # Same band the ranker uses: empty or a name that is not a rating
        # is unknown, not an invented medium. A detection can arrive from
        # Gate 1 or from a live feed hit; neither path invents a medium.
        priority = intake_severity_band(
            "detection", finding_severity=finding.get("severity")
        )

        if lead is not None:
            finding_id = finding.get("finding_id")
            inv = await self._create_investigation(
                workflow_id=THREAT_HUNT_WORKFLOW_ID,
                findings=[finding],
                trigger_type=LEAD_TRIGGERS[lead.kind],
                priority=priority,
                mint_case=CaseSpec(
                    title=_infer_title(finding, THREAT_HUNT_WORKFLOW_ID)[:200],
                    finding_ids=[finding_id] if finding_id else [],
                    priority=priority,
                    readers=lead.readers,
                    reader_teams=lead.reader_teams,
                    note=lead.why,
                    activity=_lead_activity(
                        lead.entry,
                        finding_id,
                        False,
                        lead.keys,
                        {"note": lead.link_note} if lead.link_to else None,
                    ),
                ),
                hypothesis=lead.hypothesis,
                hypothesis_subjects=lead.subjects,
                shutdown_event=shutdown_event,
                trigger_id=trigger_id,
                trigger_reason=lead.why,
                lifo=lifo,
            )
            if inv is not None and lead.link_to:
                try:
                    await asyncio.to_thread(
                        _link_cases, inv["case_id"], lead.link_to, lead.link_note
                    )
                except Exception as e:
                    logger.warning("Failed to link bait case %s", inv["case_id"])
                    await asyncio.to_thread(
                        _record_failure,
                        inv["case_id"],
                        f"Could not link to the bait's closed case {lead.link_to}: {e}",
                        {"finding_id": finding_id},
                    )
            if inv is not None and lead.kind == "decoy":
                self._steps_due.append(
                    (
                        inv["case_id"],
                        inv["run_id"],
                        finding,
                        lead.entry,
                        lead.keys,
                        False,
                    )
                )
            return

        open_links: List[CaseMatch] = []
        if ticket and lead is None:
            held, closed = self._join_ticket_case(finding, trigger_id, ticket)
            if held:
                return
            if closed is not None:
                await self._open_ticket_case(
                    finding, closed, shutdown_event, trigger_id, lifo
                )
                return
        if self._merge_if_overlaps(finding, trigger_id, open_links):
            return
        # Asked again: a storm case may have opened since this row was resolved.
        held, storm = self._join_storm(finding, trigger_id, open_links)
        if held:
            return
        if storm is not None:
            await self._open_storm_case(
                finding, storm.detection, shutdown_event, trigger_id, open_links, lifo
            )
            return

        workflow_id, skipped = await asyncio.to_thread(_route_workflow, finding)
        finding_id = finding.get("finding_id")
        await self._create_investigation(
            workflow_id=workflow_id,
            findings=[finding],
            trigger_type="finding",
            priority=priority,
            mint_case=CaseSpec(
                title=_infer_title(finding, workflow_id)[:200],
                finding_ids=[finding_id] if finding_id else [],
                priority=priority,
                note="; ".join(skipped) or None,
            ),
            shutdown_event=shutdown_event,
            trigger_id=trigger_id,
            open_links=open_links,
            trigger_reason="; ".join(skipped) or None,
            lifo=lifo,
        )

    async def _open_ticket_case(
        self,
        finding: Dict,
        closed: jira_readback.Holder,
        shutdown_event: asyncio.Event,
        trigger_id: Optional[int],
        lifo: bool = False,
    ) -> None:
        """Open a case for an alert that named a closed case's exported ticket: at that
        case's priority, restricted to its readers, linked to it, and holding its own link
        to the issue (written as the case is minted) so the poller reads the ticket."""
        workflow_id, skipped = await asyncio.to_thread(_route_workflow, finding)
        finding_id = finding.get("finding_id")
        note = "; ".join(
            [
                f"The alert named the ticket {closed.ref}, held by {closed.case_id}",
                *skipped,
            ]
        )
        await self._create_investigation(
            workflow_id=workflow_id,
            findings=[finding],
            trigger_type="finding",
            priority=intake_severity_band("case", priority=closed.priority),
            mint_case=CaseSpec(
                title=_infer_title(finding, workflow_id)[:200],
                finding_ids=[finding_id] if finding_id else [],
                priority=closed.priority,
                readers=closed.readers,
                reader_teams=closed.reader_teams,
                note=note,
                ticket=closed,
            ),
            shutdown_event=shutdown_event,
            trigger_id=trigger_id,
            open_links=[CaseMatch(closed.case_id, f"{TICKET_TRIGGER}:{closed.ref}")],
            trigger_reason=note,
            lifo=lifo,
        )

    async def _open_storm_case(
        self,
        finding: Dict,
        d: Detection,
        shutdown_event: asyncio.Event,
        trigger_id: Optional[int],
        open_links: List[CaseMatch],
        lifo: bool = False,
    ) -> None:
        """Open the storm case for this detection hour on one run holding the
        launching finding and every other queued member this drain resolved."""
        peers = []
        for r in self._storm_rows.get(d, []):
            if r.get("id") == trigger_id or not r.get("_finding") or r.get("_decided"):
                continue
            # Asked again, as the launching row was: a case opened earlier this
            # drain may hold its entity, and an entity match wins.
            if self._merge_if_overlaps(r["_finding"], r.get("id")):
                r["_decided"] = True
                continue
            peers.append(r)
        members = [finding, *(r["_finding"] for r in peers)]
        priority = min(
            (
                intake_severity_band("detection", finding_severity=f.get("severity"))
                for f in members
            ),
            key=SEVERITY_BANDS.index,
        )
        # The launching finding's route, as a lone alert's would be.
        workflow_id, skipped = await asyncio.to_thread(_route_workflow, finding)
        note = "; ".join(skipped) or None
        title = (finding.get("title") or "").strip()
        inv = await self._create_investigation(
            workflow_id=workflow_id,
            findings=members,
            trigger_type=STORM_TRIGGER,
            priority=priority,
            mint_case=CaseSpec(
                title=f"Storm: {title} ({d.source}), {_storm_hour(d)}"[:200],
                finding_ids=[f["finding_id"] for f in members if f.get("finding_id")],
                priority=priority,
                note=note,
            ),
            shutdown_event=shutdown_event,
            trigger_id=trigger_id,
            open_links=open_links,
            trigger_reason=note,
            lifo=lifo,
        )
        if inv is None:
            # Not saved: the other members wait for the next drain rather than
            # each retrying the same case now.
            for r in self._storm_rows.get(d, []):
                r["_decided"] = True
            return
        case_id = inv["case_id"]
        logger.info(
            "Opened storm case %s for %s with %d alerts", case_id, d, len(members)
        )
        # _decide_trigger keeps a row queued unless its finding is on the case.
        for r in peers:
            self._decide_trigger(
                r.get("id"), state="merged", reason=STORM_TRIGGER, merged_into=case_id
            )
            r["_decided"] = True
        try:

            def earlier():
                with get_db_manager().session_scope() as session:
                    return earlier_storm_case(session, d, case_id)

            prior = await asyncio.to_thread(earlier)
            if prior:
                await asyncio.to_thread(
                    _link_cases,
                    case_id,
                    prior,
                    f"storms of the same detection, `{title}` ({d.source})",
                )
        except Exception as e:
            logger.warning("Failed to link storm case %s", case_id, exc_info=True)
            await asyncio.to_thread(
                _record_failure,
                case_id,
                f"Could not link to the earlier storm case: {e}",
                {"finding_id": finding.get("finding_id")},
            )

    async def _create_manual_investigation(
        self,
        item: Dict,
        shutdown_event: asyncio.Event,
        trigger_id: Optional[int] = None,
    ):
        """Create an investigation from a manual request."""
        workflow_id = item.get("workflow_id", "incident-response")
        finding_ids = item.get("finding_ids") or []
        case_id = item.get("case_id") or None
        hypothesis = item.get("hypothesis")
        hypothesis_subjects = item.get("hypothesis_subjects")

        findings = [f for f in map(_load_finding, finding_ids) if f]

        mint = None
        # The daily gaps run keeps its record on the run and its detection
        # proposals, and an Emulate on the run's coverage report; every other
        # intake with no case_id gets a Case of its own.
        if not case_id and not item.get("no_case"):
            mint = CaseSpec(
                title=_human_ask_case_title(hypothesis, findings, workflow_id),
                finding_ids=list(finding_ids),
                priority=item.get("priority") or "medium",
            )

        await self._create_investigation(
            workflow_id=workflow_id,
            findings=findings,
            # The intake is shared, so what put the item on it is the item's to say.
            trigger_type=item.get("trigger_type") or "manual",
            priority=item.get("priority", "medium"),
            case_id=case_id,
            mint_case=mint,
            hypothesis=hypothesis,
            hypothesis_subjects=hypothesis_subjects,
            shutdown_event=shutdown_event,
            trigger_id=trigger_id,
            document=item.get("document"),
            gap_proposal_ids=item.get("gap_proposal_ids"),
        )

    async def _create_investigation(
        self,
        workflow_id: str,
        findings: List[Dict],
        trigger_type: str,
        priority: str,
        case_id: Optional[str] = None,
        mint_case: Optional[CaseSpec] = None,
        hypothesis: Optional[str] = None,
        hypothesis_subjects: Optional[Dict[str, List[str]]] = None,
        shutdown_event: Optional[asyncio.Event] = None,
        trigger_id: Optional[int] = None,
        document: Optional[str] = None,
        gap_proposal_ids: Optional[List[str]] = None,
        open_links: Optional[List[CaseMatch]] = None,
        trigger_reason: Optional[str] = None,
        limits: Optional[Dict[str, Any]] = None,
        lifo: bool = False,
    ) -> Optional[Dict]:
        """Core investigation creation logic. The saved record, or None when not saved.

        ``limits`` (max_iterations, max_cost_usd, max_runtime_seconds) replace
        today's for a run started again with the limits it had. ``lifo`` queues the
        run ahead of the queue's others (an alert's)."""
        if mint_case is not None:
            case_id = case_id or mint_case.case_id or _new_case_id()
            mint_case = replace(mint_case, case_id=case_id)
        if findings and not case_id:
            raise ValueError("a run opened on findings needs a case")

        inv_id = f"inv-{utcnow().strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}"
        workdir = self.workdir.create(inv_id)

        state = generate_initial_state(inv_id, workflow_id, case_id, findings)
        self.workdir.write_state(inv_id, state)

        # A run with no hypothesis board (anything not hunt-like) reads its goal
        # only from the brief. An unknown workflow or kind keeps today's no-goal
        # brief here; enqueue is where it is refused.
        goal = None
        if hypothesis:
            try:
                if not is_hunt_like(self._declared_run_kind(workflow_id)):
                    goal = hypothesis
            except ValueError:
                pass

        self.workdir.write_file(
            inv_id,
            "context.md",
            generate_initial_context(
                findings,
                case_id,
                document,
                goal=goal,
                # A decoy read can be staged to draw a hunt: no description.
                metadata_only=trigger_type == DECOY_TRIGGER,
            ),
        )
        # What this run is about, so the harness's keyed read has something to ask
        # on. Written even when empty: an investigation whose findings name no
        # entity asked nothing rather than being handed keys nobody minted.
        self.workdir.write_file(
            inv_id, "recall_keys.json", json.dumps(finding_entity_keys(findings))
        )
        # Beside the context and read back the same way at enqueue: what the hunt was
        # opened to test reaches its board as a hypothesis, not as prose in the brief.
        if hypothesis:
            self.workdir.write_file(inv_id, "hypotheses.txt", hypothesis)
        # What each of those claims is about, keyed by the claim. Stated by the
        # caller or absent: nothing here reads a finding and guesses, because a
        # guessed subject and a stated one are the same bytes downstream, and a
        # Verdict recalled under an entity that was never in the claim is worse
        # than one recalled under nothing.
        if hypothesis and hypothesis_subjects:
            self.workdir.write_file(
                inv_id, "hypothesis_subjects.json", json.dumps(hypothesis_subjects)
            )
        # The daily gaps run's proposals, read back at enqueue onto the run's
        # trigger_context, where a rule the run saves finds the gap it answers.
        if gap_proposal_ids:
            self.workdir.write_file(
                inv_id, GAP_PROPOSALS_FILE, json.dumps(list(gap_proposal_ids))
            )
        # The shadow run's one hypothesis, derived here where the finding is in
        # hand and read back at enqueue, which sees only ids. Only a detection
        # finding gets a shadow; a manual or scheduled run has nothing to adjudicate.
        if trigger_type == "finding" and is_enabled(SHADOW_WORKFLOW_ID):
            try:
                line = _shadow_hypothesis(findings)
            except (
                Exception
            ) as exc:  # noqa: BLE001 — an odd finding costs the shadow, not intake
                logger.warning("no shadow hypothesis for %s: %s", inv_id, exc)
                line = ""
            self.workdir.write_file(inv_id, SHADOW_HYPOTHESIS_FILE, line)

        shutting_down = shutdown_event is not None and shutdown_event.is_set()

        # Start root investigation span — will be the parent for all agent spans
        _inv_span = None
        _tp = ""
        try:
            if _tracer is not None:
                _inv_span = _tracer.start_span(
                    "investigation",
                    kind=SpanKind.INTERNAL,
                    attributes={
                        "vigil.investigation.id": inv_id,
                        "vigil.investigation.workflow_id": workflow_id,
                        "vigil.investigation.trigger_type": trigger_type,
                        "vigil.investigation.priority": priority,
                        "vigil.investigation.finding_count": len(findings),
                    },
                )
                _tp_carrier: Dict = {}
                inject_traceparent(_tp_carrier)
                _tp = _tp_carrier.get("traceparent", "")
        except Exception:
            pass

        inv_record = {
            "investigation_id": inv_id,
            "case_id": case_id,
            "workflow_id": workflow_id,
            "trigger_type": trigger_type,
            "trigger_ids": [
                f.get("finding_id") for f in findings if f.get("finding_id")
            ],
            "status": "assigned",
            "workdir": str(workdir),
            "current_step": 1,
            "priority": priority,
            "max_iterations": self._max_iterations(),
            "max_cost_usd": self._max_cost(),
            "max_runtime_seconds": self._max_runtime(),
            **{k: v for k, v in (limits or {}).items() if v is not None},
            "otel_traceparent": _tp,
            "run_id": run_id_for(inv_id),
        }

        saved = self._save_investigation(
            inv_record,
            trigger_id=trigger_id,
            mint_case=mint_case,
            document=document,
            reason=trigger_reason,
        )
        if not saved:
            logger.warning(
                "intake row %s already decided; not launching %s",
                trigger_id,
                inv_id,
            )
            return None

        if mint_case is not None:
            # After the commit, so a failed attach cannot undo the case or the run; before the
            # enqueue, so the SLA exists when a run records its response. The read gate needs a
            # principal, or a restricted case reads as not found and nothing is attached.
            from core.auth.permissions import builtin_reader

            with builtin_reader():
                await asyncio.to_thread(attach_default_sla, case_id)

        _reindex_case(case_id)
        self.stats["investigations_created"] += 1
        if _inv_created is not None:
            _inv_created.add(1)

        try:
            if _inv_span is not None:
                _inv_span.end()
        except Exception:
            pass

        self.workdir.append_log(
            inv_id,
            {
                "event": "investigation_created",
                "workflow_id": workflow_id,
                "trigger_type": trigger_type,
                "finding_count": len(findings),
            },
        )

        logger.info(
            f"Created investigation {inv_id} (workflow={workflow_id}, priority={priority})"
        )

        if trigger_type in ("finding", STORM_TRIGGER) and inv_record.get("case_id"):
            # A storm links by its launching finding; its members share its detection.
            for finding in findings if trigger_type == "finding" else findings[:1]:
                await self._link_related_cases(
                    inv_record["case_id"],
                    finding,
                    open_links or [],
                    # A ticket case links only to the case holding the ticket.
                    entities=not (mint_case and mint_case.ticket),
                )
            # The brief names the closed cases just linked (#7170).
            section = await asyncio.to_thread(
                linked_closed_section, inv_record["case_id"]
            )
            if section:
                brief = self.workdir.read_file(inv_id, "context.md") or ""
                head, notes, tail = brief.rpartition("## Progress Notes")
                self.workdir.write_file(
                    inv_id,
                    "context.md",
                    (
                        f"{head}{section.rstrip()}\n\n{notes}{tail}"
                        if notes
                        else f"{brief}\n{section}\n"
                    ),
                )

        if not self._dry_run() and not shutting_down:
            await self._enqueue_investigation(inv_record, lifo=lifo)
        return inv_record

    async def _pickup_assigned_investigations(self, shutdown_event: asyncio.Event):
        """Re-enqueue assigned investigations after a restart."""
        if self._dry_run() or self._hourly_budget_exhausted():
            return

        for inv in self._get_investigations_by_status("assigned"):
            inv_id = inv.get("investigation_id")
            if not inv_id:
                continue
            # Read fresh: the loop outlives the switch, so off stops the next enqueue.
            self._sync_enabled_from_db()
            cap = self._max_agents()
            if not self._enabled or self._running(cap) >= cap:
                return

            # Killed since the read: nothing to queue.
            if not self._update_investigation_status(
                inv_id, "assigned", ASSIGNED_INVESTIGATION_STATUSES
            ).landed:
                continue
            await self._enqueue_investigation(inv)

    # -------------------------------------------------------------------------
    # Supervision Loop
    # -------------------------------------------------------------------------

    async def _supervision_loop(self, shutdown_event: asyncio.Event):
        """Monitor running agents for stuck/runaway conditions."""
        while not shutdown_event.is_set():
            try:
                # Before anything reads a row: the row is a copy of the ledger,
                # and a supervisor deciding on a stale copy decides on nothing.
                # Paused rows too: a resume or the park TTL's terminal reaches
                # them only here. They are never stale- or cost-checked below.
                projections: Dict[str, Dict[str, Any]] = {}
                for status in STARTED_INVESTIGATION_STATUSES:
                    for inv in self._get_investigations_by_status(status):
                        reconciling = inv.get("investigation_id")
                        if reconciling:
                            read = await self._reconcile(reconciling)
                            if read is not None:
                                projections[reconciling] = read

                waiting = self._get_investigations_by_status("waiting_approval")
                for inv in waiting:
                    w_inv_id = inv.get("investigation_id")
                    if not w_inv_id:
                        continue
                    notified_key = f"approval_notified:{w_inv_id}"
                    if not hasattr(self, "_notified_approvals"):
                        self._notified_approvals: set = set()
                    if notified_key not in self._notified_approvals:
                        self._notified_approvals.add(notified_key)
                        await self._send_notification(
                            w_inv_id,
                            "approval_required",
                            f"Approval required: {w_inv_id}",
                            f"Investigation {w_inv_id} is waiting for human approval of a restricted tool. The run is still running.",
                            "ai_decisions.approve",
                            priority="high",
                        )
                        await self._send_chat_for_notification(
                            w_inv_id,
                            f"Approval required: {w_inv_id}",
                            f"Investigation {w_inv_id} is paused pending human approval. The run is still running.",
                        )

                # A run whose start job was lost has no lease for the worker's
                # sweeper to find: ended here, as a failed enqueue is. About once a
                # minute, since it scans the runs table.
                dry_run = self._dry_run()  # one value per pass
                if (
                    not dry_run
                    and time.monotonic() - self._lost_checked_at >= LOST_CHECK_EVERY
                ):
                    self._lost_checked_at = time.monotonic()
                    try:
                        self._lost_cursor = await end_lost_start_jobs(
                            self._lost_cursor, self._fail_lost_investigation
                        )
                    except Exception:  # noqa: BLE001 - must not skip the checks below
                        logger.exception("ending lost start jobs failed")

                # A run whose worker sealed its terminal in the record but whose
                # report never reached the bridge: delivered from the record.
                if (
                    not dry_run
                    and time.monotonic() - self._reports_checked_at >= LOST_CHECK_EVERY
                ):
                    self._reports_checked_at = time.monotonic()
                    try:
                        await deliver_lost_reports()
                    except Exception:  # noqa: BLE001 - must not skip the checks below
                        logger.exception("delivering lost reports failed")

                # A stop nobody answered in time is ended for its run. Read from the
                # database, so a restart of any process inside the window loses none.
                try:
                    await asyncio.to_thread(escalate_overdue)
                except Exception:  # noqa: BLE001 - must not skip the checks below
                    logger.exception("escalating unanswered stops failed")

                stale_threshold = self._stale_threshold()  # one value per pass
                await self._note_workers()
                # With the record unreadable nothing here is evidence of anything: no
                # status changes until reads recover (the outage is shown on the status).
                reading = _projections._read_failing is False
                executing = (
                    self._get_investigations_by_status("executing") if reading else []
                )

                for inv_dict in executing:
                    if not inv_dict.get("investigation_id"):
                        continue
                    # The run's own record decides, never the row's clocks: a run
                    # nobody holds, then one past its wall limit with the lease renewing.
                    inv_id = inv_dict["investigation_id"]
                    await self._end_if_unheld(
                        run_id_for(inv_id), inv_id, None, stale_threshold, dry_run
                    )
                    await self._end_past_wall(
                        run_id_for(inv_id),
                        inv_id,
                        None,
                        projections.get(inv_id),
                        inv_dict.get("max_runtime_seconds") or self._max_runtime(),
                        stale_threshold,
                        dry_run,
                    )

                # A parked run nobody will take is unheld too.
                if reading:
                    for status in PARKED_INVESTIGATION_STATUSES:
                        for inv_dict in self._get_investigations_by_status(status):
                            inv_id = inv_dict.get("investigation_id")
                            if inv_id:
                                await self._end_if_unheld(
                                    run_id_for(inv_id),
                                    inv_id,
                                    None,
                                    stale_threshold,
                                    dry_run,
                                )

                    # Runs with only a workflow_runs row, under the same rules.
                    await self._supervise_runs(stale_threshold, dry_run)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Supervision loop error: {e}", exc_info=True)

            await self._sleep(shutdown_event, self._loop_interval() // 2)

    # Workers running, from the presence keys. Unreadable is unknown: it changes nothing.
    async def _note_workers(self) -> None:
        running = await workers_running()
        if running is None:
            return
        if not running:
            self._workers_live_since = None
        elif self._workers_live_since is None:
            self._workers_live_since = time.monotonic()

    # A run no worker took: with workers running for a full bound and the run still
    # neither held nor reserved by any of them, its terminal is written as failed
    # (cause no_worker) and its rows follow it. With no worker running nothing is
    # unheld: the run waits, as does one whose start job (its id is the run id) is
    # still queued for a busy worker, or whose job state cannot be read. The
    # terminal is refused unless the database clock agrees.
    # ``inv_id`` is the run's investigation, or None; ``case_id`` is for a run with no
    # investigation, whose notice cannot find its case through one.
    async def _end_if_unheld(
        self,
        run_id: str,
        inv_id: Optional[str],
        case_id: Optional[str],
        stale_threshold: int,
        dry_run: bool,
    ) -> bool:
        since = self._workers_live_since
        if dry_run or since is None or time.monotonic() - since <= stale_threshold:
            return False
        state = await job_state(run_id)
        if state is None or state in QUEUED_JOB_STATES:
            return False
        reason = (
            f"No worker took this run within {stale_threshold}s, "
            "though workers were running"
        )
        written = await asyncio.to_thread(
            force_terminal,
            run_id,
            reason,
            None,
            NO_WORKER,
            "failed",
            float(stale_threshold),
        )
        if not written:
            return False
        logger.warning(
            "supervisor.unheld run_id=%s stale_threshold=%s", run_id, stale_threshold
        )
        label = inv_id or run_id
        await self._note_stuck(
            inv_id,
            case_id,
            f"No worker took: {label}",
            f"{self._named(run_id, inv_id)} was not taken by any worker and has been ended.",
            run_id,
        )
        return True

    # A run past the wall limit its worker holds, plus stale_threshold, with its
    # lease still renewing: the worker's own refusal never came. The figure is the
    # record's (wall_used_ms: from its run event, waits on a person excused), and
    # the limit is the larger of ``base_limit_s`` (the row's) and a grant's; a run
    # with no investigation has no row, so its grant is the limit, and with none it is
    # skipped. A run awaiting a person, an unledgered run and an unreadable record
    # have no figure to act on. Ended through
    # the record (failed, cause runtime_backstop), never by marking the row first:
    # the row follows the terminal, and a run that settled itself first keeps its ending.
    async def _end_past_wall(
        self,
        run_id: str,
        inv_id: Optional[str],
        case_id: Optional[str],
        projection: Optional[Dict[str, Any]],
        base_limit_s: Optional[float],
        stale_threshold: int,
        dry_run: bool,
    ) -> bool:
        if dry_run or not projection or projection.get("status") == "terminal":
            return False
        used_ms = projection.get("wall_used_ms")
        if used_ms is None or projection.get("open_checkpoint"):
            return False
        if _parked_on_a_person(projection):
            return False
        granted_ms = (projection.get("budgets") or {}).get("max_wall_ms") or 0
        limit_s = max(base_limit_s or 0, granted_ms / 1000)
        if not limit_s:
            return False
        used_s = used_ms / 1000
        if used_s <= limit_s + stale_threshold:
            return False
        reason = (
            f"Runtime backstop: ran {used_s:.0f}s against a {limit_s:.0f}s limit "
            f"and the worker did not stop it"
        )
        written = await asyncio.to_thread(
            force_terminal,
            run_id,
            reason,
            None,
            RUNTIME_BACKSTOP,
            "failed",
        )
        if not written:
            return False
        logger.warning(
            "supervisor.runtime_backstop run_id=%s used_s=%.0f limit_s=%.0f "
            "stale_threshold=%s",
            run_id,
            used_s,
            limit_s,
            stale_threshold,
        )
        label = inv_id or run_id
        await self._note_stuck(
            inv_id,
            case_id,
            f"Agent stuck: {label}",
            f"{self._named(run_id, inv_id)} ran {used_s:.0f}s, past its {limit_s:.0f}s "
            "runtime limit, and has been ended.",
            run_id,
        )
        return True

    # The run named in a notice: an investigation by its id, any other run by its own.
    @staticmethod
    def _named(run_id: str, inv_id: Optional[str]) -> str:
        return f"Investigation {inv_id}" if inv_id else f"Run {run_id}"

    # Live runs with no investigation of their own (a hunt, root-cause, compose or
    # adjudicate run, a shadow one too), ended under the investigations' rules. A
    # keyset cursor walks them across passes. Never with the record unreadable.
    async def _supervise_runs(self, stale_threshold: int, dry_run: bool) -> None:
        if dry_run or _projections._read_failing is not False:
            return
        try:
            for _ in range(live_runs.MAX_PAGES):
                page, end, full = await asyncio.to_thread(
                    live_runs.candidates, self._runs_cursor
                )
                self._runs_cursor = end
                for run in page:
                    # A read that failed mid-pass makes the rest evidence of nothing.
                    if _projections._read_failing is not False:
                        return
                    try:
                        await self._supervise_run(run, stale_threshold, dry_run)
                    except Exception:  # noqa: BLE001 - one run must not stop the rest
                        logger.exception("supervising run %s failed", run.run_id)
                if not full:
                    self._runs_cursor = None  # the end: the next pass starts over
                    return
        except Exception:  # noqa: BLE001 - must not skip the checks after it
            logger.exception("supervising runs failed")

    async def _supervise_run(
        self, run: "live_runs.LiveRun", stale_threshold: int, dry_run: bool
    ) -> None:
        if await self._end_if_unheld(
            run.run_id, None, run.case_id, stale_threshold, dry_run
        ):
            return
        # Only a grant in the record limits a run with no investigation.
        projection = await read_projection(run.run_id)
        await self._end_past_wall(
            run.run_id,
            None,
            run.case_id,
            projection,
            None,
            stale_threshold,
            dry_run,
        )

    # What an ending the supervisor itself wrote counts and tells: only for a
    # terminal that landed, never for a refused write or a run already ended.
    async def _note_stuck(
        self,
        inv_id: Optional[str],
        case_id: Optional[str],
        title: str,
        body: str,
        run_id: Optional[str] = None,
    ) -> None:
        self.stats["stuck_agents_killed"] += 1
        if _stuck_agents is not None:
            _stuck_agents.add(1)
        await self._send_notification(
            inv_id,
            "agent_stuck",
            title,
            body,
            "ai_decisions.approve",
            priority="high",
            case_id=case_id,
            run_id=run_id,
        )
        await self._send_chat_for_notification(
            inv_id, title, body, case_id=case_id, run_id=run_id
        )

    # -------------------------------------------------------------------------
    # The run: enqueued here, driven by the agent worker, read back as a projection
    # -------------------------------------------------------------------------

    IN_FLIGHT = IN_FLIGHT_INVESTIGATION_STATUSES

    def _fail_lost_investigation(self, inv_id: str) -> None:
        try:
            self._update_investigation_status(
                inv_id,
                "failed",
                LIVE_INVESTIGATION_STATUSES,
                "Could not enqueue: the start job is no longer queued",
            )
        except Exception:  # noqa: BLE001 - the run is ended either way
            logger.exception("could not fail investigation %s", inv_id)

    def _in_flight(self) -> int:
        try:
            return _count_investigations_in_flight()
        except Exception as e:
            # Unknown reads as full: a failed count must not lift the cap.
            logger.error("Failed to count in-flight investigations: %s", e)
            return self._max_agents()

    def _running(self, cap: int | None = None) -> int:
        """Rows holding a slot by actually running, for admission checks.

        `assigned` rows are excluded: resuming one does not change its
        in-flight count, so gating pickup or intake on `_in_flight()` lets
        stranded `assigned` rows hold every slot forever (#1874). ``cap`` is
        the gate's own read of the cap, so a failure doesn't read it again.
        """
        try:
            return _count_investigations_running()
        except Exception as e:
            # Unknown reads as full: a failed count must not lift the cap.
            logger.error("Failed to count running investigations: %s", e)
            return self._max_agents() if cap is None else cap

    # Asks each in-flight investigation's run (and, with ``every_run``, every other
    # live run) to stop; the rows finish when the runs' terminals are delivered. A
    # run with no record at all has nothing to follow, so its row is ended here.
    def _stop_in_flight(self, reason: str, actor: str, every_run: bool = False) -> int:
        from core.auth.sign_in_runs import in_flight_runs
        from core.workflows.run_cancel import stop_run

        runs = dict(in_flight_runs()) if every_run else {}
        owned: Dict[str, str] = {}
        for status in self.IN_FLIGHT:
            for inv in self._get_investigations_by_status(status):
                if inv_id := inv.get("investigation_id"):
                    owned[run_id_for(inv_id)] = inv_id
        stopped = 0
        for run_id in {*runs, *owned}:
            try:
                answer = stop_run(run_id, reason, actor)
            except Exception:  # noqa: BLE001 - one run must not keep the rest running
                logger.exception("could not stop run %s", run_id)
                continue
            stopped += answer["abort_queued"]
            if answer["recorded"]:
                continue
            if run_id in owned:
                self._update_investigation_status(
                    owned[run_id], "failed", LIVE_INVESTIGATION_STATUSES, reason
                )
            else:
                # No record to derive the Stop from: its ending says it here (#7021).
                stop = reason == EMERGENCY_STOP_REASON
                WorkflowRunService().finalize_run(
                    run_id,
                    status="cancelled",
                    error=reason,
                    ending=(
                        {"stopped_by": actor, EMERGENCY_STOP_MARK: "true"}
                        if stop
                        else None
                    ),
                )
        return stopped

    # Absent and unreadable answer the same, because both mean the run's inputs
    # are not there to be read, and a half-read investigation is not a better one.
    def _read_sidecar_json(self, inv_id: str, filename: str) -> Any:
        held = self.workdir.read_file(inv_id, filename)
        if not held:
            return None
        try:
            return json.loads(held)
        except ValueError:
            logger.warning("%s has an unreadable %s", inv_id, filename)
            return None

    # An empty map rather than None, because a JSON null reaches the agent layer
    # as a value where a missing key reads as unset.
    def _hypothesis_subjects(
        self, inv_id: str, stated: List[str]
    ) -> Dict[str, List[str]]:
        declared = self._read_sidecar_json(inv_id, "hypothesis_subjects.json")
        return {} if declared is None else kept_subjects(declared, stated)

    def _gap_proposal_ids(self, inv_id: str) -> List[str]:
        held = self._read_sidecar_json(inv_id, GAP_PROPOSALS_FILE)
        if not isinstance(held, list):
            return []
        return [i for i in held if isinstance(i, str) and i]

    # normalise_keys carries the absent, the non-list and the unusable to the same
    # empty answer, which is what a run that recalls nothing is.
    def _recall_keys(self, inv_id: str) -> List[str]:
        return normalise_keys(self._read_sidecar_json(inv_id, "recall_keys.json"))

    # WorkflowDefinition.run_kind, including its absent-field default of compose.
    # A missing workflow and a kind outside RUN_KINDS are refused, not coerced:
    # the caller's except marks the investigation failed rather than queueing a
    # run no worker has a loop for.
    def _declared_run_kind(self, workflow_id: str) -> str:
        workflow = self._workflows.get_workflow(workflow_id)
        if workflow is None:
            raise ValueError(f"no such workflow: {workflow_id}")
        declared = workflow.run_kind
        if declared not in RUN_KINDS:
            raise ValueError(f"{workflow_id} declares unknown run_kind {declared!r}")
        return str(declared)

    async def _enqueue_investigation(
        self, inv_record: Dict, lifo: bool = False
    ) -> None:
        inv_id = inv_record["investigation_id"]
        run_id = inv_record.get("run_id") or run_id_for(inv_id)
        # One per line, as the console's run modal sends them. Empty for a workflow
        # that walks phases and has no board to put them on.
        hypotheses = [
            line.strip()
            for line in (
                self.workdir.read_file(inv_id, "hypotheses.txt") or ""
            ).splitlines()
            if line.strip()
        ]
        subjects = self._hypothesis_subjects(inv_id, hypotheses)
        request = {
            # The workflow resolves both layers, so no config path travels beside it.
            "playbook": f"workflow:{inv_record['workflow_id']}",
            "config": "",
            "arch": "",
            "prompt": self.workdir.read_file(inv_id, "context.md") or "",
            "hypotheses": hypotheses,
            "hypothesis_subjects": subjects,
            # What the run opens its episodic read on. A hunt derives its own from
            # the hypotheses being put up; an investigation has none, so its keys
            # are the entities the findings it was opened on carry.
            "recall_keys": self._recall_keys(inv_id),
            # ORCHESTRATOR_MAX_COST and ORCHESTRATOR_MAX_RUNTIME keep their meaning
            # as the ceilings the budget seam refuses the next call at.
            "overrides": {
                "budgets": {
                    # The run's own budgets, set at creation; a record without
                    # them reads today's. The limits check reads the same record.
                    "max_calls": (
                        inv_record.get("max_iterations") or self._max_iterations()
                    ),
                    "max_cost_usd": (
                        inv_record.get("max_cost_usd") or self._max_cost()
                    ),
                    "max_wall_ms": (
                        inv_record.get("max_runtime_seconds") or self._max_runtime()
                    )
                    * 1000,
                }
            },
        }

        # Coverage, finalize_run and the listings read this row. A restart
        # re-enters with the same run id, and a refused write must not stop
        # the job being queued.
        runs = WorkflowRunService()
        row = None
        started_by, principal = _caller(inv_id)
        # A Human Ask whose sign-in ended for a stopping reason starts nothing.
        sid = _sid_of(principal)
        try:
            refused = bool(sid) and sign_ins.ended_for_compromise(sid)
        except Exception:  # noqa: BLE001 - an unreadable row is not a refusal
            logger.warning("could not read the sign-in of %s", inv_id)
            refused = False
        if refused:
            self._update_investigation_status(
                inv_id, "failed", ASSIGNED_INVESTIGATION_STATUSES, sign_ins.STOP_REASON
            )
            return
        # Claimed before anything is queued: a stop issued after queueing cannot
        # reach a run this new. A Kill before the claim keeps its reason, and a
        # claim that could not be read queues nothing; the next pickup tries again.
        if not self._update_investigation_status(
            inv_id, "executing", ASSIGNED_INVESTIGATION_STATUSES, started=True
        ).landed:
            return
        try:
            run_kind = self._declared_run_kind(inv_record["workflow_id"])
            # Loaded once: the row's display name, version and the job's metadata.
            workflow = self._workflows.get_workflow(inv_record["workflow_id"])
            try:
                if runs.get_run(run_id) is None:
                    context: Dict[str, Any] = {
                        "run_kind": run_kind,
                        "hypothesis_subjects": subjects,
                        "hypothesis": "\n".join(hypotheses),
                        "investigation_id": inv_id,
                    }
                    case_id = inv_record.get("case_id")
                    if case_id:
                        context["case_id"] = case_id
                    gap_proposal_ids = self._gap_proposal_ids(inv_id)
                    if gap_proposal_ids:
                        context["gap_proposal_ids"] = gap_proposal_ids
                    _stamp_phases(context, inv_record["workflow_id"], self._workflows)
                    row = runs.begin_run(
                        run_id=run_id,
                        workflow_id=inv_record["workflow_id"],
                        workflow_name=(
                            workflow.name if workflow else inv_record["workflow_id"]
                        ),
                        workflow_source="agent",
                        workflow_version=workflow.version if workflow else None,
                        trigger_context=context,
                        triggered_by=started_by or "orchestrator",
                        triggered_by_principal_id=_principal_of(started_by, principal),
                        sign_in_id=sid,
                    )
                    if row is None:
                        logger.warning("no workflow_runs row for %s", run_id)
                    elif gap_proposal_ids:
                        _note_gap_run(gap_proposal_ids, run_id)
                else:
                    logger.info("run %s already recorded; not rewriting", run_id)
            except Exception as exc:  # noqa: BLE001 — a refused row still enqueues
                logger.warning("no workflow_runs row for %s: %s", run_id, exc)
                row = None

            token, actor, origin, person = _start_principal(
                run_id, run_kind, started_by, principal, inv_record.get("trigger_type")
            )
            if row is not None:
                _record_start(run_id, actor, origin, person, request)
            # A custom agent's manifest and skills ride the job, not the trail entry.
            job = build_start_job(
                run_id,
                run_kind,
                {
                    **request,
                    **await asyncio.to_thread(
                        operator_request,
                        workflow.metadata if workflow else {},
                        run_kind,
                    ),
                },
                enqueued_by=started_by or "orchestrator",
                principal=token,
                actor=actor,
                origin=origin,
                case_id=inv_record.get("case_id"),
            )
            await enqueue_run(job, lifo=lifo)
        except Exception as exc:  # noqa: BLE001 — a queue that refuses is not a crash
            logger.error("could not enqueue %s: %s", inv_id, exc)
            # Otherwise coverage stays "running" for a hunt that never started.
            if row is not None:
                runs.finalize_run(
                    run_id, status="failed", error=f"Could not enqueue: {exc}"
                )
                from core.agents.attribution import note_terminal

                note_terminal(run_id, "failed", "")
            self._update_investigation_status(
                inv_id,
                "failed",
                RUNNING_INVESTIGATION_STATUSES,
                f"Could not enqueue: {exc}",
            )
            return

        logger.info("enqueued investigation %s as run %s", inv_id, run_id)

        # After the real run is queued and its row says so: a shadow that fails
        # must never mark the investigation failed or hold up its transition.
        try:
            await self._enqueue_shadow_adjudication(
                inv_record, request, started_by=started_by, principal=principal
            )
        except Exception as exc:  # noqa: BLE001 — the shadow is best-effort
            logger.error(
                "could not enqueue shadow adjudication for %s: %s", inv_id, exc
            )

    # Shadow mode (#880): one more job over the same finding, on the adjudicate
    # loop, that executes nothing and journals which workflow it would have run.
    # No investigations row and no AIDecisionLog entry: the ledger is its record,
    # and the workflow_runs row is what lets Workflows History and replay reach it.
    async def _enqueue_shadow_adjudication(
        self,
        inv_record: Dict,
        request: Dict[str, Any],
        started_by: Optional[str] = None,
        principal: Optional[str] = None,
    ) -> None:
        if not is_enabled(SHADOW_WORKFLOW_ID):
            return
        if inv_record.get("trigger_type") != "finding":
            return
        inv_id = inv_record["investigation_id"]
        hypothesis = (
            self.workdir.read_file(inv_id, SHADOW_HYPOTHESIS_FILE) or ""
        ).strip()
        if not hypothesis:
            # The definition refuses a run with none stated; nothing here reads the
            # finding back from the DB to invent one.
            logger.info("no shadow hypothesis for %s; no shadow run", inv_id)
            return

        intake_workflow = inv_record["workflow_id"]
        shadow_id = shadow_run_id_for(inv_id)
        # The same brief, budgets and recall keys the real run got, so the two
        # decisions are over the same evidence; only the framing differs.
        shadow = copy.deepcopy(request)
        shadow["playbook"] = f"workflow:{SHADOW_WORKFLOW_ID}"
        shadow["prompt"] = (
            f"{request['prompt']}\n\n## Intake's choice\n\n"
            f"Intake admitted this finding and chose the `{intake_workflow}` "
            "workflow. Decide independently whether the finding is what intake "
            "says it is and which catalogue workflow it warrants; execute nothing."
        )
        shadow["hypotheses"] = [hypothesis]
        # Stated, not guessed: the claim names these very entities.
        # Only keys the start accepts: one it refuses would fail the whole run
        # (#5668). recall_keys keeps them all.
        keys, refused = [], []
        for key in request.get("recall_keys") or []:
            if (why := subject_refusal(key)) is None:
                keys.append(key)
            else:
                refused.append(key)
                logger.info(
                    "shadow run for %s: %s left out of its subjects: %s",
                    inv_id,
                    key,
                    why,
                )
        shadow["hypothesis_subjects"] = {hypothesis: keys} if keys else {}

        runs = WorkflowRunService()
        # A restart re-enqueues assigned investigations; a shadow already on
        # record is not started twice.
        if runs.get_run(shadow_id) is not None:
            logger.info("shadow run %s already recorded; not re-enqueued", shadow_id)
            return
        # Row first, as the API does: an answerable checkpoint needs it to exist.
        # begin_run returns None on a DB failure rather than raising.
        row = runs.begin_run(
            run_id=shadow_id,
            workflow_id=SHADOW_WORKFLOW_ID,
            workflow_name=SHADOW_WORKFLOW_ID,
            workflow_source="agent",
            workflow_version=self._workflows.version_of(SHADOW_WORKFLOW_ID),
            trigger_context={
                "run_kind": "adjudicate",
                "investigation_id": inv_id,
                "intake_workflow_id": intake_workflow,
                "refused_subjects": len(refused),
            },
            triggered_by="orchestrator",
            triggered_by_principal_id=_principal_of(started_by, principal),
        )
        if row is None:
            logger.warning("no workflow_runs row for shadow run %s", shadow_id)

        # The shadow is the system's second opinion, not the person's run.
        token, actor, origin, person = _start_principal(
            shadow_id, "adjudicate", None, None, "finding"
        )
        if row is not None:
            try:
                _record_start(shadow_id, actor, origin, person, shadow)
            except (
                Exception
            ):  # noqa: BLE001 - a refused trail must not leave the row running
                runs.finalize_run(
                    shadow_id,
                    status="failed",
                    error="the action could not be recorded",
                )
                raise
        try:
            job = build_start_job(
                shadow_id,
                "adjudicate",
                # The skills an operator added ride the job, not the trail entry.
                {**shadow, **await asyncio.to_thread(added_request, "adjudicate")},
                enqueued_by=started_by or "orchestrator",
                principal=token,
                actor=actor,
                origin=origin,
            )
            await enqueue_run(job, job_id=shadow_id)
        except Exception as exc:
            # Otherwise the row reads as running forever with no job behind it.
            if row is not None:
                runs.finalize_run(
                    shadow_id, status="failed", error=f"Could not enqueue: {exc}"
                )
                from core.agents.attribution import note_terminal

                note_terminal(shadow_id, "failed", "")
            raise
        logger.info("enqueued shadow adjudication of %s as run %s", inv_id, shadow_id)

    # The ledger is the record and this row is the copy an operator reads, so the
    # copy is reconciled from the projection rather than written alongside it.
    async def _reconcile(self, inv_id: str) -> Optional[Dict[str, Any]]:
        projection = await read_projection(run_id_for(inv_id))
        if projection is None:
            await self._reconcile_unledgered(inv_id)
            return None

        activity = self._record_progress(inv_id, projection)
        # Before a checkpoint or a park: a run that ended while waiting on a person
        # (a stop, say) keeps both in its projection, and its row must still end.
        if projection.get("status") == "terminal":
            outcome = projection.get("outcome")
            reason = projection.get("reason") or ""
            if outcome == "completed":
                await self._complete_investigation(inv_id, reason, projection)
            else:
                self._update_investigation_status(
                    inv_id,
                    "failed",
                    SUPERVISED_INVESTIGATION_STATUSES,
                    reason or str(outcome),
                )
            return projection

        checkpoint = projection.get("open_checkpoint")
        if checkpoint:
            # Only for a row that still takes it: never for a killed or finished run.
            if self._update_investigation_status(
                inv_id, "waiting_approval", SUPERVISED_INVESTIGATION_STATUSES
            ).landed:
                self._raise_run_approval(inv_id, checkpoint)
            return projection

        # A hunt parked without a checkpoint (out of turns or budget) waits on a
        # person: paused, holding no slot, and announced once per park.
        if _parked_on_a_person(projection):
            reason = projection.get("reason") or "Parked"
            write = self._update_investigation_status(
                inv_id, "paused", SUPERVISED_INVESTIGATION_STATUSES, activity=reason
            )
            if write.landed and write.was != "paused":
                await self._notify_parked(inv_id, reason)
            return projection

        # Passed through so the refresh does not wipe what progress just wrote.
        self._update_investigation_status(
            inv_id,
            "executing",
            SUPERVISED_INVESTIGATION_STATUSES,
            activity=activity,
        )
        return projection

    # A run that ended before its ledger opened (a refused spec, a missing workflow)
    # has no projection, only its finalised workflow_runs row (#5669). A row still
    # running is a run not started yet, and a failed read of the agent layer is no
    # answer, so both are left as they are.
    async def _reconcile_unledgered(self, inv_id: str) -> None:
        if _projections._read_failing is not False:
            return
        run = await asyncio.to_thread(WorkflowRunService().get_run, run_id_for(inv_id))
        status = (run or {}).get("status")
        if status not in FINISHED_RUN_STATUSES:
            return
        reason = run.get("reason") or run.get("error") or ""
        if status == "completed":
            await self._complete_investigation(inv_id, reason or None)
        else:
            self._update_investigation_status(
                inv_id, "failed", SUPERVISED_INVESTIGATION_STATUSES, reason or status
            )

    async def _notify_parked(self, inv_id: str, reason: str) -> None:
        title = f"Run paused: {inv_id}"
        body = f"Investigation {inv_id} is paused and waiting on a person: {reason}. The run is still running."
        await self._send_notification(
            inv_id, "run_paused", title, body, "ai_decisions.approve", priority="high"
        )
        await self._send_chat_for_notification(inv_id, title, body)

    # The heartbeat. A failure here is logged loudly on purpose (#147): swallowed
    # quietly, last_activity_at stops moving and the supervisor stale-kills a run
    # that is perfectly healthy. A run parked on a person is not stamped, with or
    # without a checkpoint, so what it spent leaves the hourly window instead of
    # pausing intake until someone answers. The first reconcile after a resume
    # stamps it again. Returns the activity it wrote, for the status refresh to keep.
    def _record_progress(
        self, inv_id: str, projection: Dict[str, Any]
    ) -> Optional[str]:
        activity = None
        try:
            from core.storage.connection import get_db_manager
            from core.storage.models import Investigation

            with get_db_manager().session_scope() as session:
                inv = (
                    session.query(Investigation)
                    .filter_by(investigation_id=inv_id)
                    .with_for_update()
                    .first()
                )
                if inv is None:
                    logger.warning("progress for %s: row not found", inv_id)
                    return None
                # Hunt folds report `iteration`; lead folds report `iterations`.
                counted = projection.get("iterations")
                inv.iteration_count = (
                    projection.get("iteration", 0) if counted is None else counted
                )
                # What a run spent is true on any row; "now doing" only on a live one.
                if inv.status in LIVE_INVESTIGATION_STATUSES and not (
                    _parked_on_a_person(projection) or projection.get("open_checkpoint")
                ):
                    inv.last_activity_at = utcnow()
                    activity = _activity_of(projection) or inv.current_activity
                    inv.current_activity = activity
                # Null is "the gateway priced nothing", which is not zero spent.
                cost = projection.get("cost_usd")
                if cost is not None:
                    inv.cost_usd = float(cost)
        except Exception:
            logger.error("DB update for %s failed", inv_id, exc_info=True)
        return activity

    def _raise_run_approval(self, inv_id: str, checkpoint: Dict[str, Any]) -> None:
        question = checkpoint.get("question") or "Approve this action?"
        raise_for_checkpoint(
            run_id=run_id_for(inv_id),
            checkpoint_id=str(checkpoint.get("checkpoint_id")),
            title=f"Approval required: {inv_id}",
            description=question,
            reason="The investigation parked on a call that needs a human",
            parameters={"investigation_id": inv_id},
        )

    def _hourly_cost(self) -> Optional[float]:
        """Recorded cost of investigations active in the last hour; None if unreadable.

        Keyed on last_activity_at, which every reconcile of an in-flight run
        stamps, so in-flight runs count in full and a finished run drops out an
        hour after its last update. An unpriced run is stored as 0.0 (#985).
        """
        try:
            from core.storage.connection import get_db_manager
            from core.storage.models import Investigation

            cutoff = utcnow() - timedelta(hours=1)
            with get_db_manager().session_scope() as session:
                total = (
                    session.query(func.sum(Investigation.cost_usd))
                    .filter(Investigation.last_activity_at >= cutoff)
                    .scalar()
                )
            return float(total or 0.0)
        except Exception as e:
            logger.error(f"Failed to read hourly cost: {e}")
            return None

    def _live_setting(self, name: str, cast, fallback):
        """One value as saved in ``orchestrator.settings``, else startup config.

        Read live so a saved change (Settings, or an applied INTENT.md
        revision) reaches the running daemon at once.
        """
        try:
            from core.storage.connection import get_db_manager
            from core.storage.models import SystemConfig

            with get_db_manager().session_scope() as session:
                cfg = (
                    session.query(SystemConfig)
                    .filter_by(key="orchestrator.settings")
                    .first()
                )
                if cfg and isinstance(cfg.value, dict):
                    saved = cfg.value.get(name)
                    if saved is not None:
                        return cast(saved)
        except Exception as e:
            logger.warning("Orchestrator %s read failed, using config: %s", name, e)
        return fallback

    def _hourly_cost_limit(self) -> float:
        return self._live_setting(
            "max_total_hourly_cost", float, self.config.max_total_hourly_cost
        )

    def _max_agents(self) -> int:
        return self._live_setting(
            "max_concurrent_agents", int, self.config.max_concurrent_agents
        )

    def _max_iterations(self) -> int:
        return self._live_setting(
            "max_iterations_per_agent", int, self.config.max_iterations_per_agent
        )

    def _max_cost(self) -> float:
        return self._live_setting(
            "max_cost_per_investigation",
            float,
            self.config.max_cost_per_investigation,
        )

    def _max_runtime(self) -> int:
        return self._live_setting(
            "max_runtime_per_investigation",
            int,
            self.config.max_runtime_per_investigation,
        )

    def _dry_run(self) -> bool:
        return self._live_setting("dry_run", bool, self.config.dry_run)

    def _stale_threshold(self) -> int:
        # A value saved below the floor before it existed is read at the floor.
        return max(
            self._live_setting("stale_threshold", int, self.config.stale_threshold),
            STALE_THRESHOLD_FLOOR,
        )

    def _loop_interval(self) -> int:
        return self._live_setting("loop_interval", int, self.config.loop_interval)

    def _hourly_budget_exhausted(self, spent: Any = _UNREAD) -> bool:
        """Gate intake on the rolling hour; logs once per pause/resume transition.
        ``spent`` is the hour's spend when the caller already read it.

        Not a write to _enabled: _sync_enabled_from_db would undo it within 5s.
        """
        if spent is _UNREAD:
            spent = self._hourly_cost()
        limit = self._hourly_cost_limit()
        paused = self._hourly_pause_decision(spent, limit)
        if spent is None:
            return paused
        if paused != getattr(self, "_hourly_paused", False):
            self._hourly_paused = paused
            if paused:
                logger.warning(
                    f"Hourly cost ${spent:.4f} reached limit ${limit:.4f}, pausing intake"
                )
            else:
                logger.info(
                    f"Hourly cost ${spent:.4f} below limit ${limit:.4f}, resuming intake"
                )
        return paused

    def _hourly_pause_decision(self, spent: Optional[float], limit: float) -> bool:
        # Unknown spend reads as over the cap, including on a cold start.
        return spent is None or spent >= limit

    # Its own loop rather than a step of the supervision one: the Distils are not
    # supervising anything, they read terminals and closures the rest of the
    # system has already left behind. Slower than the others because nothing
    # waits on either — memory is read at the start of the next run, so a write
    # that lands minutes later is a write that lands in time.
    async def _distil_loop(self, shutdown_event: asyncio.Event):
        """Turn finished hunts and closed cases into episodic memory (#731, #733)."""
        from core.memory.distil import distil_once

        while not shutdown_event.is_set():
            try:
                # Both on this tick rather than in a loop of its own: neither is
                # supervising anything, both poll for work already finished, and
                # a second loop would be a second interval to keep in step.
                await self._case_distil_tick()

                written = await distil_once()
                if written["investigations"]:
                    logger.info(
                        "Distilled %s investigation(s): %s sightings, %s verdicts, %s gaps",
                        written["investigations"],
                        written["sightings"],
                        written["verdicts"],
                        written["gaps"],
                    )
                # Surfaced here and not only where they happened: one refusal in
                # a log is a line nobody reads, and a tick that wrote nothing
                # because everything failed must not look like a tick with
                # nothing to do.
                if written["refused"] or written["unreadable"] or written["failed"]:
                    logger.warning(
                        "Distil left %s investigation(s) undistilled: "
                        "%s refused, %s unreadable, %s failed",
                        written["refused"] + written["unreadable"] + written["failed"],
                        written["refused"],
                        written["unreadable"],
                        written["failed"],
                    )

            except asyncio.CancelledError:
                break
            except Exception as e:
                # Logged and retried rather than swallowed into a quiet stop: a
                # Distil that dies silently is a memory that reads as empty
                # rather than as broken, and empty is what an entity nobody has
                # looked at also reads as.
                logger.error(f"Distil loop error: {e}", exc_info=True)

            await self._sleep(shutdown_event, self._loop_interval())

    async def _run_retry_loop(self, shutdown_event: asyncio.Event):
        """Run again each case investigation that failed for a passing reason."""
        while not shutdown_event.is_set():
            try:
                # A dry run opens no runs, so a retry would never stop being due.
                if self._enabled and not self._dry_run():
                    settings = get_settings()
                    await self._run_retry_tick(
                        timedelta(seconds=settings.case_run_retry_after_seconds),
                        settings.case_run_retries,
                    )
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Run retry loop error: {e}", exc_info=True)

            await self._sleep(shutdown_event, self._loop_interval())

    async def _indicator_catchup_loop(self, shutdown_event: asyncio.Event):
        """Reconcile existing, hand-opened and drifted Cases into the shared IOC index (#4734).

        Runs whether AutoOps is on or off: intake joins alerts through the index.
        """
        from core.storage.indicator_catchup import catch_up_once

        while not shutdown_event.is_set():
            try:
                started = time.monotonic()
                done = await asyncio.to_thread(catch_up_once)
                if done.reconciled or done.failed:
                    logger.info(
                        "Indicator catch-up: %s reconciled, %s failed, %s skipped in %.2fs",
                        done.reconciled,
                        done.failed,
                        done.skipped,
                        time.monotonic() - started,
                    )
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Indicator catch-up loop error: {e}", exc_info=True)

            await self._sleep(shutdown_event, self._loop_interval())

    async def _run_retry_tick(self, after: timedelta, attempts: int) -> int:
        """Launch again each case investigation that failed for a passing reason,
        or was refused for budget and the key has room again
        (core/cases/run_retry.py), through the same path intake uses, while there
        is capacity and budget."""
        from core.auth.permissions import builtin_reader
        from core.cases.run_retry import budget_room, note_retry, retries_due

        def due():
            room = budget_room()  # one quota read per tick
            with get_db_manager().session_scope() as session:
                return retries_due(session, after, attempts, budget_room=room)

        launched = 0
        for item in await asyncio.to_thread(due):
            cap = self._max_agents()
            if self._running(cap) >= cap:
                break
            if self._hourly_budget_exhausted():
                break
            findings = [
                lift_ai_enrichment(f)
                for f in await asyncio.to_thread(
                    lambda: [_load_finding(i) for i in item["finding_ids"]]
                )
                if f
            ]
            if not findings:
                continue
            await self._create_investigation(
                workflow_id=await self._launchable_workflow(item["workflow_id"]),
                findings=findings,
                trigger_type=item.get("trigger_type") or "finding",
                priority=item["priority"],
                case_id=item["case_id"],
                shutdown_event=self._shutdown_event,
            )

            def note():
                # As the run it notes: Vigil's own, so a restricted case too.
                with builtin_reader(), get_db_manager().session_scope() as session:
                    note_retry(session, item)

            try:
                await asyncio.to_thread(note)
            except Exception:  # noqa: BLE001 — the run launched either way
                logger.warning("could not note the retry on %s", item["case_id"])
            logger.info(
                "Case %s run %s failed (%s); launched again",
                item["case_id"],
                item["run_id"],
                str(item["reason"])[:120],
            )
            launched += 1
        return launched

    async def _launchable_workflow(self, workflow_id: str) -> str:
        """The workflow a run again launches on: its own, else the fallback."""
        # A custom agent turned off or deleted is not a workflow is_enabled sees.
        if not is_enabled(workflow_id) or (
            workflow_id.startswith(f"{AGENT_RUN_PREFIX}{CUSTOM_AGENT_ID_PREFIX}")
            and await asyncio.to_thread(
                _agent_cannot_run, workflow_id.removeprefix(AGENT_RUN_PREFIX)
            )
        ):
            return FALLBACK_WORKFLOW
        return workflow_id

    async def restart_interrupted(self, cases: List[Dict]) -> Dict[str, List[Dict]]:
        """Start again each case's run the emergency Stop interrupted (#7021).

        Called on a person's resume, after it: each launches through the same path
        as a retry, whether or not automatic investigation is on, and never turns
        it on. ``cases`` are ``stop_interrupted``'s. Each run takes its workflow,
        findings, case, starter and limits again. A closed or parked case is
        skipped, and capacity or the hourly budget holds a run back: each is said,
        with why, and nothing is queued for later.
        """
        started: List[Dict] = []
        not_started: List[Dict] = []
        for item in cases:
            said = {
                "case_id": item.get("case_id"),
                "title": item.get("title") or item.get("case_id") or "",
            }
            try:
                new_id, why = await self._restart_one(
                    item.get("investigation_id"),
                    item.get("case_id"),
                    item.get("run_id"),
                )
            except Exception:  # noqa: BLE001 - one run must not keep the rest back
                logger.exception("could not start %s again", item.get("case_id"))
                new_id, why = None, "It could not be started"
            if new_id:
                started.append({**said, "investigation_id": new_id})
            else:
                not_started.append({**said, "reason": why})
        return {"started": started, "not_started": not_started}

    async def _restart_one(
        self, inv_id: Optional[str], case_id: Optional[str], run_id: Optional[str]
    ) -> Tuple[Optional[str], str]:
        """The new investigation's id, or None and why it did not start. What the
        run was asked is read from its row, not the workdir, which the API may not
        share with the daemon."""
        from core.cases.run_retry import IDLE_CASE_STATUSES

        inv = (
            await asyncio.to_thread(self.get_investigation, inv_id) if inv_id else None
        )
        if not inv or not case_id:
            return None, "Its run was not an investigation Vigil can start again"
        status = await asyncio.to_thread(_case_status, case_id)
        if status is None:
            return None, "The case is gone"
        if status in IDLE_CASE_STATUSES:
            return None, f"The case is {status}"
        if self._dry_run():
            return None, "Dry run is on, so no run starts"
        cap = self._max_agents()
        if self._running(cap) >= cap:
            return None, f"At capacity: the limit of {cap} running at once is reached"
        if self._hourly_budget_exhausted():
            return None, "The hourly cost limit is reached"
        finding_ids = inv.get("trigger_ids") or []
        findings = [
            lift_ai_enrichment(f)
            for f in await asyncio.to_thread(
                lambda: [_load_finding(i) for i in finding_ids]
            )
            if f
        ]
        if finding_ids and not findings:
            return None, "Its alerts are no longer on record"
        run = (
            await asyncio.to_thread(WorkflowRunService().get_run, run_id)
            if run_id
            else None
        )
        context = (run or {}).get("trigger_context") or {}
        subjects = context.get("hypothesis_subjects")
        trigger_id = await asyncio.to_thread(_starter_row, inv_id, case_id)
        try:
            record = await self._create_investigation(
                workflow_id=await self._launchable_workflow(inv["workflow_id"]),
                findings=findings,
                trigger_type=inv.get("trigger_type") or "manual",
                priority=inv.get("priority") or "medium",
                case_id=case_id,
                hypothesis=context.get("hypothesis") or None,
                hypothesis_subjects=subjects if isinstance(subjects, dict) else None,
                shutdown_event=self._shutdown_event,
                trigger_id=trigger_id,
                limits={
                    "max_iterations": inv.get("max_iterations"),
                    "max_cost_usd": inv.get("max_cost_usd"),
                    "max_runtime_seconds": inv.get("max_runtime_seconds"),
                },
            )
        finally:
            # The copy only carries the starter: unlaunched, it must not launch later.
            self._decide_trigger(
                trigger_id, state="expired", reason="restart_not_saved"
            )
        if record is None:
            return None, "It could not be saved"
        # The enqueue fails the row itself (a sign-in ended, a queue refused it).
        saved = await asyncio.to_thread(
            self.get_investigation, record["investigation_id"]
        )
        if (saved or {}).get("status") == "failed":
            return (
                None,
                f"It failed to start: {(saved or {}).get('last_error') or 'see its run'}",
            )
        logger.info(
            "Case %s: %s started again as %s",
            case_id,
            inv_id,
            record["investigation_id"],
        )
        return record["investigation_id"], ""

    async def _case_distil_tick(self):
        """Turn closed Cases into Verdicts (#733).

        Its own method so that a failure here costs the Case Distil and not the
        hunt one: they write different rows from different sources, and a
        closure this job cannot map must not stop a finished hunt reaching
        memory.
        """
        from core.memory.case_distil import case_distil_once

        try:
            written = await case_distil_once()
        except Exception as e:
            logger.error(f"Case Distil error: {e}", exc_info=True)
            return

        if written["cases"]:
            logger.info(
                "Distilled %s closed case(s): %s verdicts",
                written["cases"],
                written["verdicts"],
            )
        if written["withdrawn"]:
            logger.info(
                "Withdrew %s Verdict(s) from reopened case(s)", written["withdrawn"]
            )
        if written["refused"] or written["failed"]:
            logger.warning(
                "Case Distil left %s case(s) undistilled: %s refused, %s failed",
                written["refused"] + written["failed"],
                written["refused"],
                written["failed"],
            )

    async def _complete_legacy_review_rows(self) -> None:
        """Finish rows a pre-#2324 daemon left in ``review_submitted``."""
        for inv in self._get_investigations_by_status("review_submitted"):
            inv_id = inv.get("investigation_id")
            if not inv_id:
                continue
            # One bad row must not keep the loops from starting.
            try:
                await self._complete_investigation(inv_id)
            except Exception:
                logger.error("Completing %s failed", inv_id, exc_info=True)

    async def _complete_investigation(
        self, inv_id: str, notes: Optional[str] = None, projection: Any = _UNREAD
    ) -> None:
        """Finish a run whose terminal outcome is ``completed``.

        That outcome is the review (#1085); there is no second one. The status
        is claimed first so a later reconcile of the same run does nothing.
        """
        # A live row, or one a pre-#2324 daemon left in review_submitted (not a
        # declared status: the owner moves it on this `replaces` alone).
        if not self._update_investigation_status(
            inv_id,
            "completed",
            (*LIVE_INVESTIGATION_STATUSES, "review_submitted"),
            notes,
        ).landed:
            return

        state = self.workdir.read_state(inv_id)

        self.stats["investigations_completed"] += 1
        if _inv_completed is not None:
            _inv_completed.add(1)
        _reindex_case(state.get("case_id"))

        self.workdir.append_log(inv_id, {"event": "investigation_completed"})

        logger.info(f"Investigation {inv_id} COMPLETED")

        # An accepted conclusion answers the case. The worker's ending may land after
        # this: then it reads unreadable and records nothing, and the terminal path
        # records it. Never raises.
        if state.get("case_id"):
            try:
                await asyncio.to_thread(record_conclusion_response, run_id_for(inv_id))
            except Exception:
                logger.exception("Recording the response of %s failed", inv_id)

        # After the claim, which is the only chance to send it: no failure here costs
        # the notice, it says the result couldn't be read.
        try:
            title, message, priority = await self._completion_notice(inv_id, projection)
        except Exception:
            logger.error("Reading the result of %s failed", inv_id, exc_info=True)
            title = f"Run {inv_id} completed"
            message = "Run completed. The result couldn't be read."
            priority = "normal"
        await self._send_notification(
            inv_id,
            "investigation_complete",
            title,
            message,
            "automation.read",
            priority=priority,
        )

    async def _completion_notice(
        self, inv_id: str, projection: Any
    ) -> Tuple[str, str, str]:
        """What the notice for a completed run says, from the run's own record.

        ``projection`` is the one the caller holds, else it is read here, strictly,
        so a failed read is told from a run with none.
        """
        run_id = run_id_for(inv_id)
        kind = None
        try:
            inv = await asyncio.to_thread(self.get_investigation, inv_id)
            kind = self._declared_run_kind((inv or {})["workflow_id"])
        except Exception:
            logger.warning("No run kind for %s", inv_id, exc_info=True)
        read = True
        if projection is _UNREAD:
            try:
                projection = await read_projection(run_id, strict=True)
            except Exception:
                projection, read = None, False
        # Only fills what the projection lacks: the worker reports it after it journals.
        ending = None
        try:
            row = await asyncio.to_thread(WorkflowRunService().get_run, run_id)
            ending = (row or {}).get("ending")
        except Exception:
            logger.warning("No ending for %s", inv_id, exc_info=True)
        return completion_notice(inv_id, kind, projection, read, ending)

    # -------------------------------------------------------------------------
    # Related-Case links
    # -------------------------------------------------------------------------

    async def _link_related_cases(
        self,
        case_id: str,
        finding: Dict,
        open_links: List[CaseMatch],
        entities: bool = True,
    ):
        """Link a new Case to the Cases its finding matches without attaching.

        The most recent closed ones (looked up now), then the open ones intake
        carried: one that closed since is already linked as closed, counted there.
        Never raises: a failed lookup or link costs the link, not the Case, and is
        recorded on the new Case.
        """
        try:
            closed = (
                await asyncio.to_thread(_matching_cases, finding, open=False)
                if entities
                else []
            )
        except Exception as e:
            logger.warning(
                "Failed to look up closed cases for %s", case_id, exc_info=True
            )
            await asyncio.to_thread(
                _record_failure,
                case_id,
                f"Could not look up closed cases to link: {e}",
                {"finding_id": finding.get("finding_id")},
            )
            closed = []
        closed = [m for m in closed if m.case_id != case_id][:MAX_CLOSED_LINKS]
        tried = {m.case_id for m in closed}
        for match in closed + [m for m in open_links if m.case_id not in tried]:
            try:
                note = _related_note(match, case_id)
                await asyncio.to_thread(_link_cases, case_id, match.case_id, note)
            except Exception as e:
                logger.warning(
                    "Failed to link case %s to %s",
                    case_id,
                    match.case_id,
                    exc_info=True,
                )
                await asyncio.to_thread(
                    _record_failure,
                    case_id,
                    f"Could not link to case {match.case_id}: {e}",
                    {"related_case_id": match.case_id, "matched_key": match.key},
                )

    # -------------------------------------------------------------------------
    # Notifications
    # -------------------------------------------------------------------------

    async def _send_notification(
        self,
        inv_id: Optional[str],
        notification_type: str,
        title: str,
        message: str,
        permission: str,
        priority: str = "normal",
        case_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ):
        """Notify the holders of ``permission`` about the investigation, or, with no
        ``inv_id``, about a run of ``case_id``. The bell's Open link is worked out
        from these ids when the notice is read (``notices.run_link``)."""

        def write() -> None:
            from core.storage.models import Investigation

            nonlocal case_id
            metadata: Dict[str, Any] = {}
            if inv_id:
                metadata["investigation_id"] = inv_id
                with get_db_manager().session_scope() as session:
                    inv = (
                        session.query(Investigation)
                        .filter_by(investigation_id=inv_id)
                        .first()
                    )
                    case_id = inv.case_id if inv else None
            if case_id:
                metadata["case_id"] = case_id
            if run_id:
                metadata["run_id"] = run_id
            _notify_holders(
                permission,
                notification_type,
                title,
                message,
                priority,
                metadata,
                case_id,
                # One notice per event: the alarm's, for whoever it told (#7019).
                alarm_run=(
                    run_id_for(inv_id)
                    if inv_id and notification_type == "investigation_complete"
                    else None
                ),
            )

        try:
            await asyncio.to_thread(write)
            logger.debug(f"Notification created for {inv_id}: {notification_type}")
        except Exception as e:
            logger.error(f"Failed to create notification for {inv_id}: {e}")

    async def _send_chat_for_notification(
        self,
        inv_id: Optional[str],
        title: str,
        message: str,
        case_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ):
        """Forward an urgent notice to Slack and Teams through their MCP tools (#6224)."""
        await send_chat(inv_id, title, message, case_id=case_id, run_id=run_id)

    # -------------------------------------------------------------------------
    # Database Helpers
    # -------------------------------------------------------------------------

    def _save_investigation(
        self,
        inv_record: Dict,
        trigger_id: Optional[int] = None,
        mint_case: Optional[CaseSpec] = None,
        document: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> bool:
        """Save a new investigation; with a trigger id, CAS it launched in the same transaction.

        When ``mint_case`` is given, the Case (and ``case_findings``) are written
        in this session so a crash cannot leave a Case with no run, or a run
        with no Case. A document on a Human Ask is recorded on that Case here.
        """
        try:
            from sqlalchemy import update

            from core.storage.connection import get_db_manager
            from core.storage.models import Finding, IntakeTrigger, Investigation

            with get_db_manager().session_scope() as session:
                if mint_case is not None:
                    inv_record["case_id"] = _mint_case(session, mint_case)
                _record_human_ask_document(session, inv_record.get("case_id"), document)
                inv = Investigation(
                    investigation_id=inv_record["investigation_id"],
                    case_id=inv_record.get("case_id"),
                    workflow_id=inv_record["workflow_id"],
                    trigger_type=inv_record["trigger_type"],
                    trigger_ids=inv_record.get("trigger_ids", []),
                    status=inv_record.get("status", "assigned"),
                    workdir=inv_record["workdir"],
                    current_step=inv_record.get("current_step", 0),
                    priority=inv_record.get("priority", "medium"),
                    max_iterations=inv_record.get(
                        "max_iterations", self._max_iterations()
                    ),
                    # Set by the caller from the live budgets; the fallbacks
                    # read them live too.
                    max_cost_usd=inv_record.get("max_cost_usd", self._max_cost()),
                    max_runtime_seconds=inv_record.get(
                        "max_runtime_seconds", self._max_runtime()
                    ),
                )
                session.add(inv)
                if trigger_id is None:
                    return True
                session.flush()
                trigger = session.get(IntakeTrigger, trigger_id, with_for_update=True)
                if trigger is not None and trigger.kind == "case_review":
                    # A case merge may have added alerts since the drain read the
                    # row: leave it queued, and the next drain launches with them.
                    extra = set((trigger.payload or {}).get("finding_ids") or [])
                    extra -= set(inv_record.get("trigger_ids") or [])
                    if extra and session.scalar(
                        select(Finding.finding_id)
                        .where(Finding.finding_id.in_(extra))
                        .limit(1)
                    ):
                        raise _TriggerAlreadyDecided()
                reason = _lead_note(trigger.payload if trigger else None, reason)
                claimed = session.execute(
                    update(IntakeTrigger)
                    .where(
                        IntakeTrigger.id == trigger_id,
                        IntakeTrigger.state == "queued",
                    )
                    .values(
                        state="launched",
                        investigation_id=inv_record["investigation_id"],
                        case_id=inv_record.get("case_id"),
                        decided_at=utcnow(),
                        **({"reason": reason} if reason else {}),
                    )
                    .returning(IntakeTrigger.id)
                ).scalar_one_or_none()
                if claimed is None:
                    raise _TriggerAlreadyDecided()
            return True
        except _TriggerAlreadyDecided:
            return False
        except Exception as e:
            logger.error(f"Failed to save investigation to DB: {e}")
            return False

    def _queued_intake_triggers(self) -> List[Dict]:
        try:
            from core.storage.connection import get_db_manager
            from core.storage.models import IntakeTrigger
            from core.storage.schemas import IntakeTriggerSchema

            with get_db_manager().session_scope() as session:
                rows = (
                    session.query(IntakeTrigger)
                    .filter_by(state="queued")
                    .order_by(IntakeTrigger.created_at.asc())
                    .all()
                )
                return IntakeTriggerSchema.dump_many(rows)
        except Exception as e:
            logger.error(f"Failed to read intake queue: {e}")
            return []

    def _hydrate_detection_finding(self, row: Dict) -> Optional[Dict]:
        finding_id = row.get("finding_id")
        if not finding_id:
            return None
        finding = _load_finding(finding_id)
        return lift_ai_enrichment(finding) if finding else None

    def _decide_trigger(
        self,
        trigger_id: Optional[int],
        *,
        state: str,
        reason: Optional[str] = None,
        merged_into: Optional[str] = None,
        attached: bool = True,
    ) -> bool:
        """Move a queued row to a decided state; True only when this call moved it.
        ``attached=False``: a merge that attaches nothing (a burst past its limit)."""
        if trigger_id is None:
            return False
        try:
            from sqlalchemy import update

            from core.storage.connection import get_db_manager
            from core.storage.models import IntakeTrigger, case_findings

            with get_db_manager().session_scope() as session:
                row = session.get(IntakeTrigger, trigger_id)
                if row is None or row.state != "queued":
                    return False
                reason = _lead_note(row.payload, reason)
                # Record a merge only while this transaction still sees the
                # alert on that Case. The removal locks the same link row, so
                # one of the two commits first (#4850).
                if state == "merged" and merged_into and row.finding_id and attached:
                    held = session.execute(
                        select(case_findings.c.finding_id)
                        .where(
                            case_findings.c.case_id == merged_into,
                            case_findings.c.finding_id == row.finding_id,
                        )
                        .with_for_update()
                    ).first()
                    if held is None:
                        logger.info(
                            "intake row %s stays queued: finding %s is not on case %s",
                            trigger_id,
                            row.finding_id,
                            merged_into,
                        )
                        return False
                moved = session.execute(
                    update(IntakeTrigger)
                    .where(
                        IntakeTrigger.id == trigger_id,
                        IntakeTrigger.state == "queued",
                    )
                    .values(
                        state=state,
                        reason=reason,
                        merged_into=merged_into,
                        decided_at=utcnow(),
                    )
                )
                return moved.rowcount == 1
        except Exception as e:
            logger.error(f"Failed to decide intake row {trigger_id}: {e}")
            return False

    def _get_investigations_by_status(self, status: str) -> List[Dict]:
        """Query investigations by status from the database."""
        from core.storage.connection import get_db_manager
        from core.storage.models import Investigation
        from core.storage.schemas import InvestigationSchema

        with get_db_manager().session_scope() as session:
            results = session.query(Investigation).filter_by(status=status).all()
            return InvestigationSchema.dump_many(results)

    def get_all_investigations(self, status: Optional[str] = None) -> List[Dict]:
        """Get all investigations, optionally filtered by status."""
        from core.storage.connection import get_db_manager
        from core.storage.models import Investigation
        from core.storage.schemas import InvestigationSchema

        with get_db_manager().session_scope() as session:
            query = session.query(Investigation)
            if status:
                query = query.filter_by(status=status)
            return InvestigationSchema.dump_many(
                query.order_by(Investigation.created_at.desc()).all()
            )

    def get_investigation(self, inv_id: str) -> Optional[Dict]:
        from core.storage.connection import get_db_manager
        from core.storage.models import Investigation
        from core.storage.schemas import InvestigationSchema

        with get_db_manager().session_scope() as session:
            inv = (
                session.query(Investigation).filter_by(investigation_id=inv_id).first()
            )
            return InvestigationSchema.dump(inv) if inv else None

    # The write is core's (write_investigation_status: the row lock, `replaces`
    # and the declared moves); the daemon keeps what only it counts, on a landed
    # write that ended the row, never on a repeat or a row already finished.
    def _update_investigation_status(
        self,
        inv_id: str,
        status: str,
        replaces: Tuple[str, ...],
        notes: Optional[str] = None,
        activity: Optional[str] = None,
        started: bool = False,
    ) -> StatusWrite:
        write = write_investigation_status(
            inv_id,
            status,
            replaces,
            notes=notes,
            activity=activity,
            started=started,
        )
        if (
            write.landed
            and not write.repeat
            and write.was not in FINISHED_INVESTIGATION_STATUSES
            and status in FINISHED_INVESTIGATION_STATUSES
        ):
            self.stats["total_cost_usd"] += write.cost_usd
            if status == "failed":
                self.stats["investigations_failed"] += 1
                if _inv_failed is not None:
                    _inv_failed.add(1)
        return write

    def get_cost_summary(self) -> Dict[str, Any]:
        """Get cost breakdown across all investigations."""
        all_inv = self.get_all_investigations()
        total = sum(i.get("cost_usd", 0) for i in all_inv)
        active_cost = sum(
            i.get("cost_usd", 0)
            for i in all_inv
            if i.get("status") in WORKING_INVESTIGATION_STATUSES
        )
        spent = self._hourly_cost()
        limit = self._hourly_cost_limit()
        hourly = spent or 0.0
        return {
            "total_cost_usd": round(total, 4),
            "active_cost_usd": round(active_cost, 4),
            "hourly_cost_usd": round(hourly, 4),
            "hourly_budget_remaining": round(limit - hourly, 4),
            # /status reports `enabled` from the settings row, which a pause
            # never touches, so the pause is reported here.
            "hourly_paused": self._hourly_pause_decision(spent, limit),
            "hourly_limit_usd": round(limit, 4),
            "per_investigation_limit": self._max_cost(),
        }

    async def purge_all_investigations(self) -> Dict[str, Any]:
        """Stop all running agents, delete every investigation row, and wipe
        the on-disk workdir tree. Used by the Settings UI's "Clear All
        Investigations" button as a hard reset for the auto-investigate
        subsystem. Live runs are asked to stop, not waited for: each still gets
        its ending, and its row (if purged) is not written to.
        """
        await asyncio.to_thread(self._stop_in_flight, PURGE_STOP_REASON, "operator")

        deleted = 0
        try:
            from sqlalchemy import exists

            from core.storage.connection import get_db_manager, table_present
            from core.storage.models import Investigation, InvestigationLog

            # investigation_logs no longer cascades (#3309): an investigation
            # that still has old log rows stays, and so do they. Once the
            # upgrade drops the table (#3310), every investigation goes.
            logged = exists().where(
                InvestigationLog.investigation_id == Investigation.investigation_id
            )
            with get_db_manager().session_scope() as session:
                query = session.query(Investigation)
                if table_present(session, "investigation_logs"):
                    query = query.filter(~logged)
                deleted = query.delete(synchronize_session=False)
        except Exception as e:
            logger.error(f"Failed to delete investigations from DB: {e}")
            raise

        try:
            base = self.workdir.base_dir
            if base.is_dir():
                import shutil

                shutil.rmtree(base, ignore_errors=True)
            base.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            logger.warning(f"Workdir cleanup failed after purge: {e}")

        logger.warning(
            f"Purged {deleted} investigations and reset workdir tree at {self.workdir.base_dir}"
        )
        return {"deleted": deleted}

    # -------------------------------------------------------------------------
    # Utilities
    # -------------------------------------------------------------------------

    async def _sleep(self, shutdown_event: asyncio.Event, seconds: int):
        """Sleep that respects shutdown events."""
        try:
            await asyncio.wait_for(shutdown_event.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass
