"""Orchestrator API endpoints for autonomous investigation management.

Provides REST endpoints to control the orchestrator (enable/disable/kill),
view investigations, read working directory files, and trigger manual
investigations.
"""

import asyncio
import io
import json
import logging
import uuid
from datetime import timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import exists, select

from core.auth import tool_principal
from core.auth.current_user import get_current_user
from core.auth.permissions import RUN_CONTENT_GATES, deny_unless, permission_gate
from core.response.ceiling import stop_ceiling
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.call_bodies import BODY_RETENTION_DAYS
from core.storage.config_service import get_config_service
from core.storage.models import (
    FINISHED_INVESTIGATION_STATUSES,
    LIVE_INVESTIGATION_STATUSES,
    WORKING_INVESTIGATION_STATUSES,
    User,
)
from core.time import utcnow
from core.workflows.routing import EMULATE_WORKFLOW
from services.api.middleware.auth import get_current_active_user

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/orchestrator",
    tags=["orchestrator"],
    auth=Auth.REQUIRED,
)
logger = logging.getLogger(__name__)

# Reads are automation.read. Enabling the orchestrator is ai_autonomy.write and
# disabling it ai_autonomy.stop, both with that read. Kill is the read plus
# may_stop_run, which the route checks. Wiping investigations is platform.
_AREA_READ = [permission_gate("automation.read")]
# An investigation's record holds the findings it was started on and what it read.
_INVESTIGATION_READ = [*_AREA_READ, *RUN_CONTENT_GATES]
_ENABLE = [permission_gate("ai_autonomy.write"), *_AREA_READ]
_DISABLE = [permission_gate("ai_autonomy.stop"), *_AREA_READ]
_PLATFORM_WRITE = [permission_gate("platform.write"), *_AREA_READ]
# Queueing an investigation is the same act as POST /api/v1/agent-runs.
_RUN_AGENTS = [permission_gate("ai_chat.use"), *_AREA_READ]
# A run started on findings reads them, so naming or scanning findings takes their read.
_FINDINGS_READ = "findings.read"
KILL_REASON = "Manually killed by user"
_STOP = [permission_gate("ai_autonomy.stop")]


_cached_orchestrator = None


def _unreadable():
    """An investigation on a restricted case the caller can't read: hidden on
    every route here, as its case is on its own routes (#4359)."""
    from core.auth.permissions import case_read_clause
    from core.storage.models import Case, Investigation

    return exists().where(Case.case_id == Investigation.case_id, ~case_read_clause())


def _readable_investigations(
    status: Optional[str] = None,
    limit: Optional[int] = None,
    offset: int = 0,
) -> tuple[List[Dict], int]:
    """The investigations the caller may read, newest first, and how many match
    in all. No ``limit`` returns every one."""
    from core.storage.connection import get_db_manager
    from core.storage.models import Investigation
    from core.storage.schemas import InvestigationSchema

    with get_db_manager().session_scope() as session:
        query = session.query(Investigation).filter(~_unreadable())
        if status:
            query = query.filter_by(status=status)
        total = query.count()
        # The id breaks ties so pages neither repeat nor skip rows.
        query = query.order_by(
            Investigation.created_at.desc(), Investigation.investigation_id
        ).offset(offset)
        if limit is not None:
            query = query.limit(limit)
        return InvestigationSchema.dump_many(query.all()), total


def _with_endings(investigations: List[Dict]) -> List[Dict]:
    """Say how each run ended, from the run's record: its first terminal. With no
    record, from the investigation's workflow row, and ``outcome_source`` says so.
    The row's own status is never rewritten; ``status_disagrees`` marks a finished
    one that the outcome would not have ended that way."""
    from sqlalchemy import String, bindparam, text
    from sqlalchemy.dialects.postgresql import ARRAY

    from core.agents.projections import run_id_for
    from core.agents.run_record import FIRST_TERMINAL
    from core.shared_facts import RUN_OUTCOME_PROPS
    from core.storage.connection import get_db_manager

    ids = [i["investigation_id"] for i in investigations]
    if not ids:
        return investigations
    run_ids = {run_id_for(i): i for i in ids}
    ids_param = bindparam("ids", type_=ARRAY(String()))
    with get_db_manager().session_scope() as session:
        record = {
            run_ids[r]: (o, c)
            for r, o, c in session.execute(
                text(
                    "SELECT e.run_id::text, e.payload->>'outcome', "
                    f"e.payload->>'stop_cause' FROM agent_events e WHERE {FIRST_TERMINAL} "
                    "AND e.run_id::text = ANY(:ids)"
                ).bindparams(ids_param),
                {"ids": list(run_ids)},
            )
        }
        # The latest run row of each investigation with no record of its ending.
        rows = {
            i: (o, c)
            for i, o, c in session.execute(
                text(
                    "SELECT DISTINCT ON (trigger_context->>'investigation_id') "
                    "trigger_context->>'investigation_id', outcome, stop_cause "
                    "FROM workflow_runs WHERE trigger_context->>'investigation_id' = ANY(:ids) "
                    "ORDER BY trigger_context->>'investigation_id', started_at DESC"
                ).bindparams(ids_param),
                {"ids": [i for i in ids if i not in record]},
            )
        }
    for inv in investigations:
        iid = inv["investigation_id"]
        source, (outcome, cause) = (
            ("record", record[iid])
            if iid in record
            else ("row", rows[iid]) if iid in rows else (None, (None, None))
        )
        props = RUN_OUTCOME_PROPS.get(outcome)
        inv["outcome"] = outcome
        inv["stop_cause"] = cause
        inv["outcome_source"] = source if outcome else None
        # An outcome this version does not list: shown as unrecognised, never mapped.
        inv["outcome_recognised"] = None if outcome is None else props is not None
        inv["status_disagrees"] = bool(
            props
            and inv.get("status") in FINISHED_INVESTIGATION_STATUSES
            and inv["status"] != props["investigation_status"]
        )
    return investigations


def _require_readable(investigation_id: str) -> None:
    """Not found, as one that isn't there, when its case is hidden from the caller."""
    from core.storage.connection import get_db_manager
    from core.storage.models import Investigation

    with get_db_manager().session_scope() as session:
        hidden = session.execute(
            select(
                exists().where(
                    Investigation.investigation_id == investigation_id, _unreadable()
                )
            )
        ).scalar()
    if hidden:
        raise HTTPException(
            status_code=404, detail=f"Investigation not found: {investigation_id}"
        )


def _get_orchestrator():
    global _cached_orchestrator
    try:
        from core.daemon_config import DaemonConfig
        from services.daemon.orchestrator import Orchestrator

        config = DaemonConfig.from_env().orchestrator
        if _cached_orchestrator is None or _cached_orchestrator.config != config:
            _cached_orchestrator = Orchestrator(config)
        return _cached_orchestrator
    except Exception as e:
        logger.debug(f"Orchestrator init: {e}")
        return None


async def restart_interrupted(cases: List[Dict[str, Any]]) -> Dict[str, List[Dict]]:
    """Start the emergency Stop's interrupted runs again, for resume (#7021)."""
    orch = _get_orchestrator()
    if not orch:
        why = "The orchestrator is not available"
        return {
            "started": [],
            "not_started": [
                {
                    "case_id": c.get("case_id"),
                    "title": c.get("title") or "",
                    "reason": why,
                }
                for c in cases
            ],
        }
    return await orch.restart_interrupted(cases)


class InvestigationCreateRequest(BaseModel):
    workflow_id: str = "incident-response"
    finding_ids: list = []
    case_id: Optional[str] = None
    hypothesis: Optional[str] = None
    # What each stated claim is about, keyed by the claim. Declared or absent: a
    # subject is what makes a Verdict findable later, and nothing infers one here.
    hypothesis_subjects: Optional[Dict[str, List[str]]] = None
    priority: str = "medium"
    # Opaque: a URL, a path, or the report text itself. Nothing here resolves,
    # fetches or parses it -- it rides the trigger payload into the run's brief,
    # and onto the Case as evidence when the ask has one. The cap is the only
    # check, and it is sized for a pasted report.
    document: Optional[str] = Field(None, max_length=65_536)
    # Open no Case: only for the MITRE analyst (a person's Emulate), whose record is
    # the run's coverage report, as the daily gaps run's is.
    no_case: bool = False


# ---- Status & Control ----


# The model-call wait read: the median limiter wait of the model calls (spend
# events) of the last 5 minutes. That holds several calls of every running run, and a queue
# that has cleared drops out of it within minutes.
MODEL_CALL_WAIT_WINDOW_S = 300
# High when half the calls waited 5 s or more just to be sent: a model call takes
# seconds itself, so past that the limiter, not the model, is what runs wait on.
MODEL_CALL_WAIT_HIGH_MS = 5000

# A spend event whose usage went unreported has an unknown cost (#5904): it adds
# nothing, as an unpriced investigation adds nothing to the hourly figure (#985).
_SPEND_COST = (
    "CASE WHEN e.payload->>'usage_reported' = 'false' THEN NULL "
    "ELSE (e.payload->>'cost_usd')::numeric END"
)


async def _fleet_state() -> Dict[str, Any]:
    """Workers running, their capacity, the jobs none has taken, and whether the
    record can be read. A read of a run that does not exist is an answer (404) when
    the service is up, so it tests the same path the orchestrator reads by and keeps
    _read_failing current."""
    from core.agents import projections
    from core.agents.queue import (
        close_run_queue,
        jobs_queued,
        workers_capacity,
        workers_running,
    )

    try:
        workers, capacity, waiting, _ = await asyncio.gather(
            workers_running(),
            workers_capacity(),
            jobs_queued(),
            projections.read_projection(str(uuid.uuid4())),
        )
    finally:
        # Each status read runs its own loop; the queue's connection ends with it.
        try:
            await close_run_queue()
        except Exception:  # noqa: BLE001 - a failed close leaves the figures read
            pass
    return {
        "workers": workers,
        "capacity": capacity,
        "waiting": waiting,
        "unreadable": projections._read_failing is True,
    }


def _record_figures() -> Dict[str, Any]:
    """From leases and the ledger: runs a worker holds now (chat aside; subagent
    and tally runs never lease, and a parked run has no owner), the past hour's
    spend of runs with no investigation, and the recent model-call wait. Each is
    None when it could not be read."""
    from sqlalchemy import text

    from core.run_ids import RUNS
    from core.storage.connection import get_db_manager

    queries = {
        "held": (
            "SELECT count(*) FROM agent_run_leases WHERE owner IS NOT NULL "
            "AND claim_until > now() AND run_kind <> 'chat'",
            {},
        ),
        # An investigation's run id is derived from its id (core.run_ids), so its
        # spend is already in the hourly figure and is left out here.
        "other_cost": (
            f"WITH r AS (SELECT e.run_id, sum({_SPEND_COST}) AS c FROM agent_events e "
            "WHERE e.kind = 'spend' AND e.ts >= now() - interval '1 hour' "
            "GROUP BY e.run_id) SELECT coalesce(sum(c), 0) FROM r WHERE r.run_id "
            "NOT IN (SELECT uuid_generate_v5(CAST(:ns AS uuid), investigation_id) "
            "FROM investigations)",
            {"ns": str(RUNS)},
        ),
        # One wait per call: its queued intervals summed. A call that never waited
        # carries no `queued` (services/agent/core/wire.ts) and counts as 0.
        "wait": (
            "SELECT count(*), percentile_cont(0.5) WITHIN GROUP (ORDER BY w) FROM "
            "(SELECT coalesce((SELECT sum((q->>'ms')::numeric) FROM "
            "jsonb_array_elements(CASE WHEN jsonb_typeof(e.payload->'queued') = "
            "'array' THEN e.payload->'queued' ELSE '[]'::jsonb END) q "
            "WHERE jsonb_typeof(q->'ms') = 'number'), 0) AS w FROM agent_events e "
            "WHERE e.kind = 'spend' AND e.ts >= now() - make_interval(secs => :w)) c",
            {"w": MODEL_CALL_WAIT_WINDOW_S},
        ),
    }
    out: Dict[str, Any] = {}
    for name, (sql, params) in queries.items():
        try:
            with get_db_manager().session_scope() as session:
                out[name] = session.execute(text(sql), params).one()
        except Exception as e:
            logger.warning("orchestrator status: %s unread: %s", name, e)
            out[name] = None
    wait = out["wait"]
    median = None if wait is None or wait[1] is None else round(float(wait[1]))
    return {
        "runs_held": None if out["held"] is None else int(out["held"][0]),
        "other_hourly_cost": (
            None if out["other_cost"] is None else round(float(out["other_cost"][0]), 4)
        ),
        "model_call_wait": {
            "median_ms": median,
            "calls": None if wait is None else int(wait[0]),
            "window_s": MODEL_CALL_WAIT_WINDOW_S,
            "high_ms": MODEL_CALL_WAIT_HIGH_MS,
        },
    }


def _intake_hold(enabled: bool, cap: int, cost: Dict[str, Any]) -> Dict[str, bool]:
    """Whether the daemon's intake is holding queued rows back by its slots or by
    the budget, read by the rules _drain_intake launches by."""
    from sqlalchemy import func

    from core.storage.connection import get_db_manager
    from core.storage.models import IntakeTrigger
    from services.daemon.orchestrator import (
        ALERT_SHARE_COST_FRACTION,
        _count_investigations_running,
        _count_non_alert_runs,
        alert_slots,
    )

    # AutoOps off launches nothing: that is `enabled`, not a hold.
    if not enabled:
        return {"slots": False, "budget": False}
    slots, budget = False, bool(cost.get("hourly_paused"))
    with get_db_manager().session_scope() as session:
        by_kind = dict(
            session.query(IntakeTrigger.kind == "detection", func.count())
            .filter(IntakeTrigger.state == "queued")
            .group_by(IntakeTrigger.kind == "detection")
            .all()
        )
    alerts, others = by_kind.get(True, 0), by_kind.get(False, 0)
    reserved = alert_slots(cap)
    if alerts or others:
        slots = _count_investigations_running() >= cap
    if others and not slots:
        slots = _count_non_alert_runs() >= cap - reserved
    if others and reserved and not budget:
        spent, limit = cost.get("hourly_cost_usd"), cost.get("hourly_limit_usd")
        budget = (
            spent is not None
            and limit is not None
            and spent >= ALERT_SHARE_COST_FRACTION * limit
        )
    return {"slots": slots, "budget": budget}


def _held_by(
    wait_high: bool, waiting: Optional[int], hold: Dict[str, bool]
) -> Optional[str]:
    """What holds runs back, the one closest to the work first."""
    if wait_high:
        return "model_calls"
    if waiting:
        return "workers"
    if hold["slots"]:
        return "slots"
    if hold["budget"]:
        return "budget"
    return None


def orchestrator_status() -> Dict[str, Any]:
    """The status route's body; /mcp's capacity tool reads the same."""
    orch = _get_orchestrator()

    investigations = []
    cost_summary: Dict[str, Any] = {}
    stats = {}

    if orch:
        investigations, _ = _readable_investigations()
        cost_summary = orch.get_cost_summary()
        stats = orch.stats

    enabled = False
    max_agents = 3
    try:
        settings = get_config_service().get_system_config("orchestrator.settings")
        if isinstance(settings, dict):
            enabled = bool(settings.get("enabled", False))
            max_agents = int(settings.get("max_concurrent_agents", 3))
    except Exception:
        if orch:
            max_agents = orch.config.max_concurrent_agents

    active = [
        i for i in investigations if i.get("status") in WORKING_INVESTIGATION_STATUSES
    ]
    completed = [i for i in investigations if i.get("status") == "completed"]
    failed = [i for i in investigations if i.get("status") == "failed"]

    # Waiting room is intake_triggers. Count it here like GET /intake;
    # swallowing a miss as 0 would look like an empty queue.
    from core.storage.connection import get_db_manager
    from core.storage.models import IntakeTrigger

    with get_db_manager().session_scope() as session:
        queued = session.query(IntakeTrigger).filter_by(state="queued").count()

    fleet = asyncio.run(_fleet_state())
    record = _record_figures()
    capacity = fleet["capacity"]
    # Sums only from workers that said; none saying is unknown, not 0.
    known = capacity is not None and capacity["unknown"] < capacity["workers"]
    known = known or (capacity is not None and capacity["workers"] == 0)
    wait = record["model_call_wait"]
    wait_high = (wait["median_ms"] or 0) >= MODEL_CALL_WAIT_HIGH_MS
    try:
        hold = _intake_hold(enabled, max_agents, cost_summary)
    except Exception as e:
        logger.warning("orchestrator status: intake hold unread: %s", e)
        hold = {
            "slots": False,
            "budget": enabled and bool(cost_summary.get("hourly_paused")),
        }

    return {
        "enabled": enabled,
        # How many workers ticked lately; null when Redis could not be asked, which
        # says nothing about workers. 0 is the degraded state: runs wait.
        "workers_running": fleet["workers"],
        # The agent service's record could not be read: no run changes status until it can.
        "record_unreadable": fleet["unreadable"],
        "active_agents": len(active),
        "max_concurrent_agents": max_agents,
        "queued": queued,
        "completed": len(completed),
        "failed": len(failed),
        "total_investigations": len(investigations),
        # Spend of runs with no investigation: shown, not counted against the limit.
        "cost": {**cost_summary, "hourly_other_cost_usd": record["other_hourly_cost"]},
        "stats": stats,
        # Every run a worker holds, hunts a person started included; the limit above
        # counts only what the daemon starts.
        "runs_held": record["runs_held"],
        # Start jobs no worker has taken; null when Redis could not be asked.
        "worker_queue_waiting": fleet["waiting"],
        # Summed from the workers' presence keys; `unknown` workers gave no figure.
        "worker_capacity": {
            "workers": None if capacity is None else capacity["workers"],
            "runs": capacity["runs"] if known else None,
            "llm": capacity["llm"] if known else None,
            "unknown": None if capacity is None else capacity["unknown"],
        },
        "model_call_wait": wait,
        # model_calls, workers, slots, budget or null.
        "held_by": _held_by(wait_high, fleet["waiting"], hold),
    }


@router.get("/status", dependencies=_AREA_READ)
def get_orchestrator_status():
    """Get orchestrator status: enabled state, active agents, capacity, stats, cost."""
    return orchestrator_status()


# What /mcp's capacity tool returns of the status.
CAPACITY_FIELDS = (
    "enabled",
    "workers_running",
    "max_concurrent_agents",
    "active_agents",
    "queued",
    "runs_held",
    "worker_queue_waiting",
    "worker_capacity",
    "model_call_wait",
    "held_by",
    "cost",
)


def capacity_status() -> Dict[str, Any]:
    status = orchestrator_status()
    return {k: status[k] for k in CAPACITY_FIELDS}


def _persist_orchestrator_enabled(
    enabled: bool, user_id: str, reason: Optional[str] = None
) -> None:
    """Write the `enabled` flag into the single `orchestrator.settings` key.

    Read-modify-write so the rest of the settings struct is preserved. If no
    settings row exists yet (first toggle on a fresh DB), seed it from the
    defaults defined in services/api/routers/config.py. Raises when the write
    fails: the daemon only learns of a toggle through this row.
    """
    from core.response.config import settle_pending
    from core.storage.config_service import get_config_service
    from services.api.routers.config import (
        ORCHESTRATOR_DEFAULTS,
        refuse_managed_widening,
    )

    if enabled:
        refuse_managed_widening({"investigate.enabled": True})
    svc = get_config_service(user_id=user_id)
    current = svc.get_system_config("orchestrator.settings")
    base = dict(current) if isinstance(current, dict) else dict(ORCHESTRATOR_DEFAULTS)
    base["enabled"] = bool(enabled)
    stored = svc.set_system_config(
        key="orchestrator.settings",
        value=base,
        description="Autonomous orchestrator settings",
        config_type="orchestrator",
        change_reason=reason
        or f'Orchestrator {"enabled" if enabled else "disabled"} via API',
        # Turning it off is a safety write: not held by a restore's write pause.
        gated=bool(enabled),
    )
    if stored is False:
        raise RuntimeError("orchestrator.settings was not stored")
    if enabled:
        settle_pending({"investigate.enabled": True}, user_id)


@router.post("/enable", dependencies=_ENABLE)
def enable_orchestrator(
    current_user: User = Depends(get_current_active_user),
):
    """Enable the orchestrator at runtime."""
    _persist_orchestrator_enabled(True, str(current_user.user_id))
    return {"success": True, "enabled": True, "message": "Orchestrator enabled"}


@router.post("/disable", dependencies=_DISABLE)
def disable_orchestrator(
    current_user: User = Depends(get_current_active_user),
):
    """Gracefully disable the orchestrator. Running agents finish their current step."""
    _persist_orchestrator_enabled(False, str(current_user.user_id))
    return {
        "success": True,
        "enabled": False,
        "message": "Orchestrator disabled (graceful)",
    }


@router.post("/kill", dependencies=_STOP)
async def kill_orchestrator(
    current_user: User = Depends(get_current_active_user),
):
    """Emergency stop: set the autonomy ceiling stopped, disable the orchestrator,
    and ask every live run to stop.

    Effective act flags are off while stopped. The stored act flags stay so
    resume can restore them. The daemon learns of the orchestrator switch
    through the persisted ``enabled`` flag, written the same way ``/disable``
    writes it. A run stops itself and writes its report; one still running
    30 seconds later is ended for it. Each run's row finishes when its ending
    is recorded.
    """
    try:
        await asyncio.to_thread(
            _persist_orchestrator_enabled,
            False,
            str(current_user.user_id),
            "Orchestrator killed via API",
        )
        await asyncio.to_thread(stop_ceiling, str(current_user.user_id))
        orch = _get_orchestrator()
        if orch:
            await orch.kill(current_user.username)
        return {
            "success": True,
            "enabled": False,
            "stopped": True,
            "message": (
                "Orchestrator disabled and every live run asked to stop; a run "
                "that has not stopped after 30 seconds is ended for it"
            ),
        }
    except Exception as e:
        logger.error("Error killing orchestrator: %s", e)
        raise HTTPException(status_code=500, detail="Failed to kill the orchestrator")


@router.post("/investigations/purge", dependencies=_PLATFORM_WRITE)
async def purge_investigations(
    current_user: User = Depends(get_current_active_user),
):
    """Hard reset: stop all running agents, delete every investigation
    record (and its cascading logs), and wipe the on-disk workdir tree.

    Triggered from the Settings → Auto Investigate "Clear All
    Investigations" button.
    """
    orch = _get_orchestrator()
    if not orch:
        raise HTTPException(status_code=503, detail="Orchestrator not available")
    # The purge keeps investigation_logs and the investigations they name;
    # config_audit_log is not touched by it, so this row records who did it.
    await asyncio.to_thread(
        get_config_service(user_id=str(current_user.user_id)).record_audit,
        config_type="orchestrator",
        config_key="investigations",
        action="purge",
        old_value=None,
        new_value=None,
        change_reason="All investigations purged via API",
    )
    result = await orch.purge_all_investigations()
    return {
        "success": True,
        "deleted": result.get("deleted", 0),
        "message": f"Purged {result.get('deleted', 0)} investigations",
    }


# ---- Investigations ----


@router.get("/investigations", dependencies=_INVESTIGATION_READ)
def list_investigations(
    status: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    """A page of the investigations the caller may read, newest first, with an
    optional status filter. ``total`` counts every match; ``count`` this page."""
    orch = _get_orchestrator()
    if not orch:
        return {
            "investigations": [],
            "count": 0,
            "total": 0,
            "limit": limit,
            "offset": offset,
        }

    page, total = _readable_investigations(status, limit, offset)
    investigations = _with_endings(page)
    return {
        "investigations": investigations,
        "count": len(investigations),
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/investigations/{investigation_id}", dependencies=_INVESTIGATION_READ)
def get_investigation(investigation_id: str):
    """Get detailed information about a specific investigation."""
    _require_readable(investigation_id)
    orch = _get_orchestrator()
    if not orch:
        raise HTTPException(status_code=404, detail="Orchestrator not available")

    inv = orch.get_investigation(investigation_id)
    if not inv:
        raise HTTPException(
            status_code=404, detail=f"Investigation not found: {investigation_id}"
        )

    files = orch.workdir.list_files(investigation_id)
    log = orch.workdir.get_log(investigation_id, tail=20)

    return {
        **_with_endings([inv])[0],
        "files": files,
        "recent_log": log,
    }


@router.get(
    "/investigations/{investigation_id}/files/{filename:path}",
    dependencies=_INVESTIGATION_READ,
)
def get_investigation_file(investigation_id: str, filename: str):
    """Read a file from an investigation's working directory."""
    _require_readable(investigation_id)
    orch = _get_orchestrator()
    if not orch:
        raise HTTPException(status_code=404, detail="Orchestrator not available")

    content = orch.workdir.read_file(investigation_id, filename)
    if not content and not orch.workdir.exists(investigation_id):
        raise HTTPException(
            status_code=404, detail=f"Investigation not found: {investigation_id}"
        )

    is_json = filename.endswith(".json") or filename.endswith(".jsonl")

    return {
        "filename": filename,
        "investigation_id": investigation_id,
        "content": content,
        "content_type": "application/json" if is_json else "text/plain",
    }


def _person(user: User, sid: Optional[str] = None) -> Dict[str, str]:
    """Who a Human Ask runs as: a name for the row, a signed token for the tools."""
    return {
        "started_by": user.username,
        "principal": tool_principal.mint(
            user.username,
            person_id=getattr(user, "principal_id", None)
            or getattr(user, "user_id", None),
            origin="person",
            ttl=tool_principal.RUN_TTL,
            sid=sid,
        ),
    }


@router.post("/investigations/{investigation_id}/wake", dependencies=_RUN_AGENTS)
def wake_investigation(
    investigation_id: str,
    http_request: Request,
    user: User = Depends(get_current_user),
):
    """Restart a finished investigation by queueing a new one on the same case.

    A run's id is derived from its investigation id and its ledger is terminal
    once finished, so the same investigation cannot run twice. The failure stays
    on record; the restart is a fresh Human Ask over the same workflow and findings.
    A daily gaps run restarts as a gaps run: no Case, the same gap proposals. An
    Emulate restarts as an Emulate, with no Case.
    """
    _require_readable(investigation_id)
    orch = _get_orchestrator()
    if not orch:
        raise HTTPException(status_code=404, detail="Orchestrator not available")

    inv = orch.get_investigation(investigation_id)
    if not inv:
        raise HTTPException(
            status_code=404, detail=f"Investigation not found: {investigation_id}"
        )

    if inv.get("status") not in FINISHED_INVESTIGATION_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot restart investigation in status '{inv.get('status')}'",
        )

    from core.storage.intake_queue import insert_intake_trigger
    from services.daemon.orchestrator import caseless_run_of

    finding_ids = inv.get("trigger_ids") or []
    if finding_ids:
        deny_unless(user.user_id, _FINDINGS_READ)
    case_id = inv.get("case_id")
    payload = {
        "workflow_id": inv["workflow_id"],
        "case_id": case_id,
        "finding_ids": finding_ids,
        "hypothesis": orch.workdir.read_file(investigation_id, "hypotheses.txt")
        or None,
        **_person(user, tool_principal.sid_of(http_request)),
    }
    # A Human Ask with no case_id gets a Case. A gaps run reruns as a schedule
    # intake with its gap proposals, an Emulate as a Human Ask; neither opens one.
    caseless = None if case_id else caseless_run_of(investigation_id)
    kind = "human_ask"
    if caseless is not None:
        kind = caseless.pop("kind")
        payload.update(caseless)
        if kind == "schedule":
            payload["trigger_type"] = "manual"
    insert_intake_trigger(
        kind=kind,
        priority=inv.get("priority") or "medium",
        payload=payload,
    )

    return {
        "success": True,
        "case_id": case_id,
        "message": (
            f"New investigation queued on case {case_id}; "
            f"{investigation_id} stays on record"
            if case_id
            else f"New investigation queued; {investigation_id} stays on record"
        ),
    }


@router.post("/investigations/{investigation_id}/kill", dependencies=_AREA_READ)
def kill_investigation(
    investigation_id: str,
    session: UnitOfWorkSession,
    user: User = Depends(get_current_user),
):
    """Ask one live investigation's run to stop; a finished or unknown one is left as it is.

    The run stops itself (its report included) or is ended for it after
    ``ESCALATE_AFTER_S``; the row finishes when that ending is delivered.
    """
    from core.agents.directives import refuse_stop
    from core.agents.projections import run_id_for
    from core.workflows.run_cancel import stop_run
    from core.workflows.run_status import write_investigation_status

    _require_readable(investigation_id)
    orch = _get_orchestrator()
    if not orch:
        raise HTTPException(status_code=404, detail="Orchestrator not available")

    inv = orch.get_investigation(investigation_id)
    if not inv:
        raise HTTPException(
            status_code=404, detail=f"Investigation not found: {investigation_id}"
        )
    status = inv.get("status")
    if status not in LIVE_INVESTIGATION_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=f"Cannot kill investigation in status '{status}': it has already finished",
        )

    run_id = run_id_for(investigation_id)
    refuse_stop(
        session,
        user.user_id,
        getattr(user, "principal_id", None) or user.user_id,
        run_id,
        investigation_id,
    )
    stopped = stop_run(run_id, KILL_REASON, user.username)
    if stopped["already_ended"]:
        raise HTTPException(
            status_code=409,
            detail=f"Investigation {investigation_id} has already finished",
        )
    if not stopped["recorded"]:
        # No record of a run to follow: nothing else will finish the row.
        write_investigation_status(
            investigation_id,
            "failed",
            LIVE_INVESTIGATION_STATUSES,
            notes=KILL_REASON,
            record_error=False,
        )
    return {
        "success": True,
        "message": f"Investigation {investigation_id} is being stopped",
        **stopped,
    }


@router.post("/investigations", dependencies=_RUN_AGENTS)
def create_investigation(
    request: InvestigationCreateRequest,
    http_request: Request,
    user: User = Depends(get_current_user),
):
    """Manually create a new investigation."""
    from core.storage.intake_queue import insert_intake_trigger
    from core.workflows.hypothesis_subjects import (
        SubjectsRefused,
        check_subjects,
        kept_subjects,
        statements_of,
    )
    from core.workflows.start_case import StartRefused, check_named

    if request.finding_ids:
        deny_unless(user.user_id, _FINDINGS_READ)
    if request.case_id:
        # A case the caller can't read is not found, as for any other start.
        try:
            check_named(request.case_id, False)
        except StartRefused as exc:
            raise HTTPException(status_code=exc.status, detail=exc.detail)

    # Before the intake row: the daemon would only fail the run later, where the
    # caller no longer hears why. Read as the daemon will, a subject for a statement
    # no longer asked is dropped rather than read.
    try:
        check_subjects(
            kept_subjects(
                request.hypothesis_subjects, statements_of(request.hypothesis)
            )
        )
    except SubjectsRefused as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    payload = {
        "workflow_id": request.workflow_id,
        "finding_ids": request.finding_ids,
        "case_id": request.case_id,
        "hypothesis": request.hypothesis,
        "hypothesis_subjects": request.hypothesis_subjects,
    }
    if request.document:
        payload["document"] = request.document
    if request.no_case:
        # A run opened on findings needs a Case, so no_case takes none.
        if (
            request.workflow_id != EMULATE_WORKFLOW
            or request.case_id
            or request.finding_ids
        ):
            raise HTTPException(
                status_code=422,
                detail=f"no_case is only for {EMULATE_WORKFLOW}, "
                "with no case_id and no finding_ids",
            )
        payload["no_case"] = True
    # The daemon copies these onto the run. The token is not a session, and the
    # triage read drops it; the username is what the run row is attributed to.
    payload.update(_person(user, tool_principal.sid_of(http_request)))

    insert_intake_trigger(
        kind="human_ask",
        priority=request.priority or "medium",
        payload=payload,
    )

    return {
        "success": True,
        "message": "Investigation queued for creation",
        "workflow_id": request.workflow_id,
    }


# ---- Scan Existing Findings ----


class ScanFindingsRequest(BaseModel):
    severities: list = ["critical", "high"]


@router.post(
    "/scan-findings", dependencies=[*_RUN_AGENTS, permission_gate(_FINDINGS_READ)]
)
def scan_existing_findings(request: ScanFindingsRequest):
    """Insert detection trigger rows for matching findings not already investigated.

    A scan is a rerun of Gate 1 by hand, not a Human Ask, so the row merges
    and dedups with other detections. The intake tick ranks and launches them
    when a slot is free.
    """
    from core.storage.connection import get_db_manager
    from core.storage.models import Finding, Investigation

    skipped_existing = 0

    with get_db_manager().session_scope() as session:
        already_investigated = set()
        for inv in session.query(Investigation).all():
            for tid in inv.trigger_ids or []:
                already_investigated.add(tid)

        findings = (
            session.query(Finding)
            .filter(Finding.severity.in_(request.severities))
            .order_by(Finding.timestamp.desc())
            .all()
        )

        to_investigate = []
        for f in findings:
            fid = f.finding_id
            if fid in already_investigated:
                skipped_existing += 1
                continue
            to_investigate.append({"finding_id": fid, "severity": f.severity})

    from core.storage.intake_queue import insert_intake_trigger, intake_severity_band

    queued = 0
    for finding_data in to_investigate:
        try:
            trigger_id = insert_intake_trigger(
                kind="detection",
                priority=intake_severity_band(
                    "detection",
                    finding_severity=finding_data.get("severity"),
                ),
                finding_id=finding_data.get("finding_id"),
                payload={"trigger_type": "scan"},
            )
            if trigger_id is not None:
                queued += 1
        except Exception as e:
            logger.warning(
                f"Failed to queue investigation for {finding_data.get('finding_id')}: {e}"
            )

    return {
        "success": True,
        "queued": queued,
        "skipped_already_investigated": skipped_existing,
        "total_matching": queued + skipped_existing,
        "message": f"Queued {queued} findings for investigation"
        + (f", {skipped_existing} already investigated" if skipped_existing else ""),
    }


# ---- Chain of Custody ----

# Workdir files to include in the chain-of-custody package.
_COC_WORKDIR_FILES = [
    "state.json",
    "context.md",
    "hypotheses.txt",
    "hypothesis_subjects.json",
    "recall_keys.json",
]


def _assemble_chain_of_custody(investigation_id: str) -> Dict[str, Any]:
    """Build the unified audit document for an investigation.

    Queries the DB for investigation metadata, InvestigationLog rows,
    LLMInteractionLog rows, and reads selected workdir files.
    """
    _require_readable(investigation_id)
    from core.storage.connection import get_db_manager
    from core.storage.models import Investigation, InvestigationLog, LLMInteractionLog
    from core.storage.schemas import (
        InvestigationLogSchema,
        InvestigationSchema,
        LLMInteractionLogSchema,
    )

    db_manager = get_db_manager()
    result: Dict[str, Any] = {
        "investigation": None,
        "logs": [],
        "llm_interactions": [],
        "workdir_files": {},
        "otel_trace_id": None,
    }

    with db_manager.session_scope() as session:
        inv = (
            session.query(Investigation)
            .filter_by(investigation_id=investigation_id)
            .first()
        )
        if inv is None:
            raise HTTPException(
                status_code=404,
                detail=f"Investigation not found: {investigation_id}",
            )
        result["investigation"] = InvestigationSchema.dump(inv)

        # OTEL trace correlation: stored in workdir state if enabled
        try:
            orch = _get_orchestrator()
            if orch:
                state = orch.workdir.read_state(investigation_id)
                tp = state.get("otel_traceparent", "")
                if tp and "-" in tp:
                    # traceparent format: 00-<trace_id>-<span_id>-<flags>
                    parts = tp.split("-")
                    if len(parts) >= 2:
                        result["otel_trace_id"] = parts[1]
        except Exception:
            pass

        from core.storage.connection import table_present

        # Gone once python -m core.upgrade drops the old audit stores (#3310).
        logs = (
            session.query(InvestigationLog)
            .filter_by(investigation_id=investigation_id)
            .order_by(InvestigationLog.timestamp.asc())
            .all()
            if table_present(session, "investigation_logs")
            else []
        )
        result["logs"] = InvestigationLogSchema.dump_many(logs)

        llm_rows = (
            session.query(LLMInteractionLog)
            .filter_by(investigation_id=investigation_id)
            .order_by(LLMInteractionLog.created_at.asc())
            .all()
        )
        result["llm_interactions"] = LLMInteractionLogSchema.dump_many(llm_rows)
        # A body the retention sweep cleared is not an empty call.
        old = utcnow() - timedelta(days=BODY_RETENTION_DAYS)
        for row, dumped in zip(llm_rows, result["llm_interactions"]):
            if row.created_at < old and not (row.request_messages or row.system_prompt):
                dumped["body_removed_by_retention"] = (
                    f"input and reply removed after {BODY_RETENTION_DAYS} days"
                )

    # Workdir files (best-effort; missing files are omitted)
    try:
        orch = _get_orchestrator()
        if orch:
            for fname in _COC_WORKDIR_FILES:
                try:
                    content = orch.workdir.read_file(investigation_id, fname)
                    if content:
                        result["workdir_files"][fname] = content
                except Exception:
                    pass
    except Exception:
        pass

    return result


@router.get(
    "/investigations/{investigation_id}/chain-of-custody",
    dependencies=_INVESTIGATION_READ,
)
def get_chain_of_custody(investigation_id: str):
    """Return a unified audit document for an investigation.

    Includes investigation metadata, chronological InvestigationLog rows,
    LLM interaction traces, workdir files, and OTEL trace correlation.
    """
    return _assemble_chain_of_custody(investigation_id)


@router.get(
    "/investigations/{investigation_id}/export", dependencies=_INVESTIGATION_READ
)
def export_investigation(investigation_id: str):
    """Export the complete chain-of-custody package as a downloadable JSON file."""
    payload = _assemble_chain_of_custody(investigation_id)
    data = json.dumps(payload, indent=2, default=str).encode("utf-8")
    filename = f"inv-{investigation_id}-chain-of-custody.json"
    return StreamingResponse(
        io.BytesIO(data),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
