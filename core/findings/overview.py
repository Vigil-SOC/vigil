"""The Overview read: arrivals, outcome nodes, agent rows, and the feed."""

from __future__ import annotations

import logging
from collections import Counter
from datetime import date, datetime, timedelta
from typing import Optional

from sqlalchemy.orm import noload

from core.auth.permissions import case_read_clause
from core.findings.alert_outcomes import (
    OTHER_INFO,
    OTHER_KINDS,
    TERMINAL_LABELS,
    alertless_case_exists,
    alertless_cases,
    finding_states,
    terminal_state_counts_today,
    unreadable_cases,
)
from core.findings.arrival_counts import (
    arrivals_today_by_source,
    is_evidence_finding,
    is_evidence_source_column,
    is_not_evidence_source,
    range_window,
    utc_day_bounds,
    window_fields,
)
from core.findings.source_evidence import project_finding_source_evidence_for_list
from core.findings.source_link import resolve_source_link
from core.reporting.analytics_service import agent_agreement
from core.response.approval_service import needs_you
from core.storage.case_repository import CaseRepository
from core.storage.connection import get_db_manager
from core.storage.ip_exclusion_repository import exclusion_view_filter
from core.storage.models import (
    Case,
    FederationSource,
    Finding,
    WorkflowRun,
    WorkflowRunPhase,
)
from core.time import utcnow
from core.workflows.run_rating import RATED_STATUS
from core.workflows.run_status import FINISHED_RUN_STATUSES, LIVE_RUN_STATUSES
from core.workflows.workflows_service import AGENT_RUN_PREFIX, WorkflowsService

logger = logging.getLogger(__name__)

FEED_LIMIT = 50
RATE_WINDOW = timedelta(days=30)
GOOD_AT = 0.95
FAIR_AT = 0.85
# A stop the provider, the gateway, or the worker caused: the platform, not the agent.
PLATFORM_CAUSES = frozenset(
    {
        "rate_limited",
        "provider_auth_refused",
        "model_unavailable",
        "gateway_budget_refused",
        "no_worker",
        "runtime_backstop",
    }
)
# budget_exhausted and data_starved are stored as completed (core/workflows/run_bridge_router.py).
RATE_INFO = (
    "Completion: completed divided by completed, stopped-short, failed, and "
    "cancelled runs started in the last 30 days. Good at or above 95%, fair "
    "from 85% up to 95%, poor below that. A sample of zero has no level. Rows "
    "hidden from history still count. A run that failed, or stopped at its "
    "budget, because the model provider rate limited it, refused its key, did "
    "not answer, or the AI gateway refused its spending, or no worker took it, "
    "or it ran past its runtime limit, is a platform fault: it is left out and "
    "shown with its cause. A run that stopped at its budget, or answered "
    "without being able to look at its data, stopped short: it counts against "
    "completion. A run a person stopped by rejecting a step is not counted. "
    "Agreement is how often the agent's verdict matched a person's closure of "
    "the case, over closures in the last 30 days."
)
ARRIVAL_SOURCE = {
    "today": "Findings created today (UTC) with this data source.",
    "24h": "Findings created in the last 24 hours with this data source.",
    "all": "Findings ever created with this data source.",
}
CASE_ARRIVAL_INFO = (
    "Cases opened in this range that hold no alerts, by what started them. A case a "
    "run started is labelled by its first run's trigger; one no run started, by who "
    "opened it. Cases merged into another case are not counted. These are cases, not "
    "alerts: they are in no alert count above."
)
# What started a case, in words; a trigger with no entry here is shown as stored.
ORIGIN_LABELS = {
    "manual": "A person's ask",
    "scheduled": "A schedule",
    "intel": "Threat intel",
    "opened_by_person": "Opened by a person",
    "opened_by_service_account": "Opened by a service account",
    "opened_by_agent": "Opened by an agent",
    "opened_by_system": "Opened by Vigil",
    "not_recorded": "Origin not recorded",
}
CASE_NODE_INFO = (
    "The main number counts alerts. The case count is the cases those alerts are in, "
    "plus cases with no alerts that are in this state."
)
RUNNING_SOURCE = "Runs still in history whose status is running or paused."
STEP_SOURCE = "The open phase on the newest live run, or that run's status when it has no phase row."
UNMEASURED_TEXT = "Not measured yet"
EXPIRED_INFO = (
    "Expired alerts are counted inside Not picked up. Each is an alert whose latest "
    "intake row ran out of time in the queue before any agent took it, so nobody has "
    "looked at it."
)

# Ticket, paused, stuck, and incidents stay outside the sum.
_UNMEASURED = (
    (
        "ticket",
        "Ticket created",
        "Jira export returns an issue key and does not store it.",
    ),
    (
        "paused",
        "Paused",
        "There is no paused ledger. A run waiting on approval is not paused.",
    ),
    ("stuck", "Stuck", "There is no stuck ledger."),
    ("incidents", "Incidents", "Incidents are not measured."),
)
_LIVE_ORDER = (
    "resolved_auto",
    "resolved_person",
    "resolved_jira",
    "resolved_other",
    "working",
    "case_idle",
    "needs_you",
    "dismissed",
    "excluded",
    "scoring",
    "waiting",
)
# The dismissed node reads "Dismissed as noise", apart from its pill ("Dropped");
# the board says "Dropped as noise", a wording changed on #3268.
# The needs_you node counts alerts in the range, so it is not labelled Needs you.
_NODE_LABELS = {
    **TERMINAL_LABELS,
    "dismissed": "Dismissed as noise",
    "needs_you": "On a case that needs you",
}
_CLOSED = "closed"
_BREAKDOWN = ("alarm", "approve", "not_settled", "held_dismissal")
_OPEN_PHASE = ("running", "pending_approval")


def completion_level(sample: int, completed: int) -> Optional[str]:
    if sample <= 0:
        return None
    rate = completed / sample
    if rate >= GOOD_AT:
        return "good"
    if rate >= FAIR_AT:
        return "fair"
    return "poor"


# These nodes open Cases, which lists cases; the node says how many its alerts are in.
_CASE_STATES = frozenset(
    {
        "needs_you",
        "working",
        "case_idle",
        "resolved_auto",
        "resolved_person",
        "resolved_jira",
        "resolved_other",
    }
)


def _case_arrivals(rows: list[dict]) -> dict:
    """The line beside the alert arrivals: cases with no alerts, by what started them."""
    tally = Counter(row["origin"] for row in rows)
    origins = [
        {"origin": origin, "label": ORIGIN_LABELS.get(origin, origin), "count": count}
        for origin, count in tally.items()
    ]
    origins.sort(key=lambda o: (-o["count"], o["label"]))
    return {"count": len(rows), "origins": origins, "info": CASE_ARRIVAL_INFO}


def _other_kinds(rows: list[dict], alertless: list[dict], hidden: set) -> list[dict]:
    """``resolved_other`` by closer kind: each kind a Cases ``closed_by`` value, so
    each count opens its own cases. Kinds with neither alerts nor cases are left out."""
    out = []
    for kind, label in OTHER_KINDS.items():
        alerts = [r for r in rows if r.get("closer_kind") == kind]
        cases = {
            r["case_id"]
            for r in alerts
            if r.get("case_id") and r["case_id"] not in hidden
        } | {r["case_id"] for r in alertless if r.get("closer_kind") == kind}
        if alerts or cases:
            out.append(
                {
                    "kind": kind,
                    "label": label,
                    "count": len(alerts),
                    "case_count": len(cases),
                }
            )
    return out


def _outcome_nodes(
    states: list[dict],
    expired: int = 0,
    counted: Optional[dict[str, int]] = None,
    alertless: Optional[list[dict]] = None,
) -> list[dict]:
    """``states`` is one row per finding; ``counted`` adds findings already counted by state.

    ``alertless`` is one row per case holding no alerts: it adds to a node's case
    count, never to its alert count.
    """
    counts = Counter(row["terminal_state"] for row in states)
    counts.update(counted or {})
    # Restricted cases the reader may not read are not counted as cases (#4356);
    # their alerts still are, as alerts are shared.
    hidden = unreadable_cases(row.get("case_id") for row in states)
    cases = {
        state: {
            row["case_id"]
            for row in states
            if row["terminal_state"] == state
            and row.get("case_id")
            and row["case_id"] not in hidden
        }
        | {row["case_id"] for row in alertless or [] if row["terminal_state"] == state}
        for state in _CASE_STATES
    }
    nodes = []
    other = [r for r in states if r["terminal_state"] == "resolved_other"]
    other_cases = [
        r for r in alertless or [] if r["terminal_state"] == "resolved_other"
    ]
    for state in _LIVE_ORDER:
        shows_expired = state == "waiting" and expired > 0
        nodes.append(
            {
                "state": state,
                "label": _NODE_LABELS[state],
                "count": counts.get(state, 0),
                "case_count": len(cases[state]) if state in _CASE_STATES else None,
                "expired_count": expired if shows_expired else None,
                "info": (
                    EXPIRED_INFO
                    if shows_expired
                    else (
                        f"{OTHER_INFO} {CASE_NODE_INFO}"
                        if state == "resolved_other"
                        else CASE_NODE_INFO if state in _CASE_STATES else None
                    )
                ),
                "unmeasured_text": None,
                "kinds": (
                    _other_kinds(other, other_cases, hidden)
                    if state == "resolved_other"
                    else None
                ),
            }
        )
    for state, label, info in _UNMEASURED:
        nodes.append(
            {
                "state": state,
                "label": label,
                "count": None,
                "case_count": None,
                "expired_count": None,
                "info": info,
                "unmeasured_text": UNMEASURED_TEXT,
                "kinds": None,
            }
        )
    return nodes


def _agent_rows(now: datetime) -> list[dict]:
    workflows = WorkflowsService().list_workflows()
    since = now - RATE_WINDOW
    db = get_db_manager()
    with db.session_scope() as session:
        grouped = (
            session.query(
                WorkflowRun.workflow_id,
                RATED_STATUS,
                WorkflowRun.outcome,
                WorkflowRun.stop_cause,
            )
            .filter(
                WorkflowRun.started_at >= since,
                WorkflowRun.status.in_(FINISHED_RUN_STATUSES),
            )
            .all()
        )
        agreement = {
            row["workflow_id"]: {
                "rate": row["agreement_rate"],
                "agreed": row["agreed"],
                "disagreed": row["disagreed"],
            }
            # Shown to a person: closures of cases they may not read are not scored.
            for row in agent_agreement(
                session, since, now, readable=case_read_clause()
            )["by_workflow"]
            if row["agreement_rate"] is not None
        }
        live = (
            session.query(WorkflowRun)
            .filter(
                WorkflowRun.status.in_(LIVE_RUN_STATUSES),
                WorkflowRun.deleted_at.is_(None),
            )
            .all()
        )
        newest: dict[str, WorkflowRun] = {}
        running: Counter[str] = Counter()
        for run in live:
            running[run.workflow_id] += 1
            current = newest.get(run.workflow_id)
            if current is None or (run.started_at, run.run_id) > (
                current.started_at,
                current.run_id,
            ):
                newest[run.workflow_id] = run
        phases: dict[str, WorkflowRunPhase] = {}
        if newest:
            open_phases = (
                session.query(WorkflowRunPhase)
                .filter(
                    WorkflowRunPhase.run_id.in_(
                        [run.run_id for run in newest.values()]
                    ),
                    WorkflowRunPhase.status.in_(_OPEN_PHASE),
                )
                .all()
            )
            for phase in open_phases:
                current = phases.get(phase.run_id)
                if current is None or phase.phase_order > current.phase_order:
                    phases[phase.run_id] = phase
        # Detach the bits we need before the session closes.
        steps = {}
        listed = {workflow["id"] for workflow in workflows}
        for workflow_id, run in newest.items():
            phase = phases.get(run.run_id)
            steps[workflow_id] = phase.phase_id if phase is not None else run.status
            # One agent run alone has no workflow to list under; it shows while it runs.
            if workflow_id not in listed and workflow_id.startswith(AGENT_RUN_PREFIX):
                workflows.append({"id": workflow_id, "name": run.workflow_name})

    by_status: dict[str, Counter[str]] = {}
    faults: dict[str, Counter[str]] = {}
    for workflow_id, status, outcome, cause in grouped:
        tally = by_status.setdefault(workflow_id, Counter())
        if cause in PLATFORM_CAUSES and (
            status == "failed" or outcome == "budget_exhausted"
        ):
            faults.setdefault(workflow_id, Counter())[cause] += 1
        elif status == "completed" and outcome == "budget_exhausted":
            tally["budget"] += 1
        elif status == "completed" and outcome == "data_starved":
            tally["no_data"] += 1
        else:
            # Rows from before outcome and stop_cause existed land here, by status.
            tally[status] += 1

    rows = []
    for workflow in workflows:
        workflow_id = workflow["id"]
        tally = by_status.get(workflow_id, Counter())
        completed = tally.get("completed", 0)
        budget = tally.get("budget", 0)
        no_data = tally.get("no_data", 0)
        failed = tally.get("failed", 0)
        cancelled = tally.get("cancelled", 0)
        # Stopped-short runs stay in the sample but are not completed.
        sample = completed + budget + no_data + failed + cancelled
        rows.append(
            {
                "workflow_id": workflow_id,
                "name": workflow.get("name") or workflow_id,
                "running": running.get(workflow_id, 0),
                "sample_size": sample,
                "rate": None if sample == 0 else completed / sample,
                "level": completion_level(sample, completed),
                "current_step": steps.get(workflow_id),
                "platform_faults": [
                    {"cause": cause, "count": count}
                    for cause, count in faults.get(workflow_id, Counter()).most_common()
                ],
                "stopped_short": {"budget": budget, "no_data": no_data},
                "agreement": agreement.get(workflow_id),
            }
        )
    rows.sort(key=lambda row: (row["name"] or "", row["workflow_id"]))
    return rows


# The feed never reads ``finding.cases``; its ``lazy="selectin"`` default would
# SELECT every linked case row, all of its JSONB, once per finding (#3656).
_FEED_LOAD_OPTIONS = (
    noload(Finding.cases),
    noload(Finding.mitre_prediction_rows),
)


def _feed_items(load) -> list[dict]:
    """Feed items for the findings ``load(session)`` returns; one body for the feed and the single read."""
    db = get_db_manager()
    with db.session_scope() as session:
        staged = []
        for finding in load(session):
            projected = project_finding_source_evidence_for_list(
                {"entity_context": finding.entity_context}
            )
            context = projected.get("entity_context")
            evidence = (
                context.get("source_evidence") if isinstance(context, dict) else None
            )
            created = finding.created_at.isoformat() if finding.created_at else None
            staged.append(
                {
                    "finding_id": finding.finding_id,
                    "severity": finding.severity,
                    "data_source": finding.data_source,
                    "external_id": finding.external_id,
                    "title": finding.title,
                    "description": finding.description,
                    "created_at": created,
                    "evidence_links": list(finding.evidence_links or []),
                    "source_evidence": evidence,
                    "noise_marked": finding.noise_marked_at is not None,
                }
            )
    kinds: dict[str, str] = {}
    states = finding_states([row["finding_id"] for row in staged], kinds=kinds)
    hidden = unreadable_cases(case_id for _, case_id in states.values())
    link_configs: dict[str, dict[str, str]] = {}
    items = []
    for row in staged:
        external_id = row.pop("external_id")
        evidence_links = row.pop("evidence_links")
        state, case_id = states[row["finding_id"]]
        items.append(
            {
                **row,
                "source_link": resolve_source_link(
                    {
                        "evidence_links": evidence_links,
                        "data_source": row["data_source"],
                        "external_id": external_id,
                    },
                    configs=link_configs,
                ),
                "case_id": None if case_id in hidden else case_id,
                "case_restricted": case_id in hidden,
                "terminal_state": state,
                # which of resolved_other's kinds closed its case, for the rail pill
                "closer_kind": kinds.get(row["finding_id"]),
            }
        )
    return items


def alert_values(finding_ids: list) -> list[dict]:
    """The entity context of each of ``finding_ids``, raw event left out: a hidden
    reader's known values for feed prose naming them with no field beside it (#6998)."""
    ids = [fid for fid in finding_ids if fid]
    if not ids:
        return []
    if _demo_on():
        # the demo feed is built from the demo findings, not the database
        from core.findings.demo_reads import load_demo

        wanted = set(ids)
        contexts = [
            f.get("entity_context")
            for f in load_demo()[0]
            if f.get("finding_id") in wanted
        ]
        return [
            {k: v for k, v in c.items() if k != "source_evidence"}
            for c in contexts
            if isinstance(c, dict)
        ]
    with get_db_manager().session_scope() as session:
        rows = (
            session.query(Finding.entity_context.op("-")("source_evidence"))
            .filter(Finding.finding_id.in_(ids))
            .all()
        )
    return [row[0] for row in rows if row[0]]


def _feed() -> list[dict]:
    # excluded findings are hidden, as the findings queue hides them
    return _feed_items(
        lambda session: session.query(Finding)
        .options(*_FEED_LOAD_OPTIONS)
        .filter(
            Finding.noise_marked_at.is_(None),
            is_evidence_finding(),
            exclusion_view_filter("hide"),
        )
        .order_by(Finding.created_at.desc(), Finding.finding_id.desc())
        .limit(FEED_LIMIT)
        .all()
    )


def _iso(when: Optional[datetime]) -> Optional[str]:
    return when.isoformat() if when is not None else None


def _item_bucket(item: dict) -> str:
    group = item.get("group")
    return group if group in _BREAKDOWN else "approve"


def _needs_you_open(read: dict) -> dict:
    """Needs you from one ``needs_you()`` read: count, breakdown, what Cases cannot list."""
    items = read.get("items") or []
    count = int(read.get("count") or 0)
    buckets = {key: 0 for key in _BREAKDOWN}
    seen: set[str] = set()
    caseless = 0
    for item in items:
        if item.get("restricted"):
            continue
        ids = [one for one in item.get("case_ids") or [] if one]
        if not ids:
            caseless += 1
            buckets[_item_bucket(item)] += 1
            continue
        for case_id in ids:
            if case_id in seen:
                continue
            seen.add(case_id)
            buckets[_item_bucket(item)] += 1
    unreadable = max(0, count - len(seen) - caseless)
    closed = 0
    if seen:
        db = get_db_manager()
        with db.session_scope() as session:
            closed = (
                session.query(Case.case_id)
                .filter(Case.case_id.in_(sorted(seen)), Case.status == _CLOSED)
                .count()
            )
    return {
        "count": count,
        "alarm": buckets["alarm"],
        "approve": buckets["approve"],
        "not_settled": buckets["not_settled"],
        "held_dismissal": buckets["held_dismissal"],
        "unreadable": unreadable,
        "list_cannot_show": caseless + unreadable + closed,
        "case_ids": seen,
    }


def _open_now_live() -> dict:
    """Standing open-now counts. Independent of the Overview range."""
    line: dict = {
        "needs_you": None,
        "needs_you_error": False,
        "working": None,
        "idle": None,
        "cases_error": False,
        "restricted_not_counted": None,
        "restricted_error": False,
        "last_alert_at": None,
        "last_alert_error": False,
        "last_run_ended_at": None,
        "last_run_error": False,
        "demo": False,
    }
    ids: Optional[set[str]] = None
    try:
        packed = _needs_you_open(needs_you())
        ids = packed.pop("case_ids")
        line["needs_you"] = packed
    except Exception:
        logger.warning("Overview open-now could not read Needs you", exc_info=True)
        line["needs_you_error"] = True
    db = get_db_manager()
    if ids is not None:
        try:
            with db.session_scope() as session:
                strip = CaseRepository(session).strip(needs_you_ids=ids)
                line["working"] = int(strip.working)
                line["idle"] = int(strip.idle)
        except Exception:
            logger.warning(
                "Overview open-now could not read Working and Idle", exc_info=True
            )
            line["cases_error"] = True
            line["working"] = None
            line["idle"] = None
    else:
        line["cases_error"] = True
    try:
        with db.session_scope() as session:
            line["restricted_not_counted"] = CaseRepository(session).hidden_count()
    except Exception:
        logger.warning(
            "Overview open-now could not read restricted cases", exc_info=True
        )
        line["restricted_error"] = True
    try:
        with db.session_scope() as session:
            newest = (
                session.query(Finding.created_at)
                .filter(is_evidence_finding())
                .order_by(Finding.created_at.desc(), Finding.finding_id.desc())
                .limit(1)
                .scalar()
            )
            line["last_alert_at"] = _iso(newest)
    except Exception:
        logger.warning("Overview open-now could not read the last alert", exc_info=True)
        line["last_alert_error"] = True
        line["last_alert_at"] = None
    try:
        with db.session_scope() as session:
            newest = (
                session.query(WorkflowRun.finished_at)
                .filter(
                    WorkflowRun.status.in_(FINISHED_RUN_STATUSES),
                    WorkflowRun.finished_at.isnot(None),
                )
                .order_by(WorkflowRun.finished_at.desc(), WorkflowRun.run_id.desc())
                .limit(1)
                .scalar()
            )
            line["last_run_ended_at"] = _iso(newest)
    except Exception:
        logger.warning("Overview open-now could not read the last run", exc_info=True)
        line["last_run_error"] = True
        line["last_run_ended_at"] = None
    return line


def _open_now_demo(findings: list[dict], cases: list[dict]) -> dict:
    """Demo: every open case needs a person, nothing is working or idle, no run has finished."""
    from core.findings.demo_reads import needs_you_items, parse_utc

    count = int(needs_you_items(cases).get("count") or 0)
    newest = None
    for finding in findings:
        if is_not_evidence_source(finding.get("data_source")):
            continue
        when = parse_utc(finding.get("timestamp") or finding.get("created_at"))
        if when is not None and (newest is None or when > newest):
            newest = when
    return {
        "needs_you": {
            "count": count,
            "alarm": None,
            "approve": None,
            "not_settled": None,
            "held_dismissal": None,
            "unreadable": 0,
            "list_cannot_show": 0,
        },
        "needs_you_error": False,
        "working": 0,
        "idle": 0,
        "cases_error": False,
        "restricted_not_counted": 0,
        "restricted_error": False,
        "last_alert_at": _iso(newest),
        "last_alert_error": False,
        "last_run_ended_at": None,
        "last_run_error": False,
        "demo": True,
    }


def _demo_on() -> bool:
    from core.config import is_demo_mode

    return is_demo_mode()


def _demo_agents() -> list[dict]:
    """Workflow names with no run history. Demo mode does not read stored runs."""
    try:
        workflows = WorkflowsService().list_workflows()
    except Exception:
        logger.warning("Demo overview could not list workflows", exc_info=True)
        return []
    rows = []
    for workflow in workflows:
        workflow_id = workflow["id"]
        rows.append(
            {
                "workflow_id": workflow_id,
                "name": workflow.get("name") or workflow_id,
                "running": 0,
                "sample_size": 0,
                "rate": None,
                "level": None,
                "current_step": None,
                "platform_faults": [],
                "stopped_short": {"budget": 0, "no_data": 0},
                "agreement": None,
            }
        )
    rows.sort(key=lambda row: (row["name"] or "", row["workflow_id"]))
    return rows


def overview_alert(finding_id: str) -> Optional[dict]:
    """One alert in the feed item's shape, noise-marked or older than the feed; None when unknown."""
    if _demo_on():
        from core.findings.demo_reads import load_demo
        from core.findings.demo_reads import overview_alert as demo_alert

        findings, cases = load_demo()
        return demo_alert(findings, cases, finding_id)
    items = _feed_items(
        lambda session: session.query(Finding)
        .options(*_FEED_LOAD_OPTIONS)
        .filter(Finding.finding_id == finding_id)
        .all()
    )
    return items[0] if items else None


def overview_payload(
    day: Optional[date] = None,
    now: Optional[datetime] = None,
    range: str = "today",
) -> dict:
    """One payload for the Overview screen.

    ``range`` is ``today`` (the UTC day, ``day`` by default), ``24h`` (the
    rolling day before ``now``) or ``all``. One window bounds every count.
    """
    if now is None:
        now = utcnow()
    if day is None:
        day = now.date()
    window = utc_day_bounds(day) if range == "today" else range_window(range, now)
    if _demo_on():
        from core.findings.demo_reads import load_demo, overview_parts

        findings, cases = load_demo()
        parts = overview_parts(findings, cases, window=window, feed_limit=FEED_LIMIT)
        return {
            "day": day.isoformat(),
            "range": range,
            **window_fields(range, window),
            "empty": parts["empty"],
            "arrivals": [
                {**row, "source_text": ARRIVAL_SOURCE[range]}
                for row in parts["arrivals"]
            ],
            "case_arrivals": _case_arrivals(parts["alertless"]),
            "outcomes": _outcome_nodes(parts["states"], alertless=parts["alertless"]),
            "running_source": RUNNING_SOURCE,
            "step_source": STEP_SOURCE,
            "rate_info": RATE_INFO,
            "good_at": GOOD_AT,
            "fair_at": FAIR_AT,
            "agents": _demo_agents(),
            "feed": parts["feed"],
            "feed_limit": FEED_LIMIT,
            "open_now": _open_now_demo(findings, cases),
        }
    arrivals = [
        {**row, "source_text": ARRIVAL_SOURCE[range]}
        for row in arrivals_today_by_source(window)
    ]
    counted, on_case, expired = terminal_state_counts_today(window)
    arrival_total = sum(row["count"] for row in arrivals)
    alertless = alertless_cases(window)
    db = get_db_manager()
    with db.session_scope() as session:
        enabled_count = (
            session.query(FederationSource)
            .filter(
                FederationSource.enabled.is_(True),
                is_evidence_source_column(FederationSource.source_id),
            )
            .count()
        )
        # Any evidence finding at all, so Today with nothing yet still shows the diagram and its range control.
        any_finding = (
            arrival_total > 0
            or session.query(Finding.finding_id)
            .filter(is_evidence_finding())
            .limit(1)
            .first()
            is not None
        )
    return {
        "day": day.isoformat(),
        "range": range,
        **window_fields(range, window),
        "empty": enabled_count == 0
        and not any_finding
        and not (alertless or alertless_case_exists()),
        "arrivals": arrivals,
        "case_arrivals": _case_arrivals(alertless),
        "outcomes": _outcome_nodes(on_case, expired, counted, alertless),
        "running_source": RUNNING_SOURCE,
        "step_source": STEP_SOURCE,
        "rate_info": RATE_INFO,
        "good_at": GOOD_AT,
        "fair_at": FAIR_AT,
        "agents": _agent_rows(now),
        "feed": _feed(),
        "feed_limit": FEED_LIMIT,
        "open_now": _open_now_live(),
        "budget": _budget_spent(),
    }


def _budget_spent() -> Optional[dict]:
    """The key's budget warning while it is spent (core/cases/run_retry.py), else None."""
    from core.cases.run_retry import budget_warning

    try:
        with get_db_manager().session_scope() as session:
            found = budget_warning(session)
    except Exception:  # noqa: BLE001 — the Overview reads without it
        logger.warning(
            "could not read the model budget for the Overview", exc_info=True
        )
        return None
    return found if found and found["state"] == "spent" else None
