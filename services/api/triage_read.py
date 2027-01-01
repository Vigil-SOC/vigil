"""One read of the intake queue for the Triage screen.

One row per alert, built from ``Finding``. Which group an alert is in is
``alert_outcomes.alert_group``, the rule Overview reads: ``dismissed``, ``on_case``
(``launched`` when its latest intake row launched, else ``merged``), ``excluded``,
``queued`` or ``not_picked_up``. The latest intake row only adds detail. Ask and schedule
rows have no alert and are all kept, with their own intake state. ``counts``
cover all of them, as SQL aggregates. Kind, source, and state narrow only the returned rows,
in SQL before the cap; only the rows returned are loaded and presented. Ranking
is ``rank_intake_row``; this module does not keep a second sort key.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import (
    DateTime,
    String,
    and_,
    bindparam,
    case,
    cast,
    distinct,
    exists,
    false,
    func,
    literal,
    null,
    or_,
    select,
    text,
)
from sqlalchemy.orm import aliased, noload

from core.agents.projections import run_id_for
from core.audit import trail
from core.auth.permissions import case_read_clause
from core.cases.agent_closure import CALLER_UNAUTHENTICATED
from core.cases.disagreements import history_start, period_bounds
from core.daemon_config import OrchestratorConfig
from core.federation.lag import source_collection_lag
from core.findings import dismissal_samples
from core.findings.alert_outcomes import _cases_for, alert_group
from core.findings.arrival_counts import (
    Window,
    arrivals_today_by_source,
    is_evidence_finding,
    is_not_evidence_source,
    range_window,
    utc_day_bounds,
    window_fields,
)
from core.findings.source_evidence import project_finding_source_evidence_for_list
from core.findings.source_link import resolve_source_link
from core.site import zone_findings
from core.storage.connection import get_db_manager
from core.storage.models import (
    Case,
    DismissalSample,
    Finding,
    IntakeTrigger,
    Investigation,
    User,
    WorkflowRun,
)
from core.storage.service import SHADOW_SKIP
from core.storage.shared_ioc_repository import CaseMatch
from core.time import utcnow
from services.daemon.orchestrator import _link_note, intake_rank_inputs, rank_intake_row

logger = logging.getLogger(__name__)

ROW_CAP = 200
ARRIVAL_INFO = (
    "Arrivals count every finding stored today. The list is one row per alert."
)
_PICKUP_STATES = ("launched", "merged")
# Alert states: Overview's groups spoken in Triage's words (see _rows). Not intake states.
NOISE_STATE = "dismissed"
NOT_PICKED_UP = "not_picked_up"
EXCLUDED_STATE = "excluded"
# An alert whose finding has no data_source counts and filters under this name.
UNKNOWN_SOURCE = "Unknown"
NOISE_LABEL = "Dismissed as noise"
RESTRICTED_LABEL = "Added to a restricted case"
# What a non-reader of a row's restricted case is not shown (#4359).
_CASE_FIELDS = ("case_id", "merged_into", "linked_case", "merge_note", "run_id")

ARRIVAL_INFO_24H = "Findings created in the last 24 hours with this data source. The list is one row per alert."
ARRIVAL_INFO_ALL = "Arrivals count every finding stored. The list is one row per alert."
_TRUST_FLOOR_INFO = {
    "source": "Not recorded yet: Vigil keeps no per-source trust score.",
    "calculation": "The lowest score a finding needs before it is picked up automatically.",
    "limit": "No score is computed, so no floor can be shown.",
}
# The ⓘ copy for each strip figure, worded from what _strip counts, per range.
STRIP_INFO = {
    "picked_up": {
        "source": "Alerts that arrived today (UTC day), as Overview counts them, plus schedule, ask and review rows created today. Alerts triage did not offer are left out.",
        "calculation": "Items that launched a workflow or merged into a case, divided by those items. Matches the table's rows less not-offered alerts.",
    },
    "waiting": {
        "source": "Alerts that arrived today (UTC day) and are waiting for triage.",
        "calculation": "A count of alerts in the Waiting state right now, as Overview counts them. Noise-marked alerts, alerts on a case and alerts matching an active exclusion are left out; queued schedule and ask rows are not alerts.",
    },
    "cases_created_today": {
        "source": "Intake rows launched today (UTC day) that opened a case.",
        "calculation": "The number of distinct cases across those rows.",
    },
    "trust_floor": _TRUST_FLOOR_INFO,
}
STRIP_INFO_24H = {
    "picked_up": {
        "source": "Alerts that arrived in the last 24 hours, as Overview counts them, plus schedule, ask and review rows created in the last 24 hours. Alerts triage did not offer are left out.",
        "calculation": "Items that launched a workflow or merged into a case, divided by those items. Matches the table's rows less not-offered alerts.",
    },
    "waiting": {
        "source": "Alerts that arrived in the last 24 hours and are waiting for triage.",
        "calculation": STRIP_INFO["waiting"]["calculation"],
    },
    "cases_created_today": {
        "source": "Intake rows launched in the last 24 hours that opened a case.",
        "calculation": "The number of distinct cases across those rows.",
    },
    "trust_floor": _TRUST_FLOOR_INFO,
}
STRIP_INFO_ALL = {
    "picked_up": {
        "source": "Alerts from any day, as Overview counts them, plus every schedule, ask and review row. Alerts triage did not offer are left out.",
        "calculation": "Items that launched a workflow or merged into a case, divided by those items. Matches the table's rows less not-offered alerts.",
    },
    "waiting": {
        "source": "Alerts waiting for triage, from any day.",
        "calculation": "A count of alerts in the Waiting state right now, as Overview counts them. Noise-marked alerts, alerts on a case and alerts matching an active exclusion are left out; queued schedule and ask rows are not alerts.",
    },
    "cases_created_today": {
        "source": "Intake rows from any day that launched and opened a case.",
        "calculation": "The number of distinct cases across those rows.",
    },
    "trust_floor": _TRUST_FLOOR_INFO,
}
_ARRIVAL_INFOS = {
    "today": ARRIVAL_INFO,
    "24h": ARRIVAL_INFO_24H,
    "all": ARRIVAL_INFO_ALL,
}
_STRIP_INFOS = {"today": STRIP_INFO, "24h": STRIP_INFO_24H, "all": STRIP_INFO_ALL}

_KIND_LABELS = {
    "detection": "Alert",
    "schedule": "Schedule",
    "human_ask": "Ask",
    "case_review": "Review",
}

# One sentence each for the figures a row's breakdown does not have yet.
BREAKDOWN_INFO = {
    "trust": "Vigil keeps no per-source trust score yet, so none is used in the ranking.",
    "weight": "Vigil keeps no per-row weight yet, so none is used in the ranking.",
    "score": "No score is computed, so there is nothing to compare against a floor.",
    "reason": (
        "A case the alert joined, or why it was not picked up, read from its latest "
        "intake row. A not-offered alert quotes triage's severity and confidence and "
        "the review bar as they stood when triage finished."
    ),
}

# An expiry says only that nobody looked: it is not a verdict on the alert.
_NOT_PICKED_UP_REASONS = {
    "ttl_expired": "Expired: no agent picked it up before its time in the queue ran out.",
    "ttl_expired_autoops_off": (
        "Expired while AutoOps was off: no agent could pick it up, "
        "and nobody has looked at it."
    ),
    "excluded": "Taken off the queue: it matched an active exclusion at the time.",
    "excluded_ip": "Taken off the queue: it named an excluded IP at the time.",
    "case_closed": "Taken off the queue: the case it names was closed after it was requested.",
}


def _not_picked_up_reason(row: IntakeTrigger) -> Optional[str]:
    """What the alert's latest intake row says happened; None when it says nothing."""
    if row.state == "not_offered":
        return row.reason
    return _NOT_PICKED_UP_REASONS.get(row.reason or "")


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.replace(tzinfo=None)
    return value.isoformat()


def _naive(value: Optional[datetime]) -> Optional[datetime]:
    if value is not None and value.tzinfo is not None:
        return value.replace(tzinfo=None)
    return value


def _state_label(
    state: str,
    case_id: Optional[str],
    merged_into: Optional[str],
    case_ids: set[str],
    rescued: bool = False,
) -> tuple[str, Optional[str]]:
    """Display word and the case door, when the id is still a case."""
    if state == "queued":
        # a rescued alert already passed triage; it waits on investigation
        return ("Waiting for investigation" if rescued else "Waiting for triage"), None
    if state == "launched":
        if case_id:
            return "Started a case", case_id
        return "Picked up", None
    if state == "merged":
        # the door only when the id is still a case; never the id as the label
        return "Added to a case", merged_into if merged_into in case_ids else None
    if state == "expired":
        return "Expired", None
    if state == NOT_PICKED_UP:
        return "Not picked up", None
    if state == NOISE_STATE:
        return NOISE_LABEL, None
    if state == EXCLUDED_STATE:
        return "Excluded", None
    return state, None


def _workflow(payload: dict, investigation_workflow: Optional[str]) -> str:
    raw = payload.get("workflow_id")
    if isinstance(raw, str) and raw.strip():
        return raw
    if investigation_workflow:
        return investigation_workflow
    return ""


_DOCUMENT_KEYS = {"human_ask": "document", "schedule": "hypothesis"}
# Payload keys a row returns (#5772): services/daemon/processor.py DISMISS_PRECEDENT_KEY.
_PUBLIC_PAYLOAD_KEYS = ("dismiss_precedent",)


def _document_line(kind: str, payload: dict) -> Optional[str]:
    text = payload.get(_DOCUMENT_KEYS.get(kind))
    if not isinstance(text, str):
        return None
    line = " ".join(text.split())
    return line or None


def _ranking(row: dict, now: datetime, config: OrchestratorConfig) -> dict:
    ttl = config.intake_ttl_seconds
    band, promoted, age, raised = intake_rank_inputs(
        row,
        now=now,
        ttl_seconds=ttl,
        promote_fraction=config.intake_ttl_promote_fraction,
    )
    return {
        "severity_band": band,
        "age_seconds": age,
        "ttl_seconds": ttl,
        "last_quarter": promoted,
        # what launches it ahead of older rows in its band; null when nothing does
        "raised_by": raised,
    }


def _sources(window: Window, now: datetime) -> list[dict]:
    """Arrivals in ``window`` (all time when None) already keep enabled sources. Lag only annotates those."""
    arrivals = {
        row["data_source"]: row["count"] for row in arrivals_today_by_source(window)
    }
    lags = {row["source_id"]: row for row in source_collection_lag(now)}
    sources = []
    for name in sorted(arrivals):
        lag = lags.get(name)
        sources.append(
            {
                "data_source": name,
                "arrivals": arrivals[name],
                "lag_seconds": None if lag is None else lag["lag_seconds"],
                "quiet": None if lag is None else lag["quiet"],
            }
        )
    return sources


# The source name of a row that is not an alert.
_OTHER_SOURCES = {
    "schedule": "Schedule",
    "human_ask": "Ask",
    "case_review": "Review",
}


def _finding_source(data_source):
    return func.coalesce(func.nullif(data_source, ""), literal(UNKNOWN_SOURCE))


def _other_source():
    """The source name of a schedule, ask or case review row: it has no alert of its own."""
    return case(
        *(
            (IntakeTrigger.kind == kind, literal(name))
            for kind, name in _OTHER_SOURCES.items()
        ),
        else_=literal(UNKNOWN_SOURCE),
    )


def _rows(session, window: Window, only=None):
    """Every alert in range as one row, plus the schedule and ask rows.

    An alert's ``state`` comes from ``alert_group``. ``intake_id`` is its latest
    intake row, null when it has none: a queued row is always the latest, since
    only one may be queued per alert and a new row waits for the old to be decided.
    ``arrived_at`` is when the alert arrived (an Ask or schedule row's own
    creation); with ``window`` set only rows that arrived in it are kept. ``only``
    narrows the alerts to those matching a clause on ``Finding``.
    """
    newer = aliased(IntakeTrigger)
    alert = session.query(
        Finding.finding_id.label("finding_id"),
        Finding.data_source.label("data_source"),
        Finding.severity.label("severity"),
        Finding.created_at.label("arrived_at"),
        alert_group().label("grp"),
        Finding.noise_marked_by_kind.label("noise_kind"),
        Finding.noise_marked_at.label("noise_at"),
    ).filter(is_evidence_finding())
    if only is not None:
        alert = alert.filter(only)
    if window is not None:
        start, end = window
        alert = alert.filter(Finding.created_at >= start, Finding.created_at < end)
    # OFFSET 0 keeps Postgres from inlining ``grp`` into each CASE and filter that
    # reads it, so the group (and its exclusion scan) is computed once per alert.
    alert = alert.offset(0).subquery("alerts")
    alerts = (
        session.query(
            IntakeTrigger.id.label("intake_id"),
            alert.c.finding_id.label("finding_id"),
            cast(literal("detection"), String).label("kind"),
            cast(
                case(
                    (alert.c.grp == "dismissed", literal(NOISE_STATE)),
                    (
                        alert.c.grp == "on_case",
                        case(
                            (IntakeTrigger.state == "launched", literal("launched")),
                            else_=literal("merged"),
                        ),
                    ),
                    (alert.c.grp == "excluded", literal(EXCLUDED_STATE)),
                    (alert.c.grp == "scoring", literal("queued")),
                    else_=literal(NOT_PICKED_UP),
                ),
                String,
            ).label("state"),
            _finding_source(alert.c.data_source).label("source"),
            IntakeTrigger.priority.label("priority"),
            alert.c.severity.label("severity"),
            func.coalesce(IntakeTrigger.created_at, alert.c.arrived_at).label(
                "created_at"
            ),
            # decided rows sort newest first by this; an undecided one by its arrival
            func.coalesce(IntakeTrigger.decided_at, alert.c.arrived_at).label(
                "order_at"
            ),
            alert.c.arrived_at.label("arrived_at"),
            # the strip leaves out an alert whose latest intake row was never offered
            IntakeTrigger.state.label("intake_state"),
            # who dismissed it, and when: a run's noise mark, or triage's not-offered row
            alert.c.noise_kind.label("noise_kind"),
            alert.c.noise_at.label("noise_at"),
            IntakeTrigger.reason.label("intake_reason"),
        )
        .select_from(alert)
        .outerjoin(
            IntakeTrigger,
            and_(
                IntakeTrigger.finding_id == alert.c.finding_id,
                ~exists().where(
                    newer.finding_id == IntakeTrigger.finding_id,
                    newer.id > IntakeTrigger.id,
                ),
            ),
        )
    )
    others = session.query(
        IntakeTrigger.id,
        IntakeTrigger.finding_id,
        IntakeTrigger.kind,
        IntakeTrigger.state,
        _other_source(),
        IntakeTrigger.priority,
        cast(null(), String),
        IntakeTrigger.created_at,
        IntakeTrigger.decided_at,
        IntakeTrigger.created_at,
        IntakeTrigger.state,
        cast(null(), String),
        cast(null(), DateTime),
        cast(null(), String),
    ).filter(IntakeTrigger.kind != "detection")
    if window is not None:
        others = others.filter(
            IntakeTrigger.created_at >= start, IntakeTrigger.created_at < end
        )
    return alerts.union_all(others).subquery("triage_rows")


def _dismissed_by(rows, by: str, window: Window):
    """Alerts now dismissed by agents (a run's noise mark, or triage's own dismissal)
    or by people; ``window`` bounds when the dismissal was made, not when the alert arrived.
    """

    def within(column):
        if window is None:
            return column.isnot(None)
        return and_(column >= window[0], column < window[1])

    if by == "people":
        return and_(
            rows.c.state == NOISE_STATE,
            rows.c.noise_kind == "analyst",
            within(rows.c.noise_at),
        )
    run = and_(
        rows.c.state == NOISE_STATE,
        rows.c.noise_kind == "agent",
        within(rows.c.noise_at),
    )
    # Triage writes no noise mark: its dismissal is a not-offered row with its own reason.
    triage = and_(
        rows.c.state == NOT_PICKED_UP,
        rows.c.intake_state == "not_offered",
        rows.c.intake_reason.startswith(dismissal_samples.TRIAGE_DISMISS_PREFIX),
        within(rows.c.order_at),
    )
    return or_(run, triage)


def _filtered(
    query,
    rows,
    kind: Optional[str],
    source: Optional[str],
    state: Optional[str],
    drawn: Optional[date] = None,
    by: Optional[str] = None,
    window: Window = None,
    finding_ids: Optional[set[str]] = None,
):
    if finding_ids is not None:
        # A zone's alerts (#7207); an empty set keeps none.
        query = query.filter(
            rows.c.finding_id.in_(sorted(finding_ids)) if finding_ids else false()
        )
    if by:
        query = query.filter(
            rows.c.kind == "detection", _dismissed_by(rows, by, window)
        )
    if drawn is not None:
        # Alerts whose dismissal was drawn that UTC day, answered or not.
        start, end = dismissal_samples.day_bounds(drawn)
        query = query.filter(
            rows.c.kind == "detection",
            rows.c.finding_id.in_(
                select(DismissalSample.finding_id).where(
                    DismissalSample.drawn_at >= start, DismissalSample.drawn_at < end
                )
            ),
        )
    if kind:
        query = query.filter(rows.c.kind == kind)
    if state:
        query = query.filter(rows.c.state == state)
    if source:
        query = query.filter(rows.c.source == source)
    return query


# (intake_id, finding_id, state): an alert may have no intake row, and its state is the shared rule's.
RowKey = tuple[Optional[int], Optional[str], str]
# (kind, state, source, offered, rows): one group of the triage rows; ``offered`` is
# False for an alert whose latest intake row is not_offered.
Group = tuple[str, str, str, bool, int]


def _page_keys(
    session,
    rows,
    kind: Optional[str],
    source: Optional[str],
    state: Optional[str],
    now: datetime,
    config: OrchestratorConfig,
    groups: list[Group],
    drawn: Optional[date] = None,
    by: Optional[str] = None,
    window: Window = None,
    finding_ids: Optional[set[str]] = None,
    overruled_at: Optional[dict[str, datetime]] = None,
) -> tuple[list[RowKey], int]:
    """``(intake_id, finding_id, state)`` of the rows shown, in order, and how many rows match."""
    # The filters are equalities on the grouped columns, so the grouped counts
    # already hold how many rows match; counting again would read every row.
    matching = [
        (row_state, n)
        for row_kind, row_state, row_source, _offered, n in groups
        if (not kind or row_kind == kind)
        and (not state or row_state == state)
        and (not source or row_source == source)
    ]
    matched = sum(n for _, n in matching)
    scoped = drawn is not None or bool(by) or overruled_at is not None
    if scoped or finding_ids is not None:
        # The sample, who dismissed it and the zone are not grouped columns, so count directly.
        matched = _filtered(
            session.query(func.count()).select_from(rows),
            rows,
            kind,
            source,
            state,
            drawn,
            by,
            window,
            finding_ids,
        ).scalar()
    if overruled_at is not None:
        # Newest overruling first, whatever became of the alert since; the trail's
        # dates are not a column here, so sort the keys (one per overruled alert).
        keys = [
            tuple(row)
            for row in _filtered(
                session.query(rows.c.intake_id, rows.c.finding_id, rows.c.state),
                rows,
                kind,
                source,
                state,
                drawn,
                by,
                window,
                finding_ids,
            )
        ]
        keys.sort(key=lambda k: (overruled_at[k[1]], k[1]), reverse=True)
        return keys[:ROW_CAP], matched
    if drawn is not None:
        # Few rows: one query, the unchecked dismissals first, then newest first.
        unchecked = exists().where(
            DismissalSample.finding_id == rows.c.finding_id,
            DismissalSample.answer.is_(None),
        )
        keys = [
            tuple(row)
            for row in _filtered(
                session.query(rows.c.intake_id, rows.c.finding_id, rows.c.state),
                rows,
                kind,
                source,
                state,
                drawn,
                by,
                window,
                finding_ids,
            )
            .order_by(
                unchecked.desc(),
                rows.c.order_at.desc().nullslast(),
                rows.c.intake_id.nullsfirst(),
                rows.c.finding_id,
            )
            .limit(ROW_CAP)
        ]
        return keys, matched
    # Every queued row, with only what rank_intake_row reads; never ORDER BY severity.
    # Not read at all when the counts say no matching row is queued.
    queued_rows = (
        _filtered(
            session.query(
                rows.c.intake_id,
                rows.c.kind,
                rows.c.priority,
                rows.c.created_at,
                rows.c.finding_id,
                rows.c.severity,
            ).filter(rows.c.state == "queued"),
            rows,
            kind,
            source,
            state,
            None,
            by,
            window,
            finding_ids,
        ).order_by(rows.c.intake_id)
        if scoped or any(row_state == "queued" for row_state, _ in matching)
        else ()
    )
    queued = []
    for row_id, row_kind, priority, created, finding_id, severity in queued_rows:
        row = {
            "id": row_id,
            "kind": row_kind,
            "priority": priority,
            "created_at": _naive(created),
            "finding_id": finding_id,
        }
        if finding_id is not None:
            row["_finding"] = {"severity": severity}
        queued.append(row)
    # The entity context the daemon's raised term reads, so both orders agree.
    contexts = dict(
        session.query(Finding.finding_id, Finding.entity_context).filter(
            Finding.finding_id.in_(
                {row["finding_id"] for row in queued if "_finding" in row}
            )
        )
    )
    for row in queued:
        if "_finding" in row:
            row["_finding"]["entity_context"] = contexts.get(row["finding_id"])
    queued.sort(
        key=lambda row: rank_intake_row(
            row,
            now=now,
            ttl_seconds=config.intake_ttl_seconds,
            promote_fraction=config.intake_ttl_promote_fraction,
        )
    )
    keys: list[RowKey] = [
        (row["id"], row["finding_id"], "queued") for row in queued[:ROW_CAP]
    ]
    room = ROW_CAP - len(keys)
    if room > 0:
        # Newest first; a decided row with no decided_at sorts last.
        keys += [
            (row_id, finding_id, row_state)
            for row_id, finding_id, row_state in _filtered(
                session.query(rows.c.intake_id, rows.c.finding_id, rows.c.state).filter(
                    rows.c.state != "queued"
                ),
                rows,
                kind,
                source,
                state,
                None,
                by,
                window,
                finding_ids,
            )
            .order_by(
                rows.c.order_at.desc().nullslast(),
                rows.c.intake_id.nullsfirst(),
                rows.c.finding_id,
            )
            .limit(room)
        ]
    return keys, matched


def _never_queued_id(finding_id: str) -> int:
    """A stable negative id for a row with no intake id; intake ids are positive."""
    digest = hashlib.sha256(finding_id.encode()).digest()
    # 48 bits stay a safe integer in the browser
    return -(int.from_bytes(digest[:6], "big") + 1)


def _load(
    session, keys: list[RowKey]
) -> tuple[list[dict], dict[str, dict], dict[str, str], set[str]]:
    """The shown rows in ``keys`` order, and only their findings, workflows, cases."""
    if not keys:
        return [], {}, {}, set()
    ids = [row_id for row_id, _finding_id, _state in keys if row_id is not None]
    by_id = {}
    if ids:
        by_id = {
            row.id: row
            for row in session.query(IntakeTrigger).filter(IntakeTrigger.id.in_(ids))
        }
    triggers = [by_id[row_id] for row_id in ids if row_id in by_id]
    finding_ids = {fid for _row_id, fid, _state in keys if fid}
    findings: dict[str, dict] = {}
    if finding_ids:
        # Triage never reads ``Finding.cases``; ``noload`` keeps it from loading
        # each linked case's JSONB (#3656).
        for finding in (
            session.query(Finding)
            .options(noload(Finding.cases), noload(Finding.mitre_prediction_rows))
            .filter(Finding.finding_id.in_(finding_ids))
        ):
            findings[finding.finding_id] = {
                "finding_id": finding.finding_id,
                "severity": finding.severity,
                "data_source": finding.data_source,
                "external_id": finding.external_id,
                "evidence_links": list(finding.evidence_links or []),
                "entity_context": finding.entity_context,
                "title": finding.title,
                "description": finding.description,
                "ai_enrichment": finding.ai_enrichment,
                "created_at": finding.created_at,
                "rescued_at": finding.rescued_at,
                "rescued_by": finding.rescued_by,
                "rescue_reason": finding.rescue_reason,
                "emulation": finding.emulation,
                "noise_marked_at": finding.noise_marked_at,
                "noise_marked_by": finding.noise_marked_by,
                "noise_marked_by_kind": finding.noise_marked_by_kind,
            }
    # A rescue names who by username, as the audit trail does.
    rescuers = {f["rescued_by"] for f in findings.values() if f["rescued_by"]}
    if rescuers:
        names = dict(
            session.query(User.user_id, User.username).filter(
                User.user_id.in_(rescuers)
            )
        )
        for f in findings.values():
            if f["rescued_by"]:
                f["rescued_by"] = names.get(f["rescued_by"], f["rescued_by"])
    # The case Overview counts an on-case alert under, for a row with no door of its own.
    linked = {
        finding_id: case.case_id
        for finding_id, case in _cases_for(
            session,
            [fid for _row_id, fid, state in keys if fid and state in _PICKUP_STATES],
        ).items()
    }
    inv_ids = {row.investigation_id for row in triggers if row.investigation_id}
    workflows: dict[str, str] = {}
    if inv_ids:
        for inv_id, workflow_id in (
            session.query(Investigation.investigation_id, Investigation.workflow_id)
            .filter(Investigation.investigation_id.in_(inv_ids))
            .all()
        ):
            workflows[inv_id] = workflow_id
    # A run id is derived from the investigation, so only a recorded run earns a door.
    derived = {inv_id: run_id_for(inv_id) for inv_id in inv_ids}
    recorded: set[str] = set()
    if derived:
        recorded = {
            run_id
            for (run_id,) in session.query(WorkflowRun.run_id).filter(
                WorkflowRun.run_id.in_(derived.values()),
                WorkflowRun.deleted_at.is_(None),
            )
        }
    merged = {row.merged_into for row in triggers if row.merged_into}
    activities: dict[str, list] = {}
    if merged:
        activities = {
            case_id: acts or []
            for case_id, acts in session.query(Case.case_id, Case.activities)
            .filter(Case.case_id.in_(merged))
            .all()
        }
    case_ids = set(activities)
    # The Case a queued ask or schedule names lives only in its payload.
    asked = {
        cid
        for row in triggers
        if isinstance(row.payload, dict)
        and isinstance(cid := row.payload.get("case_id"), str)
        and cid
    }
    # Restricted cases the caller can't read, among every case a row names.
    named = (
        {cid for row in triggers for cid in (row.case_id, row.merged_into) if cid}
        | set(linked.values())
        | asked
    )
    hidden: set[str] = set()
    if named:
        hidden = {
            cid
            for (cid,) in session.query(Case.case_id).filter(
                Case.case_id.in_(named), ~case_read_clause()
            )
        }
    # A document whose Case is gone can't be checked against it, so it is withheld.
    gone: set[str] = set()
    if asked:
        gone = asked - {
            cid
            for (cid,) in session.query(Case.case_id).filter(Case.case_id.in_(asked))
        }
    rows = []
    for row_id, finding_id, state in keys:
        row = by_id.get(row_id) if row_id is not None else None
        finding = findings.get(finding_id or "")
        if row is None:
            # an alert with no intake row
            if finding is not None:
                rows.append(
                    _hide_restricted(
                        _no_intake_row(finding, state, linked.get(finding_id or "")),
                        hidden,
                    )
                )
            continue
        raw = row.payload if isinstance(row.payload, dict) else {}
        # The signed tool principal is for the worker, not the queue. A reader of
        # this row is not a holder of the internal token, and does not need it.
        payload = {key: value for key, value in raw.items() if key != "principal"}
        rows.append(
            _hide_restricted(
                {
                    "id": row.id,
                    "kind": row.kind,
                    "state": state,
                    "source": (
                        _finding_name(finding)
                        if row.kind == "detection"
                        else _OTHER_SOURCES.get(row.kind, UNKNOWN_SOURCE)
                    ),
                    "priority": row.priority,
                    "finding_id": row.finding_id,
                    "payload": payload,
                    "investigation_id": row.investigation_id,
                    "run_id": (
                        derived[row.investigation_id]
                        if derived.get(row.investigation_id) in recorded
                        else None
                    ),
                    "case_id": row.case_id,
                    "merged_into": row.merged_into,
                    "linked_case": linked.get(row.finding_id or ""),
                    "merge_note": (
                        _merge_note(row, activities.get(row.merged_into or "", []))
                        if state == "merged"
                        else None
                    ),
                    "reason": (
                        _not_picked_up_reason(row)
                        if state == NOT_PICKED_UP
                        or (row.kind != "detection" and state == "expired")
                        else None
                    ),
                    "created_at": _naive(row.created_at),
                    "decided_at": _naive(row.decided_at),
                },
                hidden,
                gone,
            )
        )
    return rows, findings, workflows, case_ids


def _hide_restricted(
    row: dict, hidden: set[str], gone: frozenset | set = frozenset()
) -> dict:
    """A row on a case the caller can't read names no case, run or note, and
    shows no document from it (one named only in the payload included)."""
    if hidden and any(row.get(f) in hidden for f in _CASE_FIELDS[:3]):
        row.update(dict.fromkeys(_CASE_FIELDS), restricted=True)
    asked = row["payload"].get("case_id")
    if row.get("restricted") or (isinstance(asked, str) and asked in hidden | gone):
        row["payload"] = {
            k: v for k, v in row["payload"].items() if k not in _DOCUMENT_KEYS.values()
        }
    return row


def _finding_name(finding: Optional[dict]) -> str:
    data_source = (finding or {}).get("data_source")
    return (
        data_source if isinstance(data_source, str) and data_source else UNKNOWN_SOURCE
    )


def _no_intake_row(finding: dict, state: str, linked_case: Optional[str]) -> dict:
    """An alert no intake row ever named: not picked up, dismissed, or on a case."""
    return {
        "id": _never_queued_id(finding["finding_id"]),
        "kind": "detection",
        "state": state,
        "source": _finding_name(finding),
        "priority": None,
        "finding_id": finding["finding_id"],
        "payload": {},
        "investigation_id": None,
        "case_id": None,
        "merged_into": None,
        "linked_case": linked_case,
        "merge_note": None,
        "reason": None,
        "created_at": _naive(finding.get("created_at")),
        "decided_at": None,
    }


def _merge_note(row, case_activities: list) -> Optional[str]:
    """What a merged row matched, from the Case's ``alert_added`` activity; None when unknown."""
    if row.state != "merged":
        return None
    if row.reason == "finding_on_open_case":
        return "already on this case"
    if row.reason == "storm":
        return f"joined storm case {row.merged_into}"
    if row.reason not in ("entity_on_open_case", "ticket_on_open_case"):
        return None
    for activity in case_activities:
        details = activity.get("details") if isinstance(activity, dict) else None
        if (
            isinstance(details, dict)
            and activity.get("activity_type") == "alert_added"
            and details.get("finding_id") == row.finding_id
            and details.get("matched_key")
        ):
            return _link_note(
                CaseMatch(
                    row.merged_into,
                    details["matched_key"],
                    bool(details.get("same_alert")),
                    details.get("finding_type"),
                )
            )
    return None


def _evidence(finding: Optional[dict]) -> Optional[dict]:
    if not finding:
        return None
    projected = project_finding_source_evidence_for_list(
        {"entity_context": finding.get("entity_context")}
    )
    context = projected.get("entity_context")
    if not isinstance(context, dict):
        return None
    evidence = context.get("source_evidence")
    return evidence if isinstance(evidence, dict) else None


_VERDICT_SEVERITIES = ("critical", "high", "medium", "low")


def _triage(finding: Optional[dict]) -> dict:
    """What the daemon's triage saved for this alert, read as stored.

    ``done`` carries the saved severity, category, confidence and reasoning; a
    field triage did not give, or gave out of range, is null rather than a
    default. ``failed`` is a recorded error with no saved result. ``skipped`` is
    a storm member the daemon left untriaged for its storm case. ``none`` is no
    result at all: not triaged yet, or it arrived while triage was off.
    """
    enrichment = (finding or {}).get("ai_enrichment")
    enrichment = enrichment if isinstance(enrichment, dict) else {}
    stored = enrichment.get("ai_triage")
    result = stored.get("result") if isinstance(stored, dict) else None
    if isinstance(result, dict) and result:
        severity = result.get("severity")
        category = result.get("category")
        confidence = result.get("confidence")
        reasoning = result.get("reasoning")
        when = stored.get("timestamp")
        return {
            "state": "done",
            "severity": severity if severity in _VERDICT_SEVERITIES else None,
            "category": category if isinstance(category, str) and category else None,
            "confidence": (
                float(confidence)
                if isinstance(confidence, (int, float))
                and not isinstance(confidence, bool)
                and 0.0 <= confidence <= 1.0
                else None
            ),
            "reasoning": (
                reasoning if isinstance(reasoning, str) and reasoning else None
            ),
            "triaged_at": when if isinstance(when, str) else None,
        }
    error = enrichment.get("ai_triage_error")
    if isinstance(error, str) and error:
        return {"state": "failed", "error": error}
    skipped = enrichment.get("ai_triage_skipped")
    when = enrichment.get("ai_triage_skipped_at")
    when = when if isinstance(when, str) else None
    if skipped == "storm":
        return {"state": "skipped", "reason": "storm", "skipped_at": when}
    if isinstance(skipped, str) and skipped.startswith(f"{SHADOW_SKIP}:"):
        # Its rule is a Falco or Tetragon copy in shadow: counted, never triaged.
        why = skipped.partition(":")[2].strip()
        return {"state": "skipped", "reason": "shadow", "why": why, "skipped_at": when}
    return {"state": "none"}


_TI_OUTCOMES = ("hit", "no_hit", "nothing_to_check", "could_not_check")


def _rescue(finding: Optional[dict]) -> Optional[dict]:
    """A person's word that triage was wrong and the alert is real, or None."""
    if not finding or not finding.get("rescued_at"):
        return None
    return {
        "by": finding.get("rescued_by"),
        "at": _iso(finding["rescued_at"]),
        "reason": finding.get("rescue_reason"),
    }


def _sample(finding: Optional[dict]) -> Optional[dict]:
    """The alert's dismissal drawn for a check, or None. It outlives a rescue."""
    sample = (finding or {}).get("sample")
    if not sample:
        return None
    return {
        "drawn_at": _iso(sample["drawn_at"]),
        "kind": sample["kind"],
        "run_id": sample["run_id"],
        "reason": sample["reason"],
        "answer": sample["answer"],
        "answered_by": sample["answered_by"],
        "answered_at": _iso(sample["answered_at"]),
    }


def _dismissal(row: dict, finding: Optional[dict]) -> Optional[dict]:
    """Who dismissed the alert now, and what permitted it. ``permitted`` is read from the
    trail entry a run's dismissal writes; null when none was recorded (a dismissal made
    before it was kept, and every triage dismissal), and never inferred."""
    finding = finding or {}
    kind = finding.get("noise_marked_by_kind")
    # a mark of no recorded kind is not claimed for agents or for people
    if (
        row["state"] == NOISE_STATE
        and finding.get("noise_marked_at")
        and kind in ("agent", "analyst")
    ):
        agent = kind == "agent"
        entry = finding.get("dismiss_entry") if agent else None
        return {
            "by": "agent" if agent else "person",
            "who": finding.get("noise_marked_by"),
            "at": _iso(finding["noise_marked_at"]),
            "run_id": entry and entry["run_id"],
            "permitted": entry and entry["permitted"],
            "permitted_error": finding.get("dismiss_entry_error") if agent else None,
        }
    reason = row.get("reason") or ""
    if row["state"] == NOT_PICKED_UP and reason.startswith(
        dismissal_samples.TRIAGE_DISMISS_PREFIX
    ):
        decided = row.get("decided_at")
        return {
            "by": "triage",
            "who": None,
            "at": _iso(decided if isinstance(decided, datetime) else None),
            "run_id": None,
            "permitted": None,
            "permitted_error": None,
        }
    return None


def _overruled(finding: Optional[dict]) -> Optional[dict]:
    """The agent's dismissal a person overruled, as the Overruled list read it; None otherwise."""
    one = (finding or {}).get("overruled")
    if not one:
        return None
    return {
        **{
            k: v
            for k, v in one.items()
            if k not in ("at", "dismissed_at", "finding_id")
        },
        "at": _iso(one["at"]),
        "dismissed_at": _iso(one["dismissed_at"]),
    }


def _threat_intel_check(finding: Optional[dict]) -> Optional[dict]:
    """The daemon's threat-intel outcome as stored; None when none was recorded."""
    enrichment = ((finding or {}).get("ai_enrichment") or {}).get("enrichment")
    check = (enrichment or {}).get("threat_intel_check")
    if not isinstance(check, dict) or check.get("outcome") not in _TI_OUTCOMES:
        return None
    detail = check.get("detail")
    return {
        "outcome": check["outcome"],
        "detail": detail if isinstance(detail, str) and detail else None,
    }


def _present(
    row: dict,
    finding: Optional[dict],
    workflow: str,
    case_ids: set[str],
    now: datetime,
    config: OrchestratorConfig,
    link_configs: dict,
) -> dict:
    label, door = _state_label(
        row["state"],
        row.get("case_id"),
        row.get("merged_into"),
        case_ids,
        rescued=bool(finding and finding.get("rescued_at")),
    )
    if row.get("restricted") and row["state"] in _PICKUP_STATES:
        label = RESTRICTED_LABEL
    # On a case but no door of its own (a queued or expired row, or none): Overview's case.
    elif door is None and row["state"] in _PICKUP_STATES:
        door = row.get("linked_case")
    dismissed = row["state"] == NOISE_STATE
    ranking = _ranking(row, now, config)
    created = row.get("created_at")
    decided = row.get("decided_at")
    pickup = None
    if (
        row["state"] in _PICKUP_STATES
        and isinstance(created, datetime)
        and isinstance(decided, datetime)
    ):
        pickup = (decided - created).total_seconds()
    kind = row["kind"]
    return {
        "id": row["id"],
        "kind": kind,
        "kind_label": _KIND_LABELS.get(kind, kind),
        "state": row["state"],
        "state_label": label,
        # the pill takes the noise tone
        "dismissed": dismissed,
        "source": row["source"],
        **ranking,
        "pickup_seconds": pickup,
        "workflow_id": workflow,
        "case_door": door,
        "run_id": row.get("run_id"),
        "merge_note": row.get("merge_note"),
        "reason": row.get("reason"),
        # Only what the Triage breakdown reads: the precedent a dismissal was weighed on.
        "payload": {
            k: v for k, v in row["payload"].items() if k in _PUBLIC_PAYLOAD_KEYS
        },
        "document": _document_line(kind, row["payload"]),
        "source_link": (
            resolve_source_link(finding, configs=link_configs)
            if kind == "detection"
            else None
        ),
        "source_evidence": _evidence(finding) if kind == "detection" else None,
        "title": finding.get("title") if finding else None,
        "description": finding.get("description") if finding else None,
        "triage": _triage(finding) if kind == "detection" else None,
        "rescue": _rescue(finding) if kind == "detection" else None,
        "dismissal": _dismissal(row, finding) if kind == "detection" else None,
        "dismissal_sample": _sample(finding) if kind == "detection" else None,
        "overruled": _overruled(finding),
        "threat_intel_check": (
            _threat_intel_check(finding) if kind == "detection" else None
        ),
        # The emulated step that explains the alert (#6773), as stored.
        "emulation": finding.get("emulation") if finding else None,
        "finding_id": row.get("finding_id"),
        "created_at": _iso(created if isinstance(created, datetime) else None),
        "decided_at": _iso(decided if isinstance(decided, datetime) else None),
    }


def _groups(session, rows) -> list[Group]:
    """Row counts by kind, state, source and offered: the one read every count comes from."""
    offered = rows.c.intake_state.is_distinct_from("not_offered")
    return [
        (kind, state, name, bool(was_offered), n)
        for kind, state, name, was_offered, n in session.query(
            rows.c.kind, rows.c.state, rows.c.source, offered, func.count()
        ).group_by(rows.c.kind, rows.c.state, rows.c.source, offered)
    ]


def _counts(groups: list[Group]) -> dict:
    """Every row by kind, source, and state, before filters and the cap."""
    kinds: dict[str, int] = {}
    sources: dict[str, int] = {}
    states: dict[str, int] = {}
    total = 0
    for kind, state, name, _offered, n in groups:
        total += n
        kinds[kind] = kinds.get(kind, 0) + n
        states[state] = states.get(state, 0) + n
        sources[name] = sources.get(name, 0) + n
    return {"total": total, "kind": kinds, "source": sources, "state": states}


def _strip(session, groups: list[Group], counts: dict, window: Window) -> dict:
    """The strip for ``window``, or every row when it is None.

    Picked up reads the table's rows: one per alert in range plus each schedule, ask
    and review row. An alert triage never offered is not an offer it could pick up.
    """
    denominator = sum(n for _, _, _, offered, n in groups if offered)
    numerator = sum(
        n for _, state, _, offered, n in groups if offered and state in _PICKUP_STATES
    )
    cases = session.query(func.count(distinct(IntakeTrigger.case_id))).filter(
        IntakeTrigger.state == "launched",
        IntakeTrigger.case_id.isnot(None),
        IntakeTrigger.case_id != "",
    )
    if window is not None:
        start, end = window
        cases = cases.filter(
            IntakeTrigger.decided_at >= start, IntakeTrigger.decided_at < end
        )
    cases = cases.scalar()
    alerts = sum(
        n for kind, _, _, offered, n in groups if kind == "detection" and offered
    )
    # Alerts only, as Overview counts them; queued schedule and ask rows go in the sub-line.
    waiting = sum(
        n
        for kind, state, _, _offered, n in groups
        if kind == "detection" and state == "queued"
    )
    return {
        "picked_up": {
            "launched_or_merged": numerator,
            "created_today": denominator,
            "share": None if denominator == 0 else numerator / denominator,
            # the denominator's alerts; the rest are schedule, ask and review rows
            "alerts": alerts,
            "not_offered": counts["kind"].get("detection", 0) - alerts,
        },
        "waiting": waiting,
        "waiting_other": counts["state"].get("queued", 0) - waiting,
        "cases_created_today": cases,
    }


def _finding_view(finding: dict) -> dict:
    data_source = finding.get("data_source")
    title = finding.get("title")
    description = finding.get("description")
    return {
        "finding_id": finding.get("finding_id"),
        "severity": finding.get("severity"),
        "data_source": data_source if isinstance(data_source, str) else "",
        "external_id": finding.get("external_id"),
        "evidence_links": list(finding.get("evidence_links") or []),
        "entity_context": finding.get("entity_context"),
        "title": title if isinstance(title, str) else None,
        "description": description if isinstance(description, str) else None,
        "ai_enrichment": finding.get("ai_enrichment"),
    }


def _demo_sample(finding: dict) -> Optional[dict]:
    """The demo finding's drawn dismissal, with its times read as dates."""
    from core.findings.demo_reads import parse_utc

    sample = finding.get("dismissal_sample")
    if not sample:
        return None
    return {
        **sample,
        "drawn_at": parse_utc(sample["drawn_at"]),
        "answered_at": parse_utc(sample.get("answered_at")),
    }


def _demo_triage(
    findings: list[dict],
    cases: list[dict],
    *,
    kind: Optional[str],
    source: Optional[str],
    state: Optional[str],
    range: str,
    window: Window,
    now: datetime,
    drawn: Optional[date] = None,
    by: Optional[str] = None,
    by_window: Window = None,
    overruled: bool = False,
    finding_ids: Optional[set[str]] = None,
) -> dict:
    """One detection row per demo finding, in Overview's groups: dismissed, a linked case counts as launched, else not picked up.

    With ``window`` set only findings that arrived in it are rows, as the live read
    does; ``drawn`` and ``by`` read as live: not bounded by arrival, ``by`` bounded
    by when the alert was dismissed (``by_window``). The demo keeps no audit trail, so
    ``overruled`` has no rows.
    """
    from core.findings.demo_reads import (
        _noise,
        _ord,
        _when,
        best_case_by_finding,
        in_window,
        parse_utc,
    )
    from services.daemon.orchestrator import rank_intake_row

    linked = best_case_by_finding(cases)
    case_ids = {
        case_id
        for case in cases
        if isinstance((case_id := case.get("case_id")), str) and case_id
    }
    config = OrchestratorConfig()
    built: list[dict] = []
    for index, finding in enumerate(
        sorted(findings, key=lambda row: row.get("finding_id") or ""), start=1
    ):
        finding_id = finding.get("finding_id")
        if not isinstance(finding_id, str):
            continue
        if is_not_evidence_source(finding.get("data_source")):
            continue
        case = linked.get(finding_id)
        created = _when(finding)
        decided = parse_utc(case.get("created_at")) if case else None
        view = _finding_view(finding)
        dismissed = _noise(finding)
        # the noise mark as stored, for who dismissed it and when
        view["noise_marked_at"] = parse_utc(finding.get("noise_marked_at"))
        view["noise_marked_by"] = finding.get("noise_marked_by")
        view["noise_marked_by_kind"] = finding.get("noise_marked_by_kind")
        view["sample"] = _demo_sample(finding)
        case_id = case.get("case_id") if case else None
        built.append(
            {
                "id": index,
                "kind": "detection",
                "state": (
                    NOISE_STATE if dismissed else "launched" if case else NOT_PICKED_UP
                ),
                "source": view["data_source"] or UNKNOWN_SOURCE,
                "priority": None,
                "finding_id": finding_id,
                "payload": {},
                "investigation_id": None,
                "case_id": case_id if isinstance(case_id, str) else None,
                "merged_into": None,
                "created_at": created,
                "decided_at": decided,
                "_finding": view,
            }
        )

    # counts and the strip count by arrival; a drawn or by list is not bounded by it
    pool = built
    built = [row for row in pool if in_window(row["created_at"], window)]
    counts_kind: dict[str, int] = {}
    counts_source: dict[str, int] = {}
    counts_state: dict[str, int] = {}
    for row in built:
        row_kind = str(row["kind"])
        row_state = str(row["state"])
        counts_kind[row_kind] = counts_kind.get(row_kind, 0) + 1
        counts_state[row_state] = counts_state.get(row_state, 0) + 1
        counts_source[row["source"]] = counts_source.get(row["source"], 0) + 1

    def _at(row: dict, field: str) -> Optional[datetime]:
        value = row.get(field)
        return value if isinstance(value, datetime) else None

    # rows are already in range; the live strip's rule: a not-offered alert is left out
    offered = [row for row in built if row.get("intake_state") != "not_offered"]
    launched_today = sum(1 for row in offered if row["state"] in _PICKUP_STATES)
    # a case also counts only when opened in the window
    cases_today = {
        row["case_id"]
        for row in built
        if row["state"] == "launched"
        and isinstance(row["case_id"], str)
        and (window is None or in_window(_at(row, "decided_at"), window))
    }
    arrivals: dict[str, int] = {}
    for row in built:
        arrivals[row["source"]] = arrivals.get(row["source"], 0) + 1

    scoped = drawn is not None or bool(by) or overruled

    def _demo_kept(row: dict) -> bool:
        view = row["_finding"]
        sample = view["sample"]
        if drawn is not None and not (sample and sample["drawn_at"].date() == drawn):
            return False
        if overruled:
            return False
        if by:
            person = "agent" if by == "agents" else "analyst"
            marked = view["noise_marked_at"]
            return (
                row["state"] == NOISE_STATE
                and view["noise_marked_by_kind"] == person
                and marked is not None
                and in_window(marked, by_window)
            )
        return True

    selected = [
        row
        for row in (pool if scoped else built)
        if (not kind or row["kind"] == kind)
        and (not state or row["state"] == state)
        and (not source or row["source"] == source)
        and (not scoped or _demo_kept(row))
        and (finding_ids is None or row["finding_id"] in finding_ids)
    ]
    queued = [row for row in selected if row["state"] == "queued"]
    queued.sort(
        key=lambda row: rank_intake_row(
            row,
            now=now,
            ttl_seconds=config.intake_ttl_seconds,
            promote_fraction=config.intake_ttl_promote_fraction,
        )
    )
    decided_rows = [row for row in selected if row["state"] != "queued"]
    # a not-picked-up row has no decision, so it sorts by its arrival, as live
    decided_rows.sort(
        key=lambda row: (
            -_ord(_at(row, "decided_at") or _at(row, "created_at")),
            row["id"],
        )
    )
    if drawn is not None:
        # unchecked dismissals first; the sort is stable, so each keeps its order
        decided_rows.sort(
            key=lambda row: row["_finding"]["sample"]["answer"] is not None
        )
    shown = (queued + decided_rows)[:ROW_CAP]
    link_configs: dict[str, dict[str, str]] = {}
    presented = [
        _present(row, row["_finding"], "", case_ids, now, config, link_configs)
        for row in shown
    ]
    denominator = len(offered)
    # the check of the demo's drawn dismissals, as live reads it
    drawn_here = [
        sample
        for row in pool
        if (sample := row["_finding"]["sample"])
        and (drawn is None or sample["drawn_at"].date() == drawn)
    ]
    answered = [one for one in drawn_here if one["answer"]]
    return {
        "rows": presented,
        "dismissal_samples": {
            "drawn": len(drawn_here),
            "unanswered": len(drawn_here) - len(answered),
            "answered": len(answered),
            "wrong": sum(
                1 for one in answered if one["answer"] == dismissal_samples.REAL
            ),
            "note": dismissal_samples.NOT_COUNTED,
            "drawn_on": drawn.isoformat() if drawn else None,
        },
        "matched": len(selected),
        "strip": {
            "picked_up": {
                "launched_or_merged": launched_today,
                "created_today": denominator,
                "share": None if denominator == 0 else launched_today / denominator,
                "alerts": denominator,
                "not_offered": len(built) - denominator,
            },
            "waiting": 0,
            "waiting_other": 0,
            "cases_created_today": len(cases_today),
        },
        "counts": {
            "total": len(built),
            "kind": counts_kind,
            "source": counts_source,
            "state": counts_state,
        },
        "sources": [
            {
                "data_source": name,
                "arrivals": arrivals[name],
                "lag_seconds": None,
                "quiet": None,
            }
            for name in sorted(arrivals)
        ],
        "range": range,
        **window_fields(range, window),
        "arrival_info": _ARRIVAL_INFOS[range],
        "strip_info": _STRIP_INFOS[range],
        "breakdown_info": BREAKDOWN_INFO,
    }


def _samples(session, finding_ids: set[str]) -> dict[str, dict]:
    """The shown alerts' drawn dismissals, in one read. An unreadable list is none:
    the counts line says so."""
    if not finding_ids:
        return {}
    try:
        with session.begin_nested():
            found = session.query(DismissalSample).filter(
                DismissalSample.finding_id.in_(finding_ids)
            )
            samples = {
                one.finding_id: {
                    col: getattr(one, col)
                    for col in (
                        "drawn_at",
                        "kind",
                        "run_id",
                        "reason",
                        "answer",
                        "answered_by",
                        "answered_at",
                    )
                }
                for one in found
            }
            # An answer names the person by username, as a rescue does.
            ids = {one["answered_by"] for one in samples.values() if one["answered_by"]}
            names = (
                dict(
                    session.query(User.user_id, User.username).filter(
                        User.user_id.in_(ids)
                    )
                )
                if ids
                else {}
            )
            for one in samples.values():
                one["answered_by"] = names.get(one["answered_by"], one["answered_by"])
            return samples
    except Exception as exc:  # noqa: BLE001
        logger.error("could not read the dismissal samples: %s", exc)
        return {}


_DISMISS_ENTRIES = text(
    "SELECT payload->>'finding_id', payload->>'run_id', payload->'permitted'->>'text'"
    " FROM public.audit_trail"
    " WHERE payload->>'action' = :action AND occurred_at >= :since"
    " AND payload->>'finding_id' IN :ids ORDER BY seq"
).bindparams(bindparam("ids", expanding=True))


def _dismiss_entries(session, findings: dict[str, dict]) -> None:
    """Attach the ``finding.dismiss`` entry to each shown alert an agent dismissed.

    One read of the trail, for those alerts only and no earlier than the first mark
    (the trail has no index on the finding). A failed read is said, not read as none.
    """
    marked = {
        fid: f["noise_marked_at"]
        for fid, f in findings.items()
        if f.get("noise_marked_by_kind") == "agent" and f.get("noise_marked_at")
    }
    if not marked:
        return
    # The entry is written in the transaction that marks, so a margin covers the clock.
    since = min(marked.values()) - timedelta(hours=1)
    try:
        with session.begin_nested():
            for fid, run_id, permitted in session.execute(
                _DISMISS_ENTRIES,
                {
                    "action": trail.ACTION_FINDING_DISMISS,
                    "since": _naive(since).replace(tzinfo=timezone.utc),
                    "ids": sorted(marked),
                },
            ):
                # the latest entry for an alert is its current dismissal
                findings[fid]["dismiss_entry"] = {
                    "run_id": run_id,
                    "permitted": permitted,
                }
    except Exception as exc:  # noqa: BLE001
        logger.error("could not read the dismissal entries: %s", exc)
        for fid in marked:
            findings[fid]["dismiss_entry_error"] = "The audit trail could not be read"


_OVERRULES = text(
    "SELECT payload->>'finding_id', payload->>'action', seq, occurred_at, actor_text,"
    " operator_text, payload->>'undone_by_kind', payload->>'undone_run'"
    " FROM public.audit_trail"
    " WHERE payload->>'action' IN (:clear, :rescue) AND payload->>'finding_id' IS NOT NULL"
    " AND occurred_at >= :since AND occurred_at < :until ORDER BY seq"
)
_DISMISSALS = text(
    "SELECT payload->>'finding_id', seq, occurred_at, operator_text, payload->>'run_id',"
    " payload->'permitted'->>'text'"
    " FROM public.audit_trail"
    " WHERE payload->>'action' = :action AND occurred_at >= :since AND occurred_at < :until"
    " AND payload->>'finding_id' IN :ids ORDER BY seq"
).bindparams(bindparam("ids", expanding=True))
# An undo's and a rescue's entries share one transaction. The queued row a rescue
# inserts is stamped by the app, so allow for a clock that differs from the database's.
_CLOCK_MARGIN = timedelta(seconds=5)
NOT_RECORDED = "not recorded"


def _utc_naive(value: datetime) -> datetime:
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _overrulings(session, start: datetime, end: datetime) -> dict[str, dict]:
    """The alerts an agent dismissed and a person undid or rescued in ``[start, end)``.

    One entry per alert, its latest overruling in the period, read from the audit
    trail (undo ``finding.noise.clear``, rescue ``finding.rescue``), whatever became of
    the alert since. Whose dismissal it was comes from the entry's ``undone_by_kind``
    (#7202); an entry without one makes no row, except a rescue of triage's own
    dismissal, which writes no noise mark: that is a rescue with no undo beside it and
    triage's not-offered row as the alert's latest intake row. Nothing is guessed.
    Raises when the trail or the samples cannot be read.
    """
    events: dict[tuple[str, datetime], dict] = {}
    for fid, action, seq, at, who, said, kind, run in session.execute(
        _OVERRULES,
        {
            "clear": trail.ACTION_FINDING_NOISE_CLEAR,
            "rescue": trail.ACTION_FINDING_RESCUE,
            "since": start.replace(tzinfo=timezone.utc),
            "until": end.replace(tzinfo=timezone.utc),
        },
    ):
        at = _utc_naive(at)
        event = events.setdefault(
            (fid, at),
            {
                "finding_id": fid,
                "at": at,
                "seq": seq,
                "cleared": False,
                "rescued": False,
                "kind": None,
                "run": None,
                "by": None,
                "reason": None,
            },
        )
        event["seq"] = max(event["seq"], seq)
        event["cleared"] |= action == trail.ACTION_FINDING_NOISE_CLEAR
        event["rescued"] |= action == trail.ACTION_FINDING_RESCUE
        event["kind"] = event["kind"] or kind
        event["run"] = event["run"] or run
        who = (who or "").strip()
        event["by"] = event["by"] or (
            who if who and who != CALLER_UNAUTHENTICATED else None
        )
        if action == trail.ACTION_FINDING_RESCUE:
            event["reason"] = (said or "").strip() or None
    # a rescue with no noise mark beside it may be a rescue of triage's own dismissal
    triage_ids = {
        e["finding_id"]
        for e in events.values()
        if e["rescued"] and not e["cleared"] and not e["kind"]
    }
    intakes: dict[str, list] = {}
    if triage_ids:
        for row in (
            session.query(
                IntakeTrigger.finding_id,
                IntakeTrigger.state,
                IntakeTrigger.reason,
                IntakeTrigger.created_at,
                IntakeTrigger.decided_at,
            )
            .filter(IntakeTrigger.finding_id.in_(triage_ids))
            .order_by(IntakeTrigger.id)
        ):
            intakes.setdefault(row[0], []).append(row)
    found: dict[str, dict] = {}
    for event in sorted(events.values(), key=lambda e: (e["at"], e["seq"])):
        if event["kind"] == "agent":
            dismissed_by, dismissed_at, reason = "agent", None, None
        elif (
            not event["kind"]
            and event["finding_id"] in triage_ids
            and not event["cleared"]
        ):
            # the alert's latest intake row before the rescue must be triage's dismissal
            before = [
                r
                for r in intakes.get(event["finding_id"], [])
                if r[3] is not None and r[3] < event["at"] - _CLOCK_MARGIN
            ]
            if not before or not (
                before[-1][1] == "not_offered"
                and (before[-1][2] or "").startswith(
                    dismissal_samples.TRIAGE_DISMISS_PREFIX
                )
            ):
                continue
            dismissed_by = "triage"
            dismissed_at, reason = before[-1][4] or before[-1][3], before[-1][2]
        else:
            continue  # a person's dismissal, or one the trail cannot name
        found[event["finding_id"]] = {
            "finding_id": event["finding_id"],
            "how": "rescued" if event["rescued"] else "undone",
            "by": event["by"],
            "at": event["at"],
            "reason": event["reason"],
            "dismissed_by": dismissed_by,
            "dismissed_at": dismissed_at,
            "dismiss_reason": reason,
            "run_id": None if event["run"] in (None, NOT_RECORDED) else event["run"],
            "permitted": None,
        }
    agents = [f for f in found.values() if f["dismissed_by"] == "agent"]
    if agents:
        ids = sorted(f["finding_id"] for f in agents)
        # a dismissal is later than its alert; the entry is before the overruling
        since = (
            session.query(func.min(Finding.created_at))
            .filter(Finding.finding_id.in_(ids))
            .scalar()
        )
        entries: dict[str, list] = {}
        for fid, _seq, at, said, run, permitted in session.execute(
            _DISMISSALS,
            {
                "action": trail.ACTION_FINDING_DISMISS,
                "since": (_naive(since) or start).replace(tzinfo=timezone.utc)
                - timedelta(hours=1),
                "until": max(f["at"] for f in agents).replace(tzinfo=timezone.utc),
                "ids": ids,
            },
        ):
            entries.setdefault(fid, []).append((_utc_naive(at), said, run, permitted))
        samples = {
            row.finding_id: row
            for row in session.query(DismissalSample).filter(
                DismissalSample.finding_id.in_(ids)
            )
        }
        for f in agents:
            # the latest entry before the overruling is the dismissal that was overruled
            entry = next(
                (
                    e
                    for e in reversed(entries.get(f["finding_id"], []))
                    if e[0] < f["at"]
                ),
                None,
            )
            sample = samples.get(f["finding_id"])
            if entry:
                f["dismissed_at"] = entry[0]
                f["permitted"] = entry[3]
            f["dismiss_reason"] = (
                (entry and (entry[1] or "").strip())
                or (sample and sample.reason)
                or None
            )
            f["run_id"] = (
                (entry and entry[2])
                or f["run_id"]
                or (sample and sample.run_id)
                or None
            )
    return found


def _overruled_read(
    session, start: datetime, end: datetime
) -> tuple[dict[str, dict], dict]:
    """The overruled alerts and what to say about the list. A failed read is said,
    in its own savepoint, never read as none."""
    try:
        with session.begin_nested():
            if not session.execute(text("SELECT to_regclass('audit_trail')")).scalar():
                return {}, {"history_starts": None}
            started = history_start(session)
            return _overrulings(session, start, end), {
                "history_starts": _iso(_utc_naive(started)) if started else None
            }
    except Exception as exc:  # noqa: BLE001
        logger.error("could not read the overruled dismissals: %s", exc)
        return {}, {
            "error": "The audit trail could not be read",
            "history_starts": None,
        }


def _sample_stats(session, drawn: Optional[date]) -> dict:
    """The check of agents' dismissals, or ``error`` when it could not be read: a
    failed read never reads as zero. Its own savepoint, so a failure leaves the
    rest of the read as it was."""
    try:
        with session.begin_nested():
            return {
                **dismissal_samples.stats(session, drawn),
                "drawn_on": drawn.isoformat() if drawn else None,
            }
    except Exception as exc:  # noqa: BLE001
        logger.error("could not read the dismissal samples: %s", exc)
        return {
            "error": "The dismissal check could not be read",
            "note": dismissal_samples.NOT_COUNTED,
        }


def _midnight(day: Optional[date]) -> Optional[datetime]:
    return day and datetime(day.year, day.month, day.day, tzinfo=timezone.utc)


def triage_payload(
    *,
    kind: Optional[str] = None,
    source: Optional[str] = None,
    state: Optional[str] = None,
    day: Optional[date] = None,
    now: Optional[datetime] = None,
    range: str = "today",
    drawn: Optional[date] = None,
    by: Optional[str] = None,
    zone: Optional[str] = None,
    overruled: bool = False,
    period: Optional[str] = None,
    since: Optional[date] = None,
    until: Optional[date] = None,
) -> dict:
    """Queued rows by ``rank_intake_row``, then decided rows newest first.

    ``range="today"`` keeps rows that arrived on ``day`` (the UTC day by
    default), ``"24h"`` rows from the 24 hours before ``now``, and ``"all"``
    every row. One window bounds every count.

    ``drawn`` keeps the alerts whose dismissal was drawn for a check that UTC day
    (answered ones stay, unchecked first) and narrows ``dismissal_samples`` to the same
    day, whenever the alert arrived. ``by`` (``agents`` or ``people``) keeps the alerts
    now dismissed by them; the period then bounds when they were dismissed, not when
    they arrived. The strip and counts keep counting by arrival.

    ``zone`` keeps the alerts whose finding the declared site places in that
    zone (``core.site.place``, #7207), narrowing the rows as kind, source and
    state do; ``core.site.UnknownZone`` when no zone has that name.

    ``overruled`` keeps the alerts an agent dismissed (a run's noise mark, or triage
    itself) that a person then undid or rescued, read from the audit trail and listed
    whatever became of the alert since, newest overruling first. ``period`` (``24h``,
    ``7d``, ``30d``) or ``since``..``until`` (UTC dates) bounds when the person overruled
    it and, for ``by``, when the alert was dismissed; named, it replaces ``range`` for
    those two lists. The strip and counts keep counting by arrival over ``range``.
    """
    if now is None:
        now = utcnow()
    if now.tzinfo is not None:
        now = now.replace(tzinfo=None)
    if day is None:
        day = now.date()
    window = utc_day_bounds(day) if range == "today" else range_window(range, now)
    # The period of a dismissed-by or overruled list; the range when none is named.
    dismissed_window = window
    if (by or overruled) and (period or since or until):
        dismissed_window = tuple(
            _naive(t)
            for t in period_bounds(
                period,
                _midnight(since),
                _midnight(until),
                now.replace(tzinfo=timezone.utc),
            )
        )
    from core.config import is_demo_mode

    if is_demo_mode():
        from core.findings.demo_reads import load_demo

        findings, cases = load_demo()
        return _demo_triage(
            findings,
            cases,
            kind=kind,
            source=source,
            state=state,
            range=range,
            window=window,
            now=now,
            drawn=drawn,
            by=by,
            by_window=dismissed_window,
            overruled=overruled,
            finding_ids=(
                None
                if zone is None
                else zone_findings(
                    zone,
                    lambda: [
                        (f.get("finding_id"), f.get("entity_context")) for f in findings
                    ],
                )
            ),
        )
    config = OrchestratorConfig()
    with get_db_manager().session_scope() as session:
        # One snapshot for every read: a row claimed between the queued and
        # decided queries would otherwise be listed twice.
        session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        rows = _rows(session, window)
        groups = _groups(session, rows)
        counts = _counts(groups)
        strip = _strip(session, groups, counts, window)
        # The list a drawn or by filter asks for is not bounded by arrival.
        scoped = drawn is not None or bool(by) or overruled
        only = None
        if drawn is not None:
            start, end = dismissal_samples.day_bounds(drawn)
            only = Finding.finding_id.in_(
                select(DismissalSample.finding_id).where(
                    DismissalSample.drawn_at >= start, DismissalSample.drawn_at < end
                )
            )
        overrulings: dict[str, dict] = {}
        overruled_note: Optional[dict] = None
        if overruled:
            # Built from the trail first; its alerts then go through the row machinery.
            overrulings, overruled_note = _overruled_read(
                session,
                *(
                    dismissed_window
                    or (datetime(1970, 1, 1), now + timedelta(seconds=1))
                ),
            )
            only = (
                Finding.finding_id.in_(sorted(overrulings))
                if only is None
                else and_(only, Finding.finding_id.in_(sorted(overrulings)))
            )
        scoped_rows = _rows(session, None, only) if scoped else rows
        zone_ids = (
            None
            if zone is None
            else zone_findings(
                zone,
                lambda: session.query(Finding.finding_id, Finding.entity_context)
                .filter(Finding.finding_id.in_(select(scoped_rows.c.finding_id)))
                .all(),
            )
        )
        keys, matched = _page_keys(
            session,
            scoped_rows,
            kind,
            source,
            state,
            now,
            config,
            groups,
            drawn,
            by,
            dismissed_window,
            zone_ids if zone is not None or not overruled else set(overrulings),
            {fid: one["at"] for fid, one in overrulings.items()} if overruled else None,
        )
        shown, findings, workflows, case_ids = _load(session, keys)
        for fid, sample in _samples(session, set(findings)).items():
            findings[fid]["sample"] = sample
        _dismiss_entries(session, findings)
        for fid, one in overrulings.items():
            if fid in findings:
                findings[fid]["overruled"] = one
        samples = _sample_stats(session, drawn)
    link_configs: dict[str, dict[str, str]] = {}
    presented = []
    for row in shown:
        finding = findings.get(row["finding_id"]) if row.get("finding_id") else None
        if finding is not None:
            row["_finding"] = finding
        workflow = _workflow(
            row["payload"], workflows.get(row.get("investigation_id") or "")
        )
        presented.append(
            _present(row, finding, workflow, case_ids, now, config, link_configs)
        )
    return {
        "rows": presented,
        "matched": matched,
        "strip": strip,
        "counts": counts,
        "dismissal_samples": samples,
        "sources": _sources(window, now),
        "range": range,
        # the period of a dismissed-by or overruled list, as read
        "period": (
            {"since": _iso(dismissed_window[0]), "until": _iso(dismissed_window[1])}
            if (by or overruled) and dismissed_window
            else None
        ),
        "overruled": overruled_note,
        **window_fields(range, window),
        "arrival_info": _ARRIVAL_INFOS[range],
        "strip_info": _STRIP_INFOS[range],
        "breakdown_info": BREAKDOWN_INFO,
    }
