"""Repository for Case aggregates.

Owns the single case query builder and the case<->finding link logic, so the
divergent ``DatabaseService.get_cases`` and ``CaseSearchService.search_cases``
implementations collapse into one place. Operates on a caller-provided
``Session`` (wrap it with ``services.unit_of_work.unit_of_work``); it never
opens or closes sessions itself.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Sequence, Tuple, Union

from sqlalchemy import (
    Float,
    Select,
    and_,
    case,
    cast,
    exists,
    false,
    func,
    literal_column,
    or_,
    select,
    union_all,
)
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.orm import Session, selectinload
from sqlalchemy.sql.elements import ColumnElement

from core.shared_facts import RUN_STATUS_PROPS
from core.storage.case_read_hook import read_clause as case_read_clause
from core.storage.case_read_hook import reader_principal_id
from core.storage.models import (
    Case,
    CaseClosureInfo,
    CaseComment,
    CaseRelationship,
    CaseSLA,
    Finding,
    Investigation,
    Team,
    TeamMembership,
    WorkflowRun,
    WorkflowRunPhase,
    case_findings,
)
from core.storage.models.workflow import (
    LIVE_CASE_STATES,
    LIVE_INVESTIGATION_STATUSES,
    WORKING_INVESTIGATION_STATUSES,
)
from core.time import utcnow

# A live run an agent is working, as opposed to one parked on a person.
_AGENT_WORKING = WORKING_INVESTIGATION_STATUSES

# CaseSchema reads only ``finding_ids``: load the links, not each finding's
# MITRE prediction rows.
CASE_FINDING_IDS_ONLY = selectinload(Case.findings).noload(
    Finding.mitre_prediction_rows
)

# status / priority / assignee accept either a single value or a list.
Filterable = Optional[Union[str, Sequence[str]]]

# ``(start, end)`` of when an alert was created; ``None`` leaves that side open.
AlertSpan = Tuple[Optional[datetime], Optional[datetime]]

# Default page size for ``search`` and the case queue.
PAGE_LIMIT = 100

# Same 75% elapsed cut as ``CaseSLAService.get_sla_status``. Stored here so the
# queue filter does not import the cases domain.
_SLA_AT_RISK = 0.75


def _as_list(value: Filterable) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


def _working(live, needs_you_ids: Optional[set[str]]):
    """Open cases an agent is working: the combined state (the Status column)
    is assigned or executing, and the case does not need you."""
    clauses = [Case.status != "closed", _combined_sql(live).in_(_AGENT_WORKING)]
    if needs_you_ids:
        clauses.append(Case.case_id.notin_(sorted(needs_you_ids)))
    return and_(*clauses)


def _idle(live, needs_you_ids: Optional[set[str]]):
    """Open cases nothing is working and that do not need you: the rest of the
    open cases once ``_working`` and needs-you are taken out, so the three
    groups cover every open case once."""
    clauses = [Case.status != "closed", ~_working(live, needs_you_ids)]
    if needs_you_ids:
        clauses.append(Case.case_id.notin_(sorted(needs_you_ids)))
    return and_(*clauses)


def working_case_ids(
    session: Session, case_ids: Sequence[str], needs_you_ids: Optional[set[str]]
) -> set[str]:
    """Of these cases, those ``_working`` keeps (the Overview reads it here)."""
    if not case_ids:
        return set()
    live = _live_investigations()
    return set(
        session.scalars(
            select(Case.case_id)
            .outerjoin(live, live.c.live_case_id == Case.case_id)
            .where(Case.case_id.in_(list(case_ids)), _working(live, needs_you_ids))
        )
    )


def _assignee_clause(assignee: Filterable, unassigned: bool):
    """Exact owners, plus no owner (NULL or "") when ``unassigned``; None is no filter."""
    clauses = []
    if _as_list(assignee):
        clauses.append(Case.assignee.in_(_as_list(assignee)))
    if unassigned:
        clauses.append(or_(Case.assignee.is_(None), Case.assignee == ""))
    return or_(*clauses) if clauses else None


def _ranked(stmt: Select, name: str):
    """One row per case: the innermost select is windowed, this keeps ``rn = 1``."""
    ranked = stmt.subquery()
    return select(*ranked.c).where(ranked.c.rn == 1).subquery(name)


def _case_runs():
    """Every run a case reads, as one relation: investigations plus run-only refs.

    The SQL of ``case_state.case_run_refs``. A run started on the case with
    ``trigger_context.case_id`` and no ``Investigation`` row (``/hunt``) is a
    ref; an investigation's own run is not, since it carries that
    investigation's id. Its state is the run's word and its cost the run's total.
    Its iteration is what the run reported, else the phases it has recorded, and
    its cap what it reported, else the cap it was asked for: ``case_state.run_cap``.
    Both are columns of the run or a scalar subquery, so a page stays one query.
    """
    run_case_id = WorkflowRun.trigger_context["case_id"].astext
    asked_cap = WorkflowRun.trigger_context["max_cost_usd"].astext
    steps = (
        select(func.count())
        .where(WorkflowRunPhase.run_id == WorkflowRun.run_id)
        .scalar_subquery()
    )
    investigations = select(
        Investigation.case_id.label("ref_case_id"),
        Investigation.investigation_id.label("ref_id"),
        Investigation.workflow_id.label("workflow_id"),
        Investigation.iteration_count.label("iteration_count"),
        Investigation.cost_usd.label("cost_usd"),
        Investigation.max_cost_usd.label("max_cost_usd"),
        Investigation.status.label("state"),
        Investigation.created_at.label("created_at"),
        Investigation.last_activity_at.label("last_activity_at"),
    ).where(Investigation.case_id.isnot(None))
    runs = select(
        run_case_id.label("ref_case_id"),
        WorkflowRun.run_id.label("ref_id"),
        WorkflowRun.workflow_id.label("workflow_id"),
        func.coalesce(WorkflowRun.iteration_count, steps).label("iteration_count"),
        cast(WorkflowRun.total_cost_usd, Float).label("cost_usd"),
        # A number only: a trigger context is whatever the caller sent, and one
        # unreadable cap must not fail the page.
        func.coalesce(
            cast(WorkflowRun.max_cost_usd, Float),
            case(
                (asked_cap.op("~")(r"^[0-9]+(\.[0-9]+)?$"), cast(asked_cap, Float)),
                else_=None,
            ),
            0.0,
        ).label("max_cost_usd"),
        case(
            *(
                (WorkflowRun.status == k, p["case_state"])
                for k, p in RUN_STATUS_PROPS.items()
                if p["case_state"]
            ),
            else_=WorkflowRun.status,
        ).label("state"),
        WorkflowRun.started_at.label("created_at"),
        func.coalesce(WorkflowRun.finished_at, WorkflowRun.started_at).label(
            "last_activity_at"
        ),
    ).where(
        # Only cases that still exist: a deleted case leaves its runs behind, and
        # they would otherwise be ranked on every read.
        run_case_id.in_(select(Case.case_id)),
        WorkflowRun.deleted_at.is_(None),
        ~exists().where(
            Investigation.investigation_id
            == WorkflowRun.trigger_context["investigation_id"].astext
        ),
    )
    return union_all(investigations, runs).subquery("case_runs")


def _newest_ref(refs, *, live_only: bool = False, **columns):
    """One row per case: its newest ref, or newest live ref, with ``columns``."""
    where = [refs.c.ref_case_id.isnot(None)]
    if live_only:
        where.append(refs.c.state.in_(LIVE_CASE_STATES))
    return _ranked(
        select(
            *(refs.c[source].label(label) for label, source in columns.items()),
            func.row_number()
            .over(
                partition_by=refs.c.ref_case_id,
                order_by=(refs.c.created_at.desc(), refs.c.ref_id.desc()),
            )
            .label("rn"),
        ).where(*where),
        "live_investigation" if live_only else "latest_investigation",
    )


def _latest_investigations():
    return _newest_ref(
        _case_runs(),
        inv_case_id="ref_case_id",
        workflow_id="workflow_id",
        iteration_count="iteration_count",
        cost_usd="cost_usd",
        max_cost_usd="max_cost_usd",
        inv_last_activity_at="last_activity_at",
    )


def _live_investigations():
    return _newest_ref(
        _case_runs(),
        live_only=True,
        live_case_id="ref_case_id",
        live_status="state",
    )


def _latest_slas():
    return _ranked(
        select(
            CaseSLA.case_id.label("sla_case_id"),
            CaseSLA.resolution_due.label("resolution_due"),
            CaseSLA.response_due.label("response_due"),
            CaseSLA.response_completed_at.label("response_completed_at"),
            CaseSLA.response_recorded.label("response_recorded"),
            CaseSLA.resolution_completed_at.label("resolution_completed_at"),
            CaseSLA.is_paused.label("is_paused"),
            CaseSLA.total_pause_duration.label("excluded_seconds"),
            CaseSLA.created_at.label("sla_created_at"),
            func.row_number()
            .over(
                partition_by=CaseSLA.case_id,
                order_by=(CaseSLA.created_at.desc(), CaseSLA.sla_id.desc()),
            )
            .label("rn"),
        ),
        "latest_sla",
    )


def _comment_counts():
    return (
        select(
            CaseComment.case_id.label("comment_case_id"),
            func.count().label("comment_count"),
        )
        .group_by(CaseComment.case_id)
        .subquery("comment_counts")
    )


def _finding_counts():
    return (
        select(
            case_findings.c.case_id.label("finding_case_id"),
            func.count().label("findings_count"),
        )
        .group_by(case_findings.c.case_id)
        .subquery("finding_counts")
    )


def _combined_sql(live):
    return case(
        (Case.status == "closed", "closed"),
        (live.c.live_status.isnot(None), live.c.live_status),
        else_=Case.status,
    )


def _open_clock_at_risk(due, completed, created, now, excluded, recorded=None):
    """True when an open clock has elapsed at least the warning cut.

    A response whose ``recorded`` is false is no running clock.

    ``elapsed / total >= 0.75`` written as a product so a zero-length clock
    (the ``total > 0`` guard) stays out, matching ``get_sla_status``.
    """
    # Time on hold or closed is not time used.
    total = func.extract("epoch", due - created) - excluded
    elapsed = func.extract("epoch", now - created) - excluded
    return and_(
        completed.is_(None),
        True if recorded is None else recorded.is_(True),
        total > 0,
        elapsed >= total * _SLA_AT_RISK,
    )


def _sla_at_risk(sla, now):
    """SQL health other than ``healthy``: past due, or elapsed past 75%.

    A paused SLA is healthy. A case with no SLA row is not at risk.
    """
    past_due = or_(
        and_(
            sla.c.response_recorded.is_(True),
            sla.c.response_completed_at.is_(None),
            now > sla.c.response_due,
        ),
        and_(
            sla.c.resolution_completed_at.is_(None),
            now > sla.c.resolution_due,
        ),
    )
    elapsed = or_(
        _open_clock_at_risk(
            sla.c.response_due,
            sla.c.response_completed_at,
            sla.c.sla_created_at,
            now,
            sla.c.excluded_seconds,
            sla.c.response_recorded,
        ),
        _open_clock_at_risk(
            sla.c.resolution_due,
            sla.c.resolution_completed_at,
            sla.c.sla_created_at,
            now,
            sla.c.excluded_seconds,
        ),
    )
    return and_(
        sla.c.sla_case_id.isnot(None),
        sla.c.is_paused.is_(False),
        or_(past_due, elapsed),
    )


def _finding_source_exists(data_source: str):
    return exists(
        select(Finding.finding_id)
        .select_from(case_findings)
        .join(Finding, Finding.finding_id == case_findings.c.finding_id)
        .where(
            case_findings.c.case_id == Case.case_id,
            Finding.data_source == data_source,
        )
    )


def _holds_finding(finding_ids: set[str]):
    """The case holds one of these findings; an empty set matches none."""
    if not finding_ids:
        return false()
    return exists(
        select(case_findings.c.finding_id).where(
            case_findings.c.case_id == Case.case_id,
            case_findings.c.finding_id.in_(sorted(finding_ids)),
        )
    )


def first_finding_id(session, case_id: str) -> Optional[str]:
    """The finding the case was opened from: the earliest one linked to it.

    A merge or the case matcher links later ones, so the earliest ``added_at``
    is the opener. A case opened with several findings links them in the order
    given, within one write; where those share a time, the earliest event wins.
    """
    return session.execute(
        select(case_findings.c.finding_id)
        .join(Finding, Finding.finding_id == case_findings.c.finding_id)
        .where(case_findings.c.case_id == case_id)
        .order_by(
            case_findings.c.added_at,
            Finding.timestamp.asc().nulls_last(),
            case_findings.c.finding_id,
        )
        .limit(1)
    ).scalar_one_or_none()


def _alerts_in_span_exists(span: AlertSpan):
    """Cases holding an alert created in ``span`` (``None`` bounds are open).

    A noise-marked alert is the Overview's Dismissed, never in a case node, so it
    does not make its case hold alerts here.
    """
    held = (
        select(Finding.finding_id)
        .select_from(case_findings)
        .join(Finding, Finding.finding_id == case_findings.c.finding_id)
        .where(
            case_findings.c.case_id == Case.case_id,
            Finding.noise_marked_at.is_(None),
        )
    )
    start, end = span
    if start is not None:
        held = held.where(Finding.created_at >= start)
    if end is not None:
        held = held.where(Finding.created_at < end)
    return exists(held)


def alertless_opened_exists(span: AlertSpan):
    """Cases that hold no alert now, opened in ``span``, and were not merged away.

    "Holds none" is ``_alerts_in_span_exists`` over no span, so a case whose only
    alerts are noise-marked or unlinked counts. A merge source is closed with a
    ``merged_into`` link; its alerts moved, so the target already counts them.
    The Overview's alert-less cases and the Cases filter both read this.
    """
    merged = exists(
        select(CaseRelationship.relationship_id).where(
            CaseRelationship.case_id == Case.case_id,
            CaseRelationship.relationship_type == "merged_into",
        )
    )
    clauses = [~_alerts_in_span_exists((None, None)), ~merged]
    start, end = span
    if start is not None:
        clauses.append(Case.created_at >= start)
    if end is not None:
        clauses.append(Case.created_at < end)
    return and_(*clauses)


def _counted_in_span(span: AlertSpan):
    """Cases the Overview counts for a range: holding an alert in it, or opened in it with none."""
    return or_(_alerts_in_span_exists(span), alertless_opened_exists(span))


@dataclass(frozen=True)
class CaseQueueRow:
    """One queue row before combined state and the health words.

    Those are applied in ``core.cases.combined_state`` so this module does not
    import the cases domain.
    """

    case_id: str
    title: str
    priority: Optional[str]
    assignee: Optional[str]
    status: str
    live_status: Optional[str]
    workflow_id: Optional[str]
    findings_count: int
    iteration_count: Optional[int]
    cost_usd: Optional[float]
    max_cost_usd: Optional[float]
    comment_count: int
    last_activity: Optional[datetime]
    age_seconds: float
    has_sla: bool
    sla_created_at: Optional[datetime]
    response_due: Optional[datetime]
    resolution_due: Optional[datetime]
    response_completed_at: Optional[datetime]
    resolution_completed_at: Optional[datetime]
    is_paused: bool
    response_recorded: bool = False
    excluded_seconds: float = 0
    description: Optional[str] = None
    team_id: Optional[str] = None
    team_name: Optional[str] = None
    team_is_default: bool = False
    readers: Tuple[str, ...] = ()
    reader_teams: Tuple[str, ...] = ()
    restricted: bool = False
    # Every finding on it is practice data (epic #7196).
    practice: bool = False


@dataclass(frozen=True)
class CaseQueueStrip:
    by_state: dict
    sla_at_risk: int
    closed_today: int
    agent_closure_share: float
    needs_you: int = 0
    working: int = 0
    idle: int = 0


class CaseRepository:
    """Data access for cases over an existing SQLAlchemy session."""

    def __init__(self, session: Session):
        self.session = session

    # ---- findings link -------------------------------------------------

    def resolve_findings(self, finding_ids: Sequence[str]) -> List[Finding]:
        """Load Finding objects for the given ids (empty list if none)."""
        if not finding_ids:
            return []
        return list(
            self.session.execute(
                select(Finding).where(Finding.finding_id.in_(finding_ids))
            )
            .scalars()
            .all()
        )

    def set_findings(self, case: Case, finding_ids: Sequence[str]) -> None:
        """Replace a case's linked findings.

        ``finding_ids`` is not a mapped column — the link is the ``findings``
        relationship (many-to-many via ``case_findings``). Assigning it here is
        what keeps case<->finding links from being silently dropped on writes.
        """
        case.findings = self.resolve_findings(finding_ids)

    # ---- reads ---------------------------------------------------------

    def get(self, case_id: str, include_findings: bool = False) -> Optional[Case]:
        case = self.session.get(Case, case_id)
        if case is not None and include_findings:
            _ = case.findings  # force the lazy load while the session is open
        return case

    def _build(
        self,
        *,
        query_text: Optional[str] = None,
        case_ids: Optional[Sequence[str]] = None,
        status: Filterable = None,
        priority: Filterable = None,
        assignee: Filterable = None,
        unassigned: bool = False,
        tags: Optional[Sequence[str]] = None,
        mitre_techniques: Optional[Sequence[str]] = None,
        created_after: Optional[datetime] = None,
        created_before: Optional[datetime] = None,
        updated_after: Optional[datetime] = None,
        updated_before: Optional[datetime] = None,
        workflow: Optional[str] = None,
        data_source: Optional[str] = None,
        sla_at_risk: bool = False,
        state: Optional[str] = None,
        closed: Optional[bool] = None,
        open_only: bool = False,
        now: Optional[datetime] = None,
    ) -> Select:
        """Build the filtered (unordered, unpaginated) case SELECT."""
        stmt: Select = select(Case)

        conditions = []
        if query_text:
            # autoescape: `\`, `_` and `%` match only themselves.
            conditions.append(
                or_(
                    Case.title.icontains(query_text, autoescape=True),
                    Case.description.icontains(query_text, autoescape=True),
                )
            )

        # Cases a matcher already chose; an empty list matches none.
        if case_ids is not None:
            conditions.append(Case.case_id.in_(list(case_ids)))

        for column, value in (
            (Case.status, status),
            (Case.priority, priority),
        ):
            values = _as_list(value)
            if values:
                conditions.append(column.in_(values))
        owner = _assignee_clause(assignee, unassigned)
        if owner is not None:
            conditions.append(owner)

        # Array-contains filters: a case must carry every requested tag/technique.
        for tag in _as_list(tags):
            conditions.append(Case.tags.contains([tag]))
        for technique in _as_list(mitre_techniques):
            conditions.append(Case.mitre_techniques.contains([technique]))

        if created_after:
            conditions.append(Case.created_at >= created_after)
        if created_before:
            conditions.append(Case.created_at <= created_before)
        if updated_after:
            conditions.append(Case.updated_at >= updated_after)
        if updated_before:
            conditions.append(Case.updated_at <= updated_before)

        if conditions:
            stmt = stmt.where(and_(*conditions))
        return self._restrict(
            stmt,
            workflow=workflow,
            data_source=data_source,
            sla_at_risk=sla_at_risk,
            state=state,
            closed=closed,
            open_only=open_only,
            now=now or utcnow(),
        )

    def find(
        self,
        *,
        limit: int = 1000,
        offset: int = 0,
        order_by: str = "updated_at",
        **filters,
    ) -> List[Case]:
        """Return matching cases (no total count)."""
        stmt = self._build(**filters)
        order_column = Case.created_at if order_by == "created_at" else Case.updated_at
        stmt = (
            stmt.options(CASE_FINDING_IDS_ONLY)
            # case_id breaks timestamp ties so offset pages neither repeat nor skip.
            .order_by(order_column.desc(), Case.case_id.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self.session.execute(stmt).scalars().all())

    def search(
        self,
        *,
        limit: int = PAGE_LIMIT,
        offset: int = 0,
        order_by: str = "updated_at",
        **filters,
    ) -> Tuple[List[Case], int]:
        """Return ``(cases, total_count)`` for the given filters."""
        stmt = self._build(**filters)
        total = self.session.execute(
            select(func.count()).select_from(stmt.subquery())
        ).scalar_one()
        cases = self.find(limit=limit, offset=offset, order_by=order_by, **filters)
        return cases, int(total)

    def summary_counts(self) -> Tuple[int, Dict[str, int], Dict[str, int], int]:
        """``(total, by_status, by_priority, hidden)`` over every case the
        reader may read, in SQL; ``hidden`` is the restricted cases left out.

        Counts and groups in the database, so the numbers cover the whole
        table rather than a loaded page of rows (#1438).
        """
        readable = case_read_clause()
        total = self.session.execute(
            select(func.count()).select_from(Case).where(readable)
        ).scalar()
        return (
            int(total or 0),
            self._grouped_counts(Case.status, readable),
            self._grouped_counts(Case.priority, readable),
            self.hidden_count(),
        )

    def open_count(self) -> Tuple[int, bool]:
        """``(count, limited)``: the open cases the Cases list opens on for the caller.

        Open and team ownership are the queue strip's own tests, over what the
        caller may read. The caller's teams are those ``/users/people`` lists
        (archived ones left out); on none, or for Vigil's own work, no team
        limit applies and ``limited`` is false.
        """
        principal = reader_principal_id()
        teams = (
            list(
                self.session.scalars(
                    select(TeamMembership.team_id)
                    .join(Team, Team.team_id == TeamMembership.team_id)
                    .where(
                        TeamMembership.principal_id == principal,
                        Team.archived_at.is_(None),
                    )
                )
            )
            if principal
            else []
        )
        stmt = (
            select(func.count())
            .select_from(Case)
            .where(Case.status != "closed", case_read_clause())
        )
        if teams:
            stmt = stmt.where(Case.team_id.in_(teams))
        return int(self.session.execute(stmt).scalar() or 0), bool(teams)

    def readable_case_id(self, text: Optional[str]) -> Optional[str]:
        """The stored id of the case ``text`` names (trimmed, any case), if the
        reader may read it. A case it may not read answers as an id that is not
        there."""
        text = (text or "").strip()
        if not text:
            return None
        return self.session.execute(
            select(Case.case_id).where(
                func.lower(Case.case_id) == text.lower(), case_read_clause()
            )
        ).scalar_one_or_none()

    def hidden_count(self) -> int:
        """Restricted cases the reader may not read: "N restricted not counted".

        Never filtered: a count that followed a text or owner filter would let a
        non-reader probe what a restricted case holds.
        """
        return int(
            self.session.execute(
                select(func.count()).select_from(Case).where(~case_read_clause())
            ).scalar()
            or 0
        )

    def _grouped_counts(self, column, readable) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        stmt = select(column, func.count()).where(readable).group_by(column)
        for value, count in self.session.execute(stmt).all():
            key = "unknown" if value is None else value
            counts[key] = counts.get(key, 0) + int(count)
        return counts

    def latest_live_status(self, case_id: str) -> Optional[str]:
        """Status of the latest live investigation on this case, if any."""
        stmt = (
            select(Investigation.status)
            .where(
                Investigation.case_id == case_id,
                Investigation.status.in_(LIVE_INVESTIGATION_STATUSES),
            )
            .order_by(
                Investigation.created_at.desc(),
                Investigation.investigation_id.desc(),
            )
            .limit(1)
        )
        return self.session.execute(stmt).scalar_one_or_none()

    def owners(self) -> List[str]:
        """Distinct non-blank stored owners on cases the queue can list, closed included.

        Goes through ``_restrict`` with its filters off, so any reader scoping
        added there narrows this list too.
        """
        stmt = self._restrict(
            select(Case.assignee).distinct().order_by(Case.assignee),
            workflow=None,
            data_source=None,
            sla_at_risk=False,
            state=None,
            closed=None,
            open_only=False,
            now=utcnow(),
        )
        return [
            value for value in self.session.scalars(stmt) if value and value.strip()
        ]

    def _restrict(
        self,
        stmt: Select,
        *,
        workflow: Optional[str],
        data_source: Optional[str],
        sla_at_risk: bool,
        state: Optional[str],
        closed: Optional[bool],
        open_only: bool,
        now: datetime,
        live=None,
        latest=None,
        sla=None,
        workflow_ids: Optional[set[str]] = None,
        only_ids: Optional[set[str]] = None,
    ) -> Select:
        """Queue filters, and the restricted-case read rule. Joins are added only
        when the caller has not already.

        ``workflow_ids`` and ``only_ids`` restrict to those workflows / case ids.
        ``None`` leaves the filter off, and an empty set matches no rows.
        Every case list reads through here, so the read rule is applied here,
        always.
        """
        if (workflow or workflow_ids is not None) and latest is None:
            latest = _latest_investigations()
            stmt = stmt.outerjoin(latest, latest.c.inv_case_id == Case.case_id)
        if state and live is None:
            live = _live_investigations()
            stmt = stmt.outerjoin(live, live.c.live_case_id == Case.case_id)
        if sla_at_risk and sla is None:
            sla = _latest_slas()
            stmt = stmt.outerjoin(sla, sla.c.sla_case_id == Case.case_id)

        clauses = [case_read_clause()]
        if workflow:
            clauses.append(latest.c.workflow_id == workflow)
        if workflow_ids is not None:
            clauses.append(latest.c.workflow_id.in_(sorted(workflow_ids)))
        if only_ids is not None:
            clauses.append(Case.case_id.in_(sorted(only_ids)))
        if data_source:
            clauses.append(_finding_source_exists(data_source))
        if sla_at_risk:
            clauses.append(_sla_at_risk(sla, now))
        if closed is True:
            clauses.append(Case.status == "closed")
        elif state:
            clauses.append(_combined_sql(live) == state)
        elif open_only:
            clauses.append(Case.status != "closed")
        return stmt.where(and_(*clauses))

    def queue(
        self,
        *,
        limit: int = PAGE_LIMIT,
        offset: int = 0,
        query_text: Optional[str] = None,
        priority: Filterable = None,
        assignee: Filterable = None,
        unassigned: bool = False,
        workflow: Optional[str] = None,
        data_source: Optional[str] = None,
        sla_at_risk: bool = False,
        state: Optional[str] = None,
        closed: Optional[bool] = None,
        now: Optional[datetime] = None,
        needs_you_ids: Optional[set[str]] = None,
        needs_you_order: Optional[Sequence[str]] = None,
        needs_you_only: bool = False,
        workflow_ids: Optional[set[str]] = None,
        working: bool = False,
        idle: bool = False,
        closed_by: Optional[ColumnElement] = None,
        alerts_span: Optional[AlertSpan] = None,
        counted_span: Optional[AlertSpan] = None,
        team_ids: Optional[Sequence[str]] = None,
        finding_ids: Optional[set[str]] = None,
        listed_ids: Optional[Sequence[str]] = None,
        # A case id the box named: it sorts first, and the last value returned
        # says whether the filters keep it.
        exact_case_id: Optional[str] = None,
        # SQL true when the row's case is practice (``core.ingestion``, which
        # storage may not import, builds it over ``cases.case_id``).
        practice_sql: Optional[str] = None,
    ) -> Tuple[List[CaseQueueRow], int, int, bool]:
        """One page of the queue, its total, how many restricted cases the
        reader may not read were left out (``hidden_count``, never filtered), and
        whether ``exact_case_id`` is in the filtered list (on any page).

        Ids in ``needs_you_order`` sort first, in that order (the Needs you
        list). With no order, ids in ``needs_you_ids`` sort first as one
        bucket. Then soonest resolution, no SLA
        last. The tie-break is last activity descending: the later of
        ``cases.updated_at`` and the latest investigation's
        ``last_activity_at``. An empty set keeps that SLA order and does not
        emit ``IN ()``. Closed cases are omitted unless ``closed`` is set or
        ``state`` names one.

        ``needs_you_only`` keeps just the cases in ``needs_you_ids``; an empty
        set then returns no rows. ``workflow_ids`` keeps cases whose latest
        investigation ran one of those workflows (an empty set returns none).

        ``working`` keeps open cases whose combined state is assigned or
        executing, outside ``needs_you_ids``; ``idle`` keeps the other open
        cases outside ``needs_you_ids``. ``closed_by`` is a clause on cases
        (``core.cases.closer_filter``); it keeps closed cases.
        ``alerts_span`` keeps cases holding an alert created in ``(start, end)``,
        either bound open. ``counted_span`` keeps those and also the cases opened
        in it that hold no alert (``alertless_opened_exists``). ``finding_ids``
        keeps cases holding one of those findings (a zone's, #7207). ``listed_ids``
        keeps just those cases, open or closed, in that order (a figure's list,
        #7058); an empty list returns none.
        """
        now = now or utcnow()
        if closed_by is not None:
            closed = True
        latest = _latest_investigations()
        live = _live_investigations()
        sla = _latest_slas()
        comments = _comment_counts()
        findings = _finding_counts()
        last_activity = func.greatest(Case.updated_at, latest.c.inv_last_activity_at)
        # A paused or completed resolution clock has no time left. Those rows
        # stay ahead of cases with no SLA, and behind every clock still running.
        clock_running = and_(
            sla.c.sla_case_id.isnot(None),
            sla.c.is_paused.is_(False),
            sla.c.resolution_completed_at.is_(None),
        )
        time_left = case(
            (clock_running, func.extract("epoch", sla.c.resolution_due - now)),
            else_=None,
        )
        has_sla = sla.c.sla_case_id.isnot(None)

        stmt = (
            select(
                Case.case_id,
                Case.title,
                Case.description,
                Case.status,
                Case.priority,
                Case.assignee,
                Case.created_at,
                Team.team_id.label("team_id"),
                Team.name.label("team_name"),
                Team.is_default.label("team_is_default"),
                latest.c.workflow_id,
                latest.c.iteration_count,
                latest.c.cost_usd,
                latest.c.max_cost_usd,
                live.c.live_status,
                func.coalesce(comments.c.comment_count, 0).label("comment_count"),
                func.coalesce(findings.c.findings_count, 0).label("findings_count"),
                sla.c.sla_case_id,
                sla.c.resolution_due,
                sla.c.response_due,
                sla.c.response_completed_at,
                sla.c.response_recorded,
                sla.c.resolution_completed_at,
                sla.c.is_paused,
                sla.c.excluded_seconds,
                sla.c.sla_created_at,
                last_activity.label("last_activity"),
                Case.reader_principal_ids,
                Case.reader_team_ids,
                (literal_column(practice_sql) if practice_sql else false()).label(
                    "practice"
                ),
            )
            .select_from(Case)
            .outerjoin(Team, Team.team_id == Case.team_id)
            .outerjoin(latest, latest.c.inv_case_id == Case.case_id)
            .outerjoin(live, live.c.live_case_id == Case.case_id)
            .outerjoin(sla, sla.c.sla_case_id == Case.case_id)
            .outerjoin(comments, comments.c.comment_case_id == Case.case_id)
            .outerjoin(findings, findings.c.finding_case_id == Case.case_id)
        )
        # The queue box matches title, description, id, and assignee. Priority
        # and an exact assignee use the same predicates as ``_build``.
        if query_text:
            stmt = stmt.where(
                or_(
                    Case.title.icontains(query_text, autoescape=True),
                    Case.description.icontains(query_text, autoescape=True),
                    Case.case_id.icontains(query_text, autoescape=True),
                    Case.assignee.icontains(query_text, autoescape=True),
                )
            )
        if _as_list(priority):
            stmt = stmt.where(Case.priority.in_(_as_list(priority)))
        owner = _assignee_clause(assignee, unassigned)
        if owner is not None:
            stmt = stmt.where(owner)
        if team_ids:
            stmt = stmt.where(Case.team_id.in_(list(team_ids)))
        stmt = self._restrict(
            stmt,
            workflow=workflow,
            data_source=data_source,
            sla_at_risk=sla_at_risk,
            state=state,
            closed=closed,
            open_only=listed_ids is None,
            now=now,
            live=live,
            latest=latest,
            sla=sla,
            workflow_ids=workflow_ids,
            only_ids=(needs_you_ids or set()) if needs_you_only else None,
        )
        if working:
            stmt = stmt.where(_working(live, needs_you_ids))
        if idle:
            stmt = stmt.where(_idle(live, needs_you_ids))
        if closed_by is not None:
            stmt = stmt.where(closed_by)
        if alerts_span is not None:
            stmt = stmt.where(_alerts_in_span_exists(alerts_span))
        if counted_span is not None:
            stmt = stmt.where(_counted_in_span(counted_span))
        if finding_ids is not None:
            stmt = stmt.where(_holds_finding(finding_ids))
        if listed_ids is not None:
            stmt = stmt.where(Case.case_id.in_(list(listed_ids)))
        total = self.session.execute(
            select(func.count()).select_from(stmt.subquery())
        ).scalar_one()
        exact_listed = bool(
            exact_case_id
            and self.session.execute(
                select(func.count()).select_from(
                    stmt.where(Case.case_id == exact_case_id).subquery()
                )
            ).scalar_one()
        )
        # Membership is a 0/1 key so an empty set can omit it. ``IN ()`` is
        # invalid SQL, and a constant key would not change today's order.
        order = []
        if exact_listed:
            order.append(case((Case.case_id == exact_case_id, 0), else_=1))
        if listed_ids:
            order.append(func.array_position(pg_array(list(listed_ids)), Case.case_id))
        if needs_you_order:
            # array_position is null for a case that does not need you, so those
            # follow, in the SLA order below.
            order.append(
                func.array_position(pg_array(list(needs_you_order)), Case.case_id)
                .asc()
                .nulls_last()
            )
        elif needs_you_ids:
            order.append(case((Case.case_id.in_(sorted(needs_you_ids)), 0), else_=1))
        order.extend(
            (
                has_sla.desc(),
                time_left.asc().nulls_last(),
                last_activity.desc().nulls_last(),
                Case.case_id.asc(),
            )
        )
        stmt = stmt.order_by(*order).limit(limit).offset(offset)
        rows = []
        for record in self.session.execute(stmt).mappings():
            created_at = record["created_at"]
            age = (now - created_at).total_seconds() if created_at else 0.0
            cost = record["cost_usd"]
            max_cost = record["max_cost_usd"]
            rows.append(
                CaseQueueRow(
                    case_id=record["case_id"],
                    title=record["title"],
                    priority=record["priority"],
                    assignee=record["assignee"],
                    status=record["status"],
                    live_status=record["live_status"],
                    workflow_id=record["workflow_id"],
                    findings_count=int(record["findings_count"] or 0),
                    iteration_count=(
                        None
                        if record["iteration_count"] is None
                        else int(record["iteration_count"])
                    ),
                    cost_usd=None if cost is None else float(cost),
                    max_cost_usd=None if max_cost is None else float(max_cost),
                    comment_count=int(record["comment_count"] or 0),
                    last_activity=record["last_activity"],
                    age_seconds=age,
                    has_sla=record["sla_case_id"] is not None,
                    sla_created_at=record["sla_created_at"],
                    response_due=record["response_due"],
                    resolution_due=record["resolution_due"],
                    response_completed_at=record["response_completed_at"],
                    resolution_completed_at=record["resolution_completed_at"],
                    is_paused=bool(record["is_paused"]),
                    excluded_seconds=float(record["excluded_seconds"] or 0),
                    response_recorded=bool(record["response_recorded"]),
                    description=record["description"],
                    team_id=record["team_id"],
                    team_name=record["team_name"],
                    team_is_default=bool(record["team_is_default"]),
                    readers=tuple(record["reader_principal_ids"] or ()),
                    reader_teams=tuple(record["reader_team_ids"] or ()),
                    restricted=bool(
                        record["reader_principal_ids"] or record["reader_team_ids"]
                    ),
                    practice=bool(record["practice"]),
                )
            )
        return rows, int(total), self.hidden_count(), exact_listed

    def strip(
        self,
        *,
        now: Optional[datetime] = None,
        needs_you_ids: Optional[set[str]] = None,
        alerts_span: Optional[AlertSpan] = None,
        counted_span: Optional[AlertSpan] = None,
        team_ids: Optional[Sequence[str]] = None,
        run_closed: Optional[ColumnElement] = None,
    ) -> CaseQueueStrip:
        """Open cases by combined state, SLA at risk, closures today.

        ``needs_you`` counts the open (not closed) cases in ``needs_you_ids``.
        ``working`` and ``idle`` count what those queue filters keep.
        ``run_closed`` is the clause on closure rows that a Vigil run made; the
        agent share counts those, and is 0 for a caller that passes none.
        ``alerts_span``, ``counted_span`` and ``team_ids``, when set, narrow every count here;
        ``None`` counts every case. The other queue filters are ignored.

        At risk is the same SQL predicate as the queue filter, over cases
        that are not closed. Today's closures are ``case_closure_info`` rows
        whose ``closed_at`` falls on the UTC day, and the agent share is the
        fraction of those whose channel is not the console cookie.
        """
        now = now or utcnow()
        live = _live_investigations()
        combined = _combined_sql(live)
        # Restricted cases the reader may not read are not counted here either.
        narrowed = [case_read_clause()]
        if alerts_span is not None:
            narrowed.append(_alerts_in_span_exists(alerts_span))
        if counted_span is not None:
            narrowed.append(_counted_in_span(counted_span))
        if team_ids:
            narrowed.append(Case.team_id.in_(list(team_ids)))
        grouped = self.session.execute(
            select(combined.label("state"), func.count())
            .select_from(Case)
            .outerjoin(live, live.c.live_case_id == Case.case_id)
            .where(Case.status != "closed", *narrowed)
            .group_by(combined)
        ).all()
        by_state = {state: int(count) for state, count in grouped if state}

        sla = _latest_slas()
        at_risk = self.session.execute(
            select(func.count())
            .select_from(Case)
            .outerjoin(sla, sla.c.sla_case_id == Case.case_id)
            .where(Case.status != "closed", _sla_at_risk(sla, now), *narrowed)
        ).scalar_one()

        needs = 0
        if needs_you_ids:
            needs = self.session.execute(
                select(func.count())
                .select_from(Case)
                .where(
                    Case.status != "closed",
                    Case.case_id.in_(sorted(needs_you_ids)),
                    *narrowed,
                )
            ).scalar_one()

        working = self.session.execute(
            select(func.count())
            .select_from(Case)
            .outerjoin(live, live.c.live_case_id == Case.case_id)
            .where(_working(live, needs_you_ids), *narrowed)
        ).scalar_one()

        idle = self.session.execute(
            select(func.count())
            .select_from(Case)
            .outerjoin(live, live.c.live_case_id == Case.case_id)
            .where(_idle(live, needs_you_ids), *narrowed)
        ).scalar_one()

        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        end = start + timedelta(days=1)
        today = (
            select(func.count())
            .select_from(CaseClosureInfo)
            .join(Case, Case.case_id == CaseClosureInfo.case_id)
            .where(
                CaseClosureInfo.closed_at >= start,
                CaseClosureInfo.closed_at < end,
                *narrowed,
            )
        )
        closed_today = int(self.session.execute(today).scalar_one())
        agent_today = (
            int(self.session.execute(today.where(run_closed)).scalar_one())
            if run_closed is not None
            else 0
        )
        share = (agent_today / closed_today) if closed_today else 0.0
        return CaseQueueStrip(
            by_state=by_state,
            sla_at_risk=int(at_risk),
            closed_today=closed_today,
            agent_closure_share=share,
            needs_you=int(needs),
            working=int(working),
            idle=int(idle),
        )
