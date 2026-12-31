"""Persistence for case sub-records: tasks, relationships, escalations.

Callers pass the request-scoped ``Session``; nothing here commits — the unit of
work does — and nothing raises ``HTTPException``. Absence is ``None`` so the
router owns the status code.
"""

import logging
from datetime import datetime
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from core.agents.projections import run_id_for
from core.auth.permissions import acting_person, case_read_clause, may_read_case
from core.cases import case_trail
from core.cases.case_state import case_run_refs, run_ids, withheld_ref
from core.exceptions import LinkRefused, NotFoundError, RelationshipReserved
from core.storage import case_merges as merges
from core.storage.models import (
    LIVE_INVESTIGATION_STATUSES,
    AIDecisionLog,
    Case,
    CaseAttachment,
    CaseAuditLog,
    CaseClosureInfo,
    CaseComment,
    CaseEscalation,
    CaseEvidence,
    CaseIOC,
    CaseMetrics,
    CaseNotification,
    CaseRelationship,
    CaseSLA,
    CaseTask,
    CaseWatcher,
    Finding,
    IntakeTrigger,
    Investigation,
    InvestigationReplay,
    SketchMapping,
    WorkflowRun,
    WorkflowRunPhase,
    case_findings,
)
from core.workflows.run_status import RUN_CASE_STATE, write_investigation_status

logger = logging.getLogger(__name__)

RESET_KILL_REASON = "killed: case reset"


class PurgeResult(NamedTuple):
    cases: int
    killed_investigation_ids: List[str]
    # Restricted cases the caller may not read: left in place with their records.
    kept: int = 0


# Purged wholesale by :func:`purge_all_cases`; order matters only in that
# child rows go before ``Case`` itself.
_CASE_OWNED_MODELS = (
    CaseAttachment,
    CaseClosureInfo,
    CaseEscalation,
    CaseEvidence,
    CaseIOC,
    CaseMetrics,
    CaseNotification,
    CaseRelationship,
    CaseSLA,
    CaseTask,
    CaseWatcher,
    CaseComment,
)


def case_to_write(
    session: Session,
    case_id: str,
    what: str = "Case",
    *,
    wait: bool = False,
    write: Optional[str] = None,
) -> Case:
    """The case taken through the gate (``case_for_write``), locked to the end
    of the transaction, for a write to one of its records. A case the caller may
    not read, or none (a demo case has no row), raises ``NotFoundError``; another
    write holding it past the gate's wait, ``CaseBusy``; a write the seal refuses
    on a closed case (``write``, an edit unless said), ``CaseClosed``. Take it
    before the first trail append."""
    from core.storage.service import EDIT, case_for_write

    case = case_for_write(session, case_id, wait=wait, write=write or EDIT)
    if not isinstance(case, Case):
        raise NotFoundError(f"{what} not found")
    return case


def case_to_read(session: Session, case_id: str, what: str = "Case") -> Case:
    """The case row for a read of its records, unlocked. A restricted case the
    caller may not read answers as one that isn't there: the same 404."""
    case = session.get(Case, case_id)
    if case is None or not may_read_case(case):
        raise NotFoundError(f"{what} not found")
    return case


class CaseRuns(NamedTuple):
    """What a case's page lists as its runs, newest first."""

    investigations: List[Investigation]
    runs: List[WorkflowRun]
    # run id -> the case it ran on, for a run a merge moved here.
    origins: Dict[str, str]
    # Runs whose case is gone: id, state and origin, nothing that describes the work.
    withheld: List[dict]


def _working_at(finished: Optional[datetime], when: datetime) -> bool:
    return finished is None or merges.naive(finished) > when


def _fate(
    edges: merges.Edges,
    cases: Dict[str, Case],
    case_id: str,
    origin: str,
    started: Optional[datetime],
    finished: Optional[datetime],
) -> Optional[str]:
    """Whether a run that ran on ``origin`` is listed on ``case_id``: ``"read"``,
    ``"withheld"`` (a case it ran on is deleted) or None (not here, or not for this
    reader). A run goes where ``merges.follow`` takes it. It follows its own case's
    readers; one still working at a merge also needs the case that merge entered."""
    hops, home = merges.follow(edges, origin, merges.naive(started) or datetime.min)
    path = [hop[0] for hop in hops] + [home]
    if case_id not in path:
        return None
    here = path.index(case_id)
    needed = [path[0]] + [
        path[i + 1] for i in range(here - 1) if _working_at(finished, hops[i][2])
    ]
    # A deleted case has no readers to ask: its runs are listed for all, withheld.
    if not all(may_read_case(cases[one]) for one in needed if one in cases):
        return None
    return "withheld" if any(one not in cases for one in path[:here]) else "read"


def case_runs(session: Session, case_id: str, withheld: bool = False) -> CaseRuns:
    """Runs started on this case, and those a merge moved onto it from a case merged
    into it, through any number of merges (#7076). The ``trigger_context`` is how a
    run with no ``Investigation`` row (``/hunt``, a bridge handoff) is found; a merge
    does not move an investigation, and a deleted case's investigation has lost its
    case, so that one is found by its run row. ``withheld``: also list the runs of a
    deleted case, as ``CaseRuns.withheld``; the chat brief reads without them."""
    return cases_runs(session, [case_id], withheld)[case_id]


def cases_runs(
    session: Session, case_ids: Sequence[str], withheld: bool = False
) -> Dict[str, CaseRuns]:
    """``case_runs`` of each case, in a fixed number of queries (a list page's)."""
    edges = merges.edges(session)
    feeds = {one: {one} | merges.merged_into(edges, one) for one in case_ids}
    every = set().union(*feeds.values()) if feeds else set()
    if not every:
        return {}
    run_case = WorkflowRun.trigger_context["case_id"].astext
    investigations = (
        session.query(Investigation)
        .filter(Investigation.case_id.in_(every))
        .order_by(
            Investigation.created_at.desc(), Investigation.investigation_id.desc()
        )
        .all()
    )
    runs = (
        session.query(WorkflowRun)
        .filter(run_case.in_(every), WorkflowRun.deleted_at.is_(None))
        .order_by(WorkflowRun.started_at.desc(), WorkflowRun.run_id.desc())
        .all()
    )
    merged = {one for ids in feeds.values() if len(ids) > 1 for one in ids}
    cases = (
        {c.case_id: c for c in session.query(Case).filter(Case.case_id.in_(merged))}
        if merged
        else {}
    )
    return {
        case_id: _case_runs(
            edges,
            cases,
            case_id,
            [i for i in investigations if i.case_id in ids],
            [r for r in runs if str(r.trigger_context.get("case_id")) in ids],
            withheld,
            len(ids) == 1,
        )
        for case_id, ids in feeds.items()
    }


def _case_runs(
    edges: merges.Edges,
    cases: Dict[str, Case],
    case_id: str,
    investigations: List[Investigation],
    runs: List[WorkflowRun],
    withheld: bool,
    alone: bool,
) -> CaseRuns:
    """One case's runs, from rows already read for its case and those merged in."""
    if alone:
        return CaseRuns(investigations, runs, {}, [])
    fates: Dict[str, Optional[str]] = {}

    def fate(run_id, origin, started, finished) -> Optional[str]:
        # A run's investigation and run row are one run: judged once.
        if origin == case_id:
            return "read"
        if run_id not in fates:
            fates[run_id] = _fate(edges, cases, case_id, origin, started, finished)
        return fates[run_id]

    def ended(i: Investigation) -> Optional[datetime]:
        live = i.status in LIVE_INVESTIGATION_STATUSES
        return None if live else i.completed_at or i.created_at

    seen = [  # (run id, origin, state, started, row) for every candidate
        (run_id_for(i.investigation_id), i.case_id, i.status, i.created_at, ended(i), i)
        for i in investigations
    ] + [
        (
            r.run_id,
            str(r.trigger_context["case_id"]),
            r.status,
            r.started_at,
            r.finished_at,
            r,
        )
        for r in runs
    ]
    read = {one[5] for one in seen if fate(one[0], one[1], one[3], one[4]) == "read"}
    origins = {one[0]: one[1] for one in seen if one[5] in read and one[1] != case_id}
    held: List[dict] = []
    for run_id, origin, state, started, _finished, _row in seen if withheld else ():
        if fates.get(run_id) == "withheld" and all(h["run_id"] != run_id for h in held):
            held.append(withheld_ref(run_id, state, started, origin))
    return CaseRuns(
        [i for i in investigations if i in read],
        [r for r in runs if r in read],
        origins,
        held,
    )


def run_liveness(session: Session, case_ids: Iterable[str]) -> Dict[str, bool]:
    """``{case_id: whether a run on it is live}``; a case no run ever touched is absent."""
    ids = list(case_ids)
    live: Dict[str, bool] = {}
    if not ids:
        return live
    for case_id, status in session.query(
        Investigation.case_id, Investigation.status
    ).filter(Investigation.case_id.in_(ids)):
        live[case_id] = live.get(case_id, False) or (
            status in LIVE_INVESTIGATION_STATUSES
        )
    run_case = WorkflowRun.trigger_context["case_id"].astext
    for case_id, status in session.query(run_case, WorkflowRun.status).filter(
        run_case.in_(ids), WorkflowRun.deleted_at.is_(None)
    ):
        live[case_id] = live.get(case_id, False) or status in RUN_CASE_STATE
    # A run still working on a case merged into one of these is working on that one.
    for home in moved_working(session, ids):
        live[home] = True
    return live


def moved_working(
    session: Session, case_ids: Iterable[str], edges: Optional[merges.Edges] = None
) -> Dict[str, Set[str]]:
    """``{case_id: cases its still-working runs came from}``: runs a merge moved onto
    the case, by the one merge rule. A case with none is absent."""
    edges = merges.edges(session) if edges is None else edges
    ids = list(case_ids)
    feeders = {one: merges.merged_into(edges, one) for one in ids}
    sources = set().union(*feeders.values())
    found: Dict[str, Set[str]] = {}
    if not sources:
        return found
    run_case = WorkflowRun.trigger_context["case_id"].astext
    working = [
        (i.case_id, i.created_at)
        for i in session.query(Investigation).filter(
            Investigation.case_id.in_(sources),
            Investigation.status.in_(LIVE_INVESTIGATION_STATUSES),
        )
    ] + [
        (origin, started)
        for origin, started in session.query(run_case, WorkflowRun.started_at).filter(
            run_case.in_(sources),
            WorkflowRun.deleted_at.is_(None),
            WorkflowRun.status.in_(list(RUN_CASE_STATE)),
        )
    ]
    for origin, started in working:
        _hops, home = merges.follow(
            edges, origin, merges.naive(started) or datetime.min
        )
        if home in feeders and origin in feeders[home]:
            found.setdefault(home, set()).add(origin)
    return found


def _merged_in_finding_ids(session: Session, case_id: str, since: datetime) -> Set[str]:
    """Finding ids a case merge moved onto this case after ``since``.

    Read from the ``case_merged`` activities the merge writes on the target. A
    merge made before the activity carried ``finding_ids`` has none to read.
    """
    activities = session.query(Case.activities).filter(Case.case_id == case_id).scalar()
    ids: Set[str] = set()
    for activity in activities or []:
        details = activity.get("details") or {}
        if (
            activity.get("activity_type") != "case_merged"
            or details.get("target_case_id") != case_id
        ):
            continue
        try:
            at = datetime.fromisoformat(str(activity["timestamp"]).rstrip("Z"))
        except (KeyError, ValueError):
            continue
        if at > since:
            ids.update(details.get("finding_ids") or [])
    return ids


def last_completed_run(session: Session, case_id: str) -> Optional[datetime]:
    """When the case's newest completed run started: a completed ``WorkflowRun``
    or ``Investigation``. None when no run on the case has completed."""
    starts = [
        session.query(func.max(Investigation.created_at))
        .filter(Investigation.case_id == case_id, Investigation.status == "completed")
        .scalar(),
        session.query(func.max(WorkflowRun.started_at))
        .filter(
            WorkflowRun.trigger_context["case_id"].astext == case_id,
            WorkflowRun.deleted_at.is_(None),
            WorkflowRun.status == "completed",
        )
        .scalar(),
    ]
    return max((at for at in starts if at is not None), default=None)


def arrived_since(session: Session, case_id: str, since: datetime) -> Set[str]:
    """Alerts that joined the case after ``since``: merged in by the matcher (the
    intake ledger) or moved onto it by a case merge. A decoy burst's read past
    its limit is only counted on the case, not attached (#7593)."""
    arrived = _merged_in_finding_ids(session, case_id, since)
    arrived.update(
        row[0]
        for row in session.query(IntakeTrigger.finding_id).filter(
            IntakeTrigger.merged_into == case_id,
            IntakeTrigger.state == "merged",
            IntakeTrigger.decided_at > since,
            IntakeTrigger.reason.is_distinct_from("decoy_burst"),
        )
    )
    return arrived


def unread_alerts(
    session: Session,
    case_id: str,
    arriving: Iterable[str] = (),
    reading: Optional[str] = None,
) -> List[str]:
    """Alerts on the case no completed run has read: those that joined after its
    newest completed run started, or every one when no run has completed (#7149).

    Read from the intake ledger and the merge's ``case_merged`` activities rather
    than kept as a count, so a restart or a merge during a live run needs no
    bookkeeping. A failed or stopped run reads nothing. Noise-marked alerts do not
    count, and one that arrived both ways, or twice, counts once. ``arriving``:
    alerts joining now, whose ledger row is not ``merged`` yet. ``reading``: a
    run closing the case, read as completed: what it was started on it has read.
    """
    query = (
        session.query(Finding.finding_id)
        .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
        .filter(case_findings.c.case_id == case_id, Finding.noise_marked_at.is_(None))
        .distinct()
    )
    since = last_completed_run(session, case_id)
    if reading:
        started = (
            session.query(WorkflowRun.started_at)
            .filter(WorkflowRun.run_id == reading)
            .scalar()
        )
        since = max((at for at in (since, started) if at is not None), default=None)
    if since is not None:
        arrived = arrived_since(session, case_id, since)
        arrived.update(arriving)
        if not arrived:
            return []
        query = query.filter(Finding.finding_id.in_(arrived))
    return sorted(row[0] for row in query)


def alerts_since_last_run(
    session: Session, case_id: str, arriving: Iterable[str] = ()
) -> int:
    """How many alerts on the case no completed run has read (``unread_alerts``)."""
    return len(unread_alerts(session, case_id, arriving))


def review_volume_due(
    session: Session, case_id: str, threshold: int, arriving: Iterable[str] = ()
) -> Optional[int]:
    """U, the alerts since the last run, when the Case is due another look on
    volume: U reached ``threshold`` and the Case at least doubled since that run.
    None otherwise, and always when ``threshold`` is 0. Noise-marked alerts count
    on neither side."""
    if threshold <= 0:
        return None
    unread = alerts_since_last_run(session, case_id, arriving)
    if unread < threshold:
        return None
    held = (
        session.query(func.count(distinct(Finding.finding_id)))
        .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
        .filter(
            case_findings.c.case_id == case_id,
            Finding.noise_marked_at.is_(None),
        )
        .scalar()
    )
    return unread if unread >= held - unread else None


def list_run_facts(session: Session, run_ids: Sequence[str]) -> Dict[str, dict]:
    """What each run's report stands on, in one query: ``outcome``, ``capped``,
    ``citation_count``, ``grounded``, the ``workflow_version`` it ran, so an
    investigation's ref carries its run's, and the ``disposition`` its terminal
    said (``ending``; none before revision 0174), the word the case verdict reads. A null column is left out; so is a run
    with none.
    """
    if not run_ids:
        return {}
    rows = session.query(
        WorkflowRun.run_id,
        WorkflowRun.outcome,
        WorkflowRun.capped,
        WorkflowRun.citation_count,
        WorkflowRun.grounded,
        WorkflowRun.workflow_version,
        WorkflowRun.ending["disposition"].astext,
    ).filter(WorkflowRun.run_id.in_(run_ids))
    keys = (
        "outcome",
        "capped",
        "citation_count",
        "grounded",
        "workflow_version",
        "disposition",
    )
    facts = {
        run_id: {key: value for key, value in zip(keys, values) if value is not None}
        for run_id, *values in rows
    }
    return {run_id: kept for run_id, kept in facts.items() if kept}


# What a list row carries per run: enough for the page to name it and run caseVerdict.
VERDICT_RUN_KEYS = (
    "run_id",
    "workflow_id",
    "workflow_name",
    "created_at",
    "status",
    "live",
    "disposition",
)


def with_runs(session: Session, rows: List[dict]) -> List[dict]:
    """Set ``runs`` on each case row: its runs newest first, as the case page lists
    them, each with its own disposition word. Withheld runs are left out, as the
    Summary leaves them. Worked out at read, never stored; a fixed number of queries
    for the page, none per row."""
    found = cases_runs(session, [row["case_id"] for row in rows])
    facts = list_run_facts(
        session,
        [one for f in found.values() for one in run_ids(f.investigations, f.runs)],
    )
    for row in rows:
        f = found.get(row["case_id"])
        refs = case_run_refs(f.investigations, f.runs, facts=facts) if f else []
        row["runs"] = [
            {key: ref.get(key) for key in VERDICT_RUN_KEYS} for ref, _ in refs
        ]
    return rows


def run_step_counts(session: Session, run_ids: Sequence[str]) -> Dict[str, int]:
    """Phases recorded per run, in one query. A run with none is absent."""
    if not run_ids:
        return {}
    rows = (
        session.query(WorkflowRunPhase.run_id, func.count())
        .filter(WorkflowRunPhase.run_id.in_(run_ids))
        .group_by(WorkflowRunPhase.run_id)
        .all()
    )
    return {run_id: int(count) for run_id, count in rows}


def list_case_audit(session: Session, case_id: str) -> List[CaseAuditLog]:
    """Rows about this case. There is no ``case_id`` column on the table.

    None once the table is gone: python -m core.upgrade drops it (#3310).
    """
    from core.storage.connection import table_present

    if not table_present(session, "case_audit_logs"):
        return []
    return (
        session.query(CaseAuditLog)
        .filter(
            CaseAuditLog.entity_type == "case",
            CaseAuditLog.entity_id == case_id,
        )
        .all()
    )


def _replaced_named(session: Session, entries: List[dict]) -> List[dict]:
    """Each close that replaced another, with that closer's name read now (#7003).

    The entry holds the principal id only, so erasing the name reaches it.
    """
    from core.storage.models import Principal

    def replaced(e: dict) -> Optional[str]:
        payload = e.get("payload") or {}
        r = (
            payload.get("replaces")
            if payload.get("action") in ("case.close", "case.conclusion.chosen")
            else None
        )
        return r.get("closed_by") if isinstance(r, dict) else None

    ids = {i for e in entries if (i := replaced(e))}
    if not ids:
        return entries
    labels = dict(
        session.execute(
            select(Principal.principal_id, Principal.label).where(
                Principal.principal_id.in_(ids)
            )
        ).all()
    )
    return [
        (
            {**e, "replaced_label": (labels.get(i) or "").strip() or None}
            if (i := replaced(e))
            else e
        )
        for e in entries
    ]


def _disagreements_unnamed(session: Session, entries: List[dict]) -> List[dict]:
    """Another case's disagreement (#7513) from a case the caller may not
    open: neither that case's id nor its words."""
    from core.cases.open_disagreements import hidden_from_caller

    raised = {
        p.get("from_case")
        for e in entries
        if (p := e.get("payload") or {}).get("action") == case_trail.JOURNAL
    } - {None}
    hidden = hidden_from_caller(session, raised)
    if not hidden:
        return entries
    return [
        (
            {
                **e,
                "payload": {k: v for k, v in e["payload"].items() if k != "from_case"},
                "operator_text": None,
            }
            if (e.get("payload") or {}).get("action") == case_trail.JOURNAL
            and e["payload"].get("from_case") in hidden
            else e
        )
        for e in entries
    ]


def list_case_trail(session: Optional[Session], case_id: str) -> List[dict]:
    """This case's audit trail entries, oldest first; none when it is not in use.

    A link to a case the caller may not read keeps its entry but not the other
    case's id, so it reads "Linked the case to another".
    """
    from core.audit import trail

    if session is None or not trail.in_use(session):
        return []
    entries = _replaced_named(
        session, trail.read_all(session, trail.make_query(object_ref=case_id))
    )
    entries = _disagreements_unnamed(session, entries)
    linked = {
        (e.get("payload") or {}).get("related_case_id")
        for e in entries
        if (e.get("payload") or {}).get("action") == case_trail.LINK
    } - {None}
    if not linked:
        return entries
    hidden = set(
        session.scalars(
            select(Case.case_id).where(Case.case_id.in_(linked), ~case_read_clause())
        )
    )
    from core.audit.words import sentence

    # Only the sentence: the payload keeps the id, so the record still pairs
    # the entry with the activity noting the same link and shows neither.
    def unnamed(e: dict) -> dict:
        return {**e, "sentence": sentence({**e["payload"], "related_case_id": None})}

    return [
        unnamed(e) if (e.get("payload") or {}).get("related_case_id") in hidden else e
        for e in entries
    ]


def add_task(
    session: Session,
    case_id: str,
    *,
    title: str,
    description: Optional[str],
    assignee: Optional[str],
    priority: str,
    due_date: Optional[datetime],
    checklist_items: Optional[List[Dict]],
    signed_in: Optional[str],
) -> CaseTask:
    """Add a task and its trail entry. ``signed_in`` is who added it."""
    case_to_write(session, case_id)
    task = CaseTask(
        case_id=case_id,
        title=title,
        description=description,
        assignee=assignee,
        priority=priority,
        status="pending",
        due_date=due_date,
        checklist_items=checklist_items or [],
    )
    session.add(task)
    session.flush()
    _task_entry(
        session, case_trail.TASK, task, signed_in, description, owner=(None, assignee)
    )
    return task


def _task_entry(
    session: Session,
    action: str,
    task: CaseTask,
    signed_in: Optional[str],
    description: Optional[str],
    owner: Optional[tuple[Optional[str], Optional[str]]] = None,
) -> None:
    # Ids, the status and the holders are hashed; the title, description and
    # the holders' stored text are free text. ``owner`` is (previous, new) when
    # the assignee changed; a new task with none records none.
    held = owner is not None and any(owner)
    texts = [task.title, description, *(case_trail.holder_text(*owner) if held else [])]
    case_trail.append_or_legacy(
        session,
        action=action,
        signed_in=signed_in,
        case_id=task.case_id,
        operator_text="\n\n".join(t for t in texts if t) or None,
        ids=lambda: {
            "task_id": task.task_id,
            "status": task.status,
            **(case_trail.holders(session, *owner) if held else {}),
        },
    )


def tasks_on_case(session: Session, case_id: str) -> List[CaseTask]:
    return session.query(CaseTask).filter(CaseTask.case_id == case_id).all()


def list_tasks(case_id: str) -> List[CaseTask]:
    """Tasks for a case, or [] when the database is unreachable.

    Runs in its own transaction: a failed query must not poison a
    request-scoped session, which would turn this fallback into a 500.
    """
    from core.storage.unit_of_work import unit_of_work

    try:
        with unit_of_work() as session:
            case_to_read(session, case_id)
            return tasks_on_case(session, case_id)
    except NotFoundError:
        raise
    except Exception:
        logger.exception("Listing tasks for case %s failed; reporting none", case_id)
        return []


def update_task(
    session: Session,
    task_id: int,
    updates: Dict[str, Any],
    *,
    signed_in: Optional[str],
    case_id: Optional[str] = None,
) -> Optional[CaseTask]:
    """Apply non-None ``updates`` to a task, on ``case_id`` when given. Returns
    None if it isn't there; a case the caller may not read raises
    ``NotFoundError``, checked before the task so a task id probes nothing.

    Driven off the payload rather than a field list held here: TaskUpdate is
    already the definition of what a caller may change, and a second copy of
    it only stays right until someone adds a field. An ``assignee`` goes
    through ``resolve_assignee``; blank unassigns, None leaves it. A refusal
    raises ``AssigneeRefused`` before anything is written.
    """
    from core.cases.assignee import require_owner_reads, resolve_assignee

    if case_id is None:
        case_id = session.scalar(
            select(CaseTask.case_id).where(CaseTask.task_id == task_id)
        )
        if case_id is None:
            return None
    # The task is read under its case's lock, so two updates queue.
    case = case_to_write(session, case_id)
    task = (
        session.query(CaseTask)
        .filter(CaseTask.task_id == task_id, CaseTask.case_id == case_id)
        .first()
    )
    if task is None:
        return None
    updates = dict(updates)
    owner = None
    raw = updates.pop("assignee", None)
    if raw is not None:
        previous = task.assignee
        task.assignee = resolve_assignee(session, raw, current=previous)
        if task.assignee != previous:
            owner = (previous, task.assignee)
            # A newly named assignee must read a restricted case; an echo saves.
            require_owner_reads(session, case, task.assignee)
    for field, value in updates.items():
        if value is not None and hasattr(task, field):
            setattr(task, field, value)
    session.flush()
    _task_entry(
        session,
        case_trail.TASK_UPDATE,
        task,
        signed_in,
        updates.get("description"),
        owner=owner,
    )
    return task


def add_relationship(
    session: Session,
    case_id: str,
    *,
    related_case_id: str,
    relationship_type: str,
    created_by: str,
    notes: Optional[str] = None,
    wait: bool = False,
    write: Optional[str] = None,
) -> CaseRelationship:
    """One link and its entry on this case's trail; ``created_by`` is the actor.

    Both cases must be ones the caller may read: a target they may not read is
    not there, as one that doesn't exist. ``wait``: the gate's, for Vigil's own
    link that nothing would retry. A link made by hand is sealed on a closed
    case; Vigil's link to a new case passes ``write=OPEN`` (#6967).
    ``merged_into`` is refused: only ``merge_cases`` writes it, and the merge rule
    follows it (#7076). A pair a person removed is linked again only by a person,
    on the removed row (#7594).
    """
    if relationship_type == merges.MERGED_INTO:
        raise RelationshipReserved(relationship_type)
    # Both through the gate, in case-id order, so a link the other way waits.
    for one in sorted({case_id, related_case_id}):
        case_to_write(
            session,
            one,
            "Case" if one == case_id else "Related case",
            wait=wait,
            write=write,
        )
    rel = _removed_link(session, case_id, related_case_id, relationship_type)
    if rel is not None:
        if acting_person() is None:
            raise LinkRefused(RELINK_REFUSED)
        rel.removed_at = rel.removed_by = rel.removed_reason = None
        rel.notes = notes or rel.notes
    else:
        rel = CaseRelationship(
            case_id=case_id,
            related_case_id=related_case_id,
            relationship_type=relationship_type,
            created_by=created_by,
            notes=notes,
        )
        session.add(rel)
    session.flush()
    case_trail.append_or_legacy(
        session,
        action=case_trail.LINK,
        signed_in=created_by,
        case_id=case_id,
        operator_text=notes,
        ids=lambda: {
            "relationship_id": rel.relationship_id,
            "related_case_id": related_case_id,
            "relationship_type": relationship_type,
        },
    )
    return rel


def link_cases(
    session: Session,
    case_a: str,
    case_b: str,
    *,
    relationship_type: str,
    created_by: str,
    notes: Optional[str] = None,
    wait: bool = False,
    write: Optional[str] = None,
    keep_removed: bool = False,
) -> None:
    """Link two cases both ways, skipping a direction that already has the link.

    A case's relationships are read by its own case_id only, so one row would
    show the link on one side. Each row added is an entry on its own case. A
    direction a person removed goes through ``add_relationship``'s rule, or with
    ``keep_removed`` (intake's own links) is left removed.
    """
    for case_id, related in ((case_a, case_b), (case_b, case_a)):
        active = (
            session.query(CaseRelationship.relationship_id)
            .filter_by(
                case_id=case_id,
                related_case_id=related,
                relationship_type=relationship_type,
                removed_at=None,
            )
            .first()
        )
        removed = _removed_link(session, case_id, related, relationship_type)
        if active is None and not (keep_removed and removed is not None):
            add_relationship(
                session,
                case_id,
                related_case_id=related,
                relationship_type=relationship_type,
                created_by=created_by,
                notes=notes,
                wait=wait,
                write=write,
            )


# Link types that show on both Cases (#7594); parent, child and blocks stay one-way.
TWO_WAY = ("related", "duplicate")


def link_both_ways(
    session: Session, case_id: str, related_case_id: str, **kwargs: Any
) -> Optional[CaseRelationship]:
    """``link_cases``, then this side's active row."""
    link_cases(session, case_id, related_case_id, **kwargs)
    return (
        session.query(CaseRelationship)
        .filter_by(
            case_id=case_id,
            related_case_id=related_case_id,
            relationship_type=kwargs["relationship_type"],
            removed_at=None,
        )
        .first()
    )


RELINK_REFUSED = "A person removed this link: only a person can link these cases again"
REMOVE_BY_PERSON = (
    "A person must remove a link: a run's token, a service account or nobody may not"
)


def _removed_link(
    session: Session, case_id: str, related_case_id: str, relationship_type: str
) -> Optional[CaseRelationship]:
    """The removed row for this direction and type, when there is no active one."""
    rows = (
        session.query(CaseRelationship)
        .filter_by(
            case_id=case_id,
            related_case_id=related_case_id,
            relationship_type=relationship_type,
        )
        .order_by(CaseRelationship.relationship_id)
        .all()
    )
    if any(r.removed_at is None for r in rows):
        return None
    return rows[-1] if rows else None


def remove_relationship(
    session: Session,
    case_id: str,
    relationship_id: int,
    *,
    removed_by: str,
    reason: str,
) -> List[CaseRelationship]:
    """A person removes a link, both directions of a two-way one, with a reason
    that stays on each row and each Case's trail (#7594). Returns the rows marked."""
    from core.cases.agent_closure import activity_actor
    from core.storage.database_data_service import DatabaseDataService
    from core.time import utcnow

    if acting_person() is None:
        raise LinkRefused(REMOVE_BY_PERSON)
    reason = (reason or "").strip()
    if not reason:
        raise LinkRefused("Say why the link is removed: a reason is required", 422)
    rel = session.get(CaseRelationship, relationship_id)
    if rel is None or rel.case_id != case_id:
        case_to_read(session, case_id)
        raise NotFoundError("Link not found")
    if rel.relationship_type == merges.MERGED_INTO:
        raise RelationshipReserved(rel.relationship_type)
    if rel.removed_at is not None:
        raise LinkRefused("This link is already removed", 409)
    pair = (rel.case_id, rel.related_case_id)
    for one in sorted(set(pair)):
        case_to_write(session, one, "Case" if one == case_id else "Related case")
    rows = (
        session.query(CaseRelationship)
        .filter(
            CaseRelationship.relationship_type == rel.relationship_type,
            CaseRelationship.removed_at.is_(None),
            (
                (CaseRelationship.case_id == pair[0])
                & (CaseRelationship.related_case_id == pair[1])
            )
            | (
                (CaseRelationship.case_id == pair[1])
                & (CaseRelationship.related_case_id == pair[0])
            ),
        )
        .all()
    )
    if not rows:  # removed by another person while this waited on the lock
        raise LinkRefused("This link is already removed", 409)
    now = utcnow()
    for row in rows:
        row.removed_at, row.removed_by, row.removed_reason = now, removed_by, reason
    session.flush()
    for row in rows:
        case_trail.append_or_legacy(
            session,
            action=case_trail.LINK_REMOVE,
            signed_in=removed_by,
            case_id=row.case_id,
            operator_text=reason,
            # Called within this append, so ``row`` is still this iteration's.
            ids=lambda: {
                "relationship_id": row.relationship_id,
                "related_case_id": row.related_case_id,
                "relationship_type": row.relationship_type,
            },
        )
        # On the Case's activities too, where the next hunt reads it (get_case).
        DatabaseDataService().append_to_case(
            row.case_id,
            {
                "activities": {
                    "timestamp": now.isoformat() + "Z",
                    "activity_type": "case_link_removed",
                    "description": f"Removed the link to {row.related_case_id} "
                    f"({row.relationship_type}): {reason}",
                    "details": {
                        "related_case_id": row.related_case_id,
                        "relationship_type": row.relationship_type,
                        "reason": reason,
                        "removed_by": removed_by,
                    },
                    **activity_actor(),
                }
            },
            session=session,
        )
    return rows


def list_relationships(
    session: Session, case_id: str
) -> Tuple[List[Tuple[CaseRelationship, Optional[str], Optional[str]]], int]:
    """Each link the caller may read, with its related Case's title and status,
    and how many links to cases they may not read were left out.

    The inner join drops a row whose related Case is gone; both FKs cascade,
    so in Postgres there is none to drop. A hidden link gives only the count:
    never its id, title or status.
    """
    case_to_read(session, case_id)
    readable = case_read_clause()
    rows = (
        session.query(CaseRelationship, Case.title, Case.status, readable)
        .join(Case, Case.case_id == CaseRelationship.related_case_id)
        .filter(CaseRelationship.case_id == case_id)
        .order_by(CaseRelationship.relationship_id)
        .all()
    )
    shown = [(rel, title, status) for rel, title, status, ok in rows if ok]
    return shown, len(rows) - len(shown)


def list_escalations(session: Session, case_id: str) -> List[CaseEscalation]:
    case_to_read(session, case_id)
    return session.query(CaseEscalation).filter(CaseEscalation.case_id == case_id).all()


def live_investigation_ids(session: Session, case_id: str) -> List[str]:
    """Live Investigations on this Case. Hunts have no Case, so they are not in it."""
    rows = (
        session.query(Investigation.investigation_id)
        .filter(
            Investigation.case_id == case_id,
            Investigation.status.in_(LIVE_INVESTIGATION_STATUSES),
        )
        .all()
    )
    return [row[0] for row in rows]


def delete_case(session: Session, case_id: str) -> Optional[List[str]]:
    """Delete a Case that has no live Investigation, in the caller's transaction.

    Returns ``None`` when there is no such Case, the blocking Investigation ids
    when there are any, and an empty list once the Case is deleted. The check
    and the delete share a transaction so a run claimed in between cannot have
    its ``case_id`` SET NULL out from under it.
    """
    from core.cases.linear_ticketing import guard_pending
    from core.storage.service import OPEN, case_for_write

    case = case_for_write(session, case_id, write=OPEN)
    if not isinstance(case, Case) or not may_read_case(case):
        return None
    guard_pending(session, case_id)

    live = live_investigation_ids(session, case_id)
    if live:
        return live

    session.delete(case)
    session.flush()
    case_trail.append_case(
        session, case_trail.DELETE, case_id, operator_text=case.title or None
    )
    return []


def kill_live_case_investigations(
    session: Session, case_ids: Any = None, actor: str = "operator"
) -> List[Investigation]:
    """Ask the run of every live Case-bearing Investigation to stop. Hunts are not
    selected.

    The run stops itself (its report included) or is ended for it, and the row
    finishes when that ending is delivered: nothing here waits for it or writes the
    row first. A row whose run has no record to follow is failed here, as nothing
    else would. A run that had already ended is not counted as killed.
    """
    from core.agents.projections import run_id_for
    from core.workflows.run_cancel import stop_run

    query = session.query(Investigation).filter(
        Investigation.case_id.isnot(None),
        Investigation.status.in_(LIVE_INVESTIGATION_STATUSES),
    )
    if case_ids is not None:
        query = query.filter(Investigation.case_id.in_(case_ids))
    killed: List[Investigation] = []
    for inv in query.all():
        stopped = stop_run(run_id_for(inv.investigation_id), RESET_KILL_REASON, actor)
        if stopped["already_ended"]:
            continue
        if not stopped["recorded"]:
            # In the caller's transaction (a purge deletes the cases in it).
            write = write_investigation_status(
                inv.investigation_id,
                "failed",
                LIVE_INVESTIGATION_STATUSES,
                notes=RESET_KILL_REASON,
                record_error=False,
                session=session,
            )
            if not write.landed:
                continue
        killed.append(inv)
    session.flush()
    return killed


def _clear_replayed_cases(session: Session, ids: set[str]) -> None:
    """Drop purged cases from the kept comparison results' per-case lists. The
    rows themselves are kept, and their counts stand."""
    if not ids:
        return
    for row in session.query(InvestigationReplay).with_for_update():
        cases = [e for e in row.cases or [] if e.get("case_id") not in ids]
        closes = [e for e in row.false_close or [] if e.get("case_id") not in ids]
        if len(cases) != len(row.cases or []):
            row.cases = cases
        if len(closes) != len(row.false_close or []):
            row.false_close = closes


def purge_all_cases(session: Session, actor: str = "operator") -> PurgeResult:
    """Delete every case the caller may read and its derived records, killing
    live runs first.

    Live Case-bearing Investigations are failed before the delete so a
    finding-run is never left running with ``case_id`` SET NULL. Completed rows
    keep their ``case_id`` until the Case delete; the FK SET NULLs them as
    history. Hunts (``case_id`` already null) are not touched. A restricted case
    the caller may not read is kept, with every record of its own, and counted.
    """
    readable = case_read_clause()
    # Every delete is scoped to these ids, so a case written after this read
    # (restricted or not) is never swept up with them.
    ids = [row[0] for row in session.execute(select(Case.case_id).where(readable))]
    kept = session.query(Case).filter(~readable).count()
    killed = [
        inv.investigation_id
        for inv in kill_live_case_investigations(session, ids, actor)
    ]

    for model in _CASE_OWNED_MODELS:
        session.query(model).filter(model.case_id.in_(ids)).delete(
            synchronize_session=False
        )
    session.execute(case_findings.delete().where(case_findings.c.case_id.in_(ids)))
    for model in (SketchMapping, AIDecisionLog):
        session.query(model).filter(model.case_id.in_(ids)).delete(
            synchronize_session=False
        )
    from core.storage.connection import table_present

    if table_present(session, "case_audit_logs"):
        # The legacy store names a case only as an entity id: wholesale, as
        # before, unless a kept case's rows must stay.
        legacy = session.query(CaseAuditLog)
        if kept:
            legacy = legacy.filter(CaseAuditLog.entity_id.in_(ids))
        legacy.delete(synchronize_session=False)
    session.query(Case).filter(Case.case_id.in_(ids)).delete(synchronize_session=False)
    _clear_replayed_cases(session, set(ids))
    # One entry for the purge, with the count; not one per case.
    case_trail.append_case(
        session,
        case_trail.PURGE,
        None,
        count=len(ids),
        killed_investigations=len(killed),
        kept=kept or None,
    )
    return PurgeResult(cases=len(ids), killed_investigation_ids=killed, kept=kept)
