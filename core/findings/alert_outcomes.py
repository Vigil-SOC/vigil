"""One terminal state per finding that arrived on a UTC day.

The live states partition those arrivals, so their counts sum to the
inflow. ``alert_group`` is the one rule for which group an alert is in; Overview
reads it here and Triage reads it in SQL, so the two pages cannot disagree.
Triage keeps intake words only where they add detail.
"""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Sequence

from sqlalchemy import and_, case, exists, func, literal, select
from sqlalchemy.orm import aliased

from core.auth.permissions import case_read_clause
from core.cases.closure import (
    KIND_API_TOKEN,
    KIND_CHAT,
    KIND_JIRA,
    KIND_LOCAL,
    KIND_MCP,
    KIND_PERSON,
    KIND_RUN,
    KIND_UNRECORDED,
    closer_kind,
)
from core.findings.arrival_counts import Window, is_evidence_finding
from core.ingestion.sample_alerts import PROBE_DATA_SOURCE
from core.response.approval_service import needs_you_case_ids
from core.storage.case_repository import alertless_opened_exists, working_case_ids
from core.storage.connection import get_db_manager
from core.storage.ip_exclusion_repository import exclusion_view_filter
from core.storage.models import (
    Case,
    CaseClosureInfo,
    Finding,
    IntakeTrigger,
    Investigation,
    case_findings,
)

TERMINAL_LABELS = {
    "dismissed": "Dropped",
    "excluded": "Excluded",
    "needs_you": "Needs you",
    "resolved_auto": "Resolved automatically",
    "resolved_person": "Closed by a person",
    "resolved_jira": "Closed from Jira",
    "resolved_other": "Closed by chat, token, other",
    "working": "Still working",
    "case_idle": "On a case, no run going",
    "scoring": "Waiting for triage",
    "waiting": "Not picked up",
}
TTL_EXPIRED_REASONS = ("ttl_expired", "ttl_expired_autoops_off")
# ``resolved_other``'s closer kinds, in the order Overview lists them, each a Cases
# ``closed_by`` value; the words name each kind on the rail pill and the node (#7154).
OTHER_KINDS = {
    KIND_CHAT: "chat",
    KIND_API_TOKEN: "API token",
    KIND_MCP: "outside MCP",
    KIND_LOCAL: "local account",
    KIND_UNRECORDED: "not recorded",
}
OTHER_INFO = (
    "Closed from chat, with an API token, by an outside MCP client, by dev mode's "
    "local account, or on the agent channel with no run recorded. None is one of "
    "Vigil's own runs, so none is under Resolved automatically."
)
# A closed case's state by who closed it (``closure.closer_kind``).
_CLOSED_STATE = {
    KIND_RUN: "resolved_auto",
    KIND_PERSON: "resolved_person",
    KIND_JIRA: "resolved_jira",
}


@dataclass(frozen=True)
class _LinkedCase:
    case_id: str
    status: str
    updated_at: datetime
    close_channel: Optional[str]
    closed_by_run_id: Optional[str] = None

    @property
    def closer(self) -> str:
        return closer_kind(self.close_channel, self.closed_by_run_id)


def alert_group():
    """SQL: which of five groups each ``Finding`` is in, in Overview's order.

    ``dismissed`` (marked as noise), ``on_case`` (a ``case_findings`` row),
    ``excluded`` (names an actively excluded IP, so the daemon skips triage),
    ``scoring`` (a queued intake row), else ``waiting``. A dismissal is the
    finding's own terminal state, ahead of any case; a case wins over an exclusion.
    """
    return case(
        (Finding.noise_marked_at.isnot(None), literal("dismissed")),
        (
            exists().where(case_findings.c.finding_id == Finding.finding_id),
            literal("on_case"),
        ),
        (
            # Only probes are triaged despite exclusions (services/daemon/processor.py),
            # so this stays probe-only, not the practice set.
            and_(
                Finding.data_source.is_distinct_from(PROBE_DATA_SOURCE),
                exclusion_view_filter("only"),
            ),
            literal("excluded"),
        ),
        (
            exists().where(
                IntakeTrigger.finding_id == Finding.finding_id,
                IntakeTrigger.state == "queued",
            ),
            literal("scoring"),
        ),
        else_=literal("waiting"),
    )


def _state(
    group: str,
    linked: Optional[_LinkedCase],
    needs_you_ids: set[str],
    working_ids: set[str],
) -> str:
    """Overview's state: the group, with ``on_case`` split by what the case needs.

    An open case that does not need you is ``working`` when Cases' ``working``
    filter keeps it (its Status is assigned or executing) and ``case_idle``
    otherwise, so each count opens the same cases as its Cases filter.
    """
    if group != "on_case":
        return group
    if linked is None:  # the case went between the two reads
        return "waiting"
    if linked.case_id in needs_you_ids:
        return "needs_you"
    if linked.status == "closed":
        # Only a Vigil run's close is automatic; chat, tokens, outside MCP, the
        # local account and an unrecorded closer are counted apart (#7154).
        return _CLOSED_STATE.get(linked.closer, "resolved_other")
    if linked.case_id in working_ids:
        return "working"
    return "case_idle"


def _cases_for(session, finding_ids: Sequence[str]) -> dict[str, _LinkedCase]:
    if not finding_ids:
        return {}
    rows = (
        session.query(
            case_findings.c.finding_id,
            Case.case_id,
            Case.status,
            Case.updated_at,
            CaseClosureInfo.close_channel,
            CaseClosureInfo.closed_by_run_id,
        )
        .join(Case, Case.case_id == case_findings.c.case_id)
        .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
        .filter(case_findings.c.finding_id.in_(list(finding_ids)))
        .all()
    )
    best: dict[str, _LinkedCase] = {}
    for finding_id, case_id, status, updated_at, channel, run_id in rows:
        candidate = _LinkedCase(case_id, status, updated_at, channel, run_id)
        current = best.get(finding_id)
        if current is None or (updated_at, case_id) > (
            current.updated_at,
            current.case_id,
        ):
            best[finding_id] = candidate
    return best


def stored_finding_states(data, finding_ids: Sequence[str]) -> dict:
    """``finding_states`` for findings ``data`` read, or {} when it reads no database (demo mode)."""
    info = getattr(data, "get_backend_info", None)
    if info is None or not info().get("database_available"):
        return {}
    return finding_states(finding_ids)


# An all-time read can hold every finding; one IN list per this many ids.
_ID_CHUNK = 5000


def finding_states(
    finding_ids: Sequence[str],
    session=None,
    needs_you_ids: Optional[set[str]] = None,
    kinds: Optional[dict[str, str]] = None,
) -> dict[str, tuple[str, Optional[str]]]:
    """``{finding_id: (terminal_state, case_id)}``; the case is the one the state reads.

    ``kinds``, when given, is filled with the closer kind of each finding whose
    state is ``resolved_other``, so a reader can name which one it is.

    Reads in the caller's ``session`` when given one, so a caller holding a
    snapshot gets states that agree with what it already read. That caller
    passes ``needs_you_ids`` too: reading them here opens further sessions,
    and it would hold its connection while waiting for another.
    """
    ids = list(finding_ids)
    if not ids:
        return {}
    if needs_you_ids is None:
        needs_you_ids = needs_you_case_ids()
    cases: dict[str, _LinkedCase] = {}
    groups: dict[str, str] = {}
    scope = (
        nullcontext(session)
        if session is not None
        else get_db_manager().session_scope()
    )
    with scope as session:
        for at in range(0, len(ids), _ID_CHUNK):
            chunk = ids[at : at + _ID_CHUNK]
            cases.update(_cases_for(session, chunk))
            groups.update(
                session.query(Finding.finding_id, alert_group()).filter(
                    Finding.finding_id.in_(chunk)
                )
            )
        open_ids = sorted({c.case_id for c in cases.values() if c.status != "closed"})
        working_ids: set[str] = set()
        for at in range(0, len(open_ids), _ID_CHUNK):
            working_ids |= working_case_ids(
                session, open_ids[at : at + _ID_CHUNK], needs_you_ids
            )
    states = {
        finding_id: (
            # an id with no finding row is in no group
            _state(
                groups.get(finding_id, "waiting"),
                cases.get(finding_id),
                needs_you_ids,
                working_ids,
            ),
            cases[finding_id].case_id if finding_id in cases else None,
        )
        for finding_id in ids
    }
    if kinds is not None:
        kinds.update(
            (finding_id, cases[finding_id].closer)
            for finding_id, (state, _case) in states.items()
            if state == "resolved_other"
        )
    return states


def unreadable_cases(case_ids) -> set[str]:
    """Of these case ids, the restricted cases the reader may not read, in one
    query. A finding linked to one shows "a restricted case": no id, its state
    as computed (#4356)."""
    ids = sorted({case_id for case_id in case_ids if case_id})
    if not ids:
        return set()
    with get_db_manager().session_scope() as session:
        return set(
            session.scalars(
                select(Case.case_id).where(Case.case_id.in_(ids), ~case_read_clause())
            )
        )


def ttl_expired_alerts(finding_ids: Sequence[str]) -> set[str]:
    """Those whose latest intake row ran out of time in the queue.

    A reading inside a group, not a group: the states above stay the partition.
    """
    ids = list(finding_ids)
    newer = aliased(IntakeTrigger)
    expired: set[str] = set()
    with get_db_manager().session_scope() as session:
        for at in range(0, len(ids), _ID_CHUNK):
            rows = session.query(IntakeTrigger.finding_id).filter(
                IntakeTrigger.finding_id.in_(ids[at : at + _ID_CHUNK]),
                IntakeTrigger.state == "expired",
                IntakeTrigger.reason.in_(TTL_EXPIRED_REASONS),
                ~exists().where(
                    newer.finding_id == IntakeTrigger.finding_id,
                    newer.id > IntakeTrigger.id,
                ),
            )
            expired.update(finding_id for (finding_id,) in rows)
    return expired


def terminal_state_counts_today(
    window: Window,
) -> tuple[dict[str, int], list[dict], int]:
    """Outcome counts for the findings created in ``window``, or ever when None.

    Only a finding on a case needs more than its group to know its state, so the
    other groups are counted in SQL and only the on-case findings are read as
    rows. Returns the count per state of the findings not on a case, one row per
    on-case finding (id, source, one state, the case it reads, and the closer kind
    of a ``resolved_other`` one), and how many
    waiting alerts ran out of time in the queue, as ``ttl_expired_alerts`` reads it.
    """
    bounds = [is_evidence_finding()]
    if window is not None:
        start, end = window
        bounds.extend([Finding.created_at >= start, Finding.created_at < end])
    # Grouped through a subquery: the CASE carries bound literals, and Postgres
    # will not match two copies of it between SELECT and GROUP BY.
    grouped = (
        select(
            Finding.finding_id, Finding.data_source, alert_group().label("alert_group")
        )
        .where(*bounds)
        .subquery("grouped")
    )
    newer = aliased(IntakeTrigger)
    ran_out = exists().where(
        IntakeTrigger.finding_id == grouped.c.finding_id,
        IntakeTrigger.state == "expired",
        IntakeTrigger.reason.in_(TTL_EXPIRED_REASONS),
        ~exists().where(
            newer.finding_id == IntakeTrigger.finding_id,
            newer.id > IntakeTrigger.id,
        ),
    )
    needs_you_ids = needs_you_case_ids()
    with get_db_manager().session_scope() as session:
        # One snapshot for every read: a finding put on a case, or taken off
        # one, between them would otherwise be counted in two states.
        session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        counts = dict(
            session.execute(
                select(grouped.c.alert_group, func.count()).group_by(
                    grouped.c.alert_group
                )
            ).all()
        )
        on_case = session.execute(
            select(grouped.c.finding_id, grouped.c.data_source).where(
                grouped.c.alert_group == "on_case"
            )
        ).all()
        expired = (
            session.execute(
                select(func.count())
                .select_from(grouped)
                .where(grouped.c.alert_group == "waiting", ran_out)
            ).scalar_one()
            if counts.get("waiting")
            else 0
        )
        kinds: dict[str, str] = {}
        states = finding_states(
            [finding_id for finding_id, _source in on_case],
            session,
            needs_you_ids,
            kinds,
        )
    counts.pop("on_case", None)
    rows = [
        {
            "finding_id": finding_id,
            "data_source": source,
            "terminal_state": states[finding_id][0],
            "case_id": states[finding_id][1],
            "closer_kind": kinds.get(finding_id),
        }
        for finding_id, source in on_case
    ]
    return counts, rows, expired


# A case no run started: what its ``case.create`` entry's principal says opened it.
_PRINCIPAL_ORIGIN = {
    "person": "opened_by_person",
    "service_account": "opened_by_service_account",
    "agent": "opened_by_agent",
    "system": "opened_by_system",
}
NOT_RECORDED = "not_recorded"


def _created_by(session, case_ids: list[str]) -> dict[str, str]:
    """``{case_id: origin}`` from the principal kind in each case's ``case.create`` entry; absent when none."""
    from core.audit import trail

    if not case_ids or not trail.in_use(session):
        return {}
    origins: dict[str, str] = {}
    for case_id in case_ids:
        for entry in trail.read(
            session, trail.make_query(object_ref=case_id, area="case"), limit=5
        ):
            if entry["payload"].get(trail.ACTION) != "case.create":
                continue
            actor = entry["actor"]
            kind = actor["kind"] if actor else None
            if entry["payload"].get(trail.ACTOR) == trail.SYSTEM:
                kind = "system"
            origins[case_id] = _PRINCIPAL_ORIGIN.get(kind, NOT_RECORDED)
            break
    return origins


def alertless_cases(window: Window) -> list[dict]:
    """Cases the reader may read that hold no alert, opened in ``window`` (ever when None).

    One row per case: its id, the Overview state ``_state`` gives it, and its
    origin: the first run's ``trigger_type``, else the kind of principal that
    created it (``opened_by_person``, ``..._service_account``, ``..._agent``, ``..._system``), else
    ``not_recorded``. A merge source is left out (``alertless_opened_exists``).
    """
    needs_you_ids = needs_you_case_ids()
    with get_db_manager().session_scope() as session:
        found = session.execute(
            select(
                Case.case_id,
                Case.status,
                Case.updated_at,
                CaseClosureInfo.close_channel,
                CaseClosureInfo.closed_by_run_id,
            )
            .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
            .where(case_read_clause(), alertless_opened_exists(window or (None, None)))
        ).all()
        ids = [row.case_id for row in found]
        working_ids: set[str] = set()
        first_trigger: dict[str, str] = {}
        for at in range(0, len(ids), _ID_CHUNK):
            chunk = ids[at : at + _ID_CHUNK]
            working_ids |= working_case_ids(session, chunk, needs_you_ids)
            # The earliest investigation on the case is its first run.
            for case_id, trigger in session.execute(
                select(Investigation.case_id, Investigation.trigger_type)
                .where(Investigation.case_id.in_(chunk))
                .order_by(
                    Investigation.created_at.desc(),
                    Investigation.investigation_id.desc(),
                )
            ):
                first_trigger[case_id] = trigger
        created_by = _created_by(session, [i for i in ids if i not in first_trigger])
    rows = []
    for row in found:
        linked = _LinkedCase(
            row.case_id,
            row.status,
            row.updated_at,
            row.close_channel,
            row.closed_by_run_id,
        )
        state = _state("on_case", linked, needs_you_ids, working_ids)
        rows.append(
            {
                "case_id": row.case_id,
                "terminal_state": state,
                "closer_kind": linked.closer if state == "resolved_other" else None,
                "origin": first_trigger.get(row.case_id)
                or created_by.get(row.case_id, NOT_RECORDED),
            }
        )
    return rows


def alertless_case_exists() -> bool:
    """Whether the reader can read any case that holds no alert and was not merged away, opened ever."""
    with get_db_manager().session_scope() as session:
        return (
            session.execute(
                select(Case.case_id)
                .where(case_read_clause(), alertless_opened_exists((None, None)))
                .limit(1)
            ).first()
            is not None
        )
