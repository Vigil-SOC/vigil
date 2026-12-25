"""Restricted cases where the loaders don't reach (#4358).

The rule is ``core.auth.permissions.may_read_case``; this only asks it of one
case row, for the paths that read a case's children by id (MCP tools), tell the
chat brief why it was left out, and find a run's own case: the one it started
on, or the one merges moved it to (#7105).
"""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, NamedTuple, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.auth.permissions import may_read_case
from core.auth.tool_principal import current_claims
from core.storage import case_merges as merges
from core.storage.models import Case, WorkflowRun
from core.storage.unit_of_work import unit_of_work

READ = "read"
WITHHELD = "withheld"
MISSING = "missing"


def case_access(case_id: str) -> str:
    """READ, WITHHELD (restricted and the caller is not a reader) or MISSING."""
    from core.storage.database_data_service import get_database_data_service

    # Demo mode holds no restricted cases, and its cases are not rows.
    if not get_database_data_service().is_using_database():
        return READ
    with unit_of_work() as session:
        case = session.get(Case, case_id)
        if case is None:
            return MISSING
        return READ if may_read_case(case) else WITHHELD


def readable(case_id: str) -> bool:
    """Whether the caller may read this case. Absent and refused are one answer."""
    return case_access(case_id) == READ


class RunHome(NamedTuple):
    """Where a run is now by #7076's merge rule: ``home``, reached at ``arrived``,
    and each merge it followed there (case it left, when it got there, when it left)."""

    origin: str
    home: str
    hops: List[merges.Hop]
    arrived: datetime

    @property
    def moved_from(self) -> List[str]:
        return [hop[0] for hop in self.hops]

    def on_at(self, case_id: str, when: datetime) -> bool:
        """Whether the run was on this case at ``when``."""
        stays = [*self.hops, (self.home, self.arrived, None)]
        return any(
            case == case_id and since < when and (left is None or when < left)
            for case, since, left in stays
        )


def _home(edges: merges.Edges, origin: str, started: Optional[datetime]) -> RunHome:
    start = merges.naive(started) or datetime.min
    hops, home = merges.follow(edges, origin, start)
    return RunHome(origin, home, hops, hops[-1][2] if hops else start)


def run_home(session: Session, run_id: Optional[str]) -> Optional[RunHome]:
    """The case a run belongs to now, None for one with no case (a chat turn has
    no run row). The run's own ``trigger_context`` keeps the case it started on."""
    if not run_id:
        return None
    row = session.execute(
        select(
            WorkflowRun.trigger_context["case_id"].astext, WorkflowRun.started_at
        ).where(WorkflowRun.run_id == run_id)
    ).first()
    if row is None or not row[0]:
        return None
    return _home(merges.edges(session), row[0], row[1])


def run_case_id(session: Session, run_id: Optional[str]) -> Optional[str]:
    """The case a run belongs to now: the one it started on, or the case a merge
    moved it to."""
    found = run_home(session, run_id)
    return found.home if found else None


def live_run_homes(session: Session) -> Dict[str, RunHome]:
    """``{run_id: RunHome}`` for every live run started on a case."""
    from core.workflows.run_status import LIVE_RUN_STATUSES

    origin = WorkflowRun.trigger_context["case_id"].astext
    rows = session.execute(
        select(WorkflowRun.run_id, origin, WorkflowRun.started_at).where(
            WorkflowRun.status.in_(LIVE_RUN_STATUSES), origin.isnot(None)
        )
    ).all()
    if not rows:
        return {}
    edges = merges.edges(session)
    return {str(r[0]): _home(edges, r[1], r[2]) for r in rows}


def lost_reader() -> Optional[str]:
    """Why a run acting for a person may go no further: its own case is now
    restricted and that person is not a reader. None otherwise. Asked of the run's
    own case only, so it says nothing about a case the run never held."""
    claims = current_claims()
    if claims is None or not claims.person_id or not claims.run_id:
        return None
    with unit_of_work() as session:
        case_id = run_case_id(session, claims.run_id)
        case = session.get(Case, case_id) if case_id else None
        if case is None or may_read_case(case):
            return None
    who = claims.username or claims.person_id
    return (
        f"case {case_id} is restricted and {who} is no longer one of its readers; "
        "the run waits until a reader adds them back"
    )
