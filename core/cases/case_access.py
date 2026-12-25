"""Restricted cases where the loaders don't reach (#4358).

The rule is ``core.auth.permissions.may_read_case``; this only asks it of one
case row, for the paths that read a case's children by id (MCP tools), tell the
chat brief why it was left out, and find a run's own case.
"""

from __future__ import annotations

from datetime import datetime
from typing import List, NamedTuple, Optional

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


class RunCase(NamedTuple):
    """Where a run stands after merges (#7105): the case it was started on, the
    merges that moved it (``case_merges.follow``) and the case it works now."""

    origin: str
    hops: List[merges.Hop]
    current: str

    @property
    def moved_from(self) -> List[str]:
        return [hop[0] for hop in self.hops]


def run_case(session: Session, run_id: Optional[str]) -> Optional[RunCase]:
    """The run's case by the merge rule; None for a chat turn or a caseless run."""
    if not run_id:
        return None
    row = session.execute(
        select(
            WorkflowRun.trigger_context["case_id"].astext, WorkflowRun.started_at
        ).where(WorkflowRun.run_id == run_id)
    ).first()
    if row is None or not row[0]:
        return None
    hops, home = merges.follow(
        merges.edges(session), row[0], merges.naive(row[1]) or datetime.min
    )
    return RunCase(row[0], hops, home)


def run_case_id(session: Session, run_id: Optional[str]) -> Optional[str]:
    """The case a run works now: the one it was started on, or the case a merge
    moved it to (#7105). A chat turn has no run row."""
    found = run_case(session, run_id)
    return found.current if found else None


def lost_reader() -> Optional[str]:
    """Why a run acting for a person may go no further: its own case (the one a
    merge moved it to, if any) is now restricted and that person is not a reader.
    None otherwise. Asked of that case only, so it says nothing about a case the
    run never held."""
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
