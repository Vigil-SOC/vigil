"""The case queue's ``closed_by`` filter, read from the one closer-kind function.

``core.storage`` may not import ``core.cases``, so the clauses are built here and
handed to ``CaseRepository``. Their channel sets come from ``closure.kind_channels``,
so SQL never holds a second channel-to-kind mapping (#7056).
"""

from __future__ import annotations

from typing import Literal, get_args

from sqlalchemy import and_, exists, or_, select
from sqlalchemy.sql.elements import ColumnElement

from core.cases.closure import (
    AGENT_KINDS,
    CHANNEL_AGENT,
    CLOSER_KINDS,
    KIND_RUN,
    KIND_UNRECORDED,
    kind_channels,
)
from core.storage.models import Case, CaseClosureInfo

# ``agent`` and ``draw`` are filters, not kinds; every kind is a value too. ``draw`` is
# the figures' "sampled, not checked yet" list (``core.cases.figure_lists``), not a clause.
ClosedBy = Literal[
    "agent",
    "person",
    "jira",
    "draw",
    "run",
    "chat",
    "api_token",
    "mcp",
    "local",
    "unrecorded",
]
CLOSED_BY_VALUES = get_args(ClosedBy)
assert set(CLOSER_KINDS) <= set(CLOSED_BY_VALUES)


def closure_is(*kinds: str) -> ColumnElement:
    """A closure row (``CaseClosureInfo`` columns) whose closer kind is one of ``kinds``."""
    clauses = []
    if channels := [c for k in kinds for c in kind_channels(k) if c != CHANNEL_AGENT]:
        clauses.append(CaseClosureInfo.close_channel.in_(channels))
    # The agent channel splits on whether a run is on the row.
    on_agent = CaseClosureInfo.close_channel == CHANNEL_AGENT
    if KIND_RUN in kinds:
        clauses.append(and_(on_agent, CaseClosureInfo.closed_by_run_id.isnot(None)))
    if KIND_UNRECORDED in kinds:
        clauses.append(and_(on_agent, CaseClosureInfo.closed_by_run_id.is_(None)))
    return or_(*clauses)


def _closed(*where: ColumnElement) -> ColumnElement:
    return exists(
        select(CaseClosureInfo.case_id).where(
            CaseClosureInfo.case_id == Case.case_id, *where
        )
    )


def closed_by_clause(closed_by: str) -> ColumnElement:
    """The cases the ``closed_by`` value keeps.

    A kind's own value keeps that kind. ``agent`` keeps what ``closed_by_agent_alone``
    would have counted before kinds: a run's close, an agent-channel close that names
    no run, and a case with no closure row; chat, token, outside-MCP, Jira and local
    closes are not in it. ``unrecorded`` also keeps a closed case with no closure row, as
    ``closer_kind`` reads it.
    """
    if closed_by == "agent":
        return ~_closed(~closure_is(*AGENT_KINDS))
    assert closed_by != "draw", "draw is the not_checked_yet figure's list"
    if closed_by == KIND_UNRECORDED:
        # ``closer_kind`` reads a closed case with no closure row as unrecorded too,
        # so Overview's count of them opens them here (#7154).
        return or_(
            _closed(closure_is(closed_by)),
            and_(Case.status == "closed", ~_closed()),
        )
    return _closed(closure_is(closed_by))
