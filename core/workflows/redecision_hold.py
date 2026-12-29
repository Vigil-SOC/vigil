"""The mark on a re-decision run, and the close time it stores; and the moment a
run's memory reads are frozen at (``memory_as_of``), which a look of a hunt shares.

Nothing here imports the starter. The run listing, recall, and the search
ceiling all read this module, and the starter imports them back.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

from sqlalchemy import select

from core.storage.models.workflow import WorkflowRun
from core.storage.unit_of_work import unit_of_work

MARK = "re_decision"
WORKFLOW_ID = "re-decision"
NOT_STARTED_HERE = "this workflow is not started here"

# A look of a hunt (#7611) names its group's first run on its trigger_context.
LOOKS_OF = "looks_of"

_MISSING = object()
_CLOSES: Dict[str, Optional[datetime]] = {}
# Only a found freeze is kept: a plain hunt can become look 1 later, so "not a
# look" is read again each time rather than remembered.
_LOOK_STARTS: Dict[str, datetime] = {}


def as_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def marked(trigger_context: Optional[Mapping[str, Any]]) -> bool:
    """True when this run is a re-decision. A live run's context is not."""
    return trigger_context is not None and trigger_context.get(MARK) is True


def _parse_close(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return as_utc(value)
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return as_utc(datetime.fromisoformat(value.strip().replace("Z", "+00:00")))
    except ValueError:
        return None


def redecision_close(run_id: Optional[str]) -> Optional[datetime]:
    """The close time on a marked run, else None. Live runs pass through."""
    if not run_id:
        return None
    cached = _CLOSES.get(run_id, _MISSING)
    if cached is not _MISSING:
        return cached  # type: ignore[return-value]
    close = _read_close(run_id)
    if len(_CLOSES) > 256:
        _CLOSES.clear()
    _CLOSES[run_id] = close
    return close


def remember_close(run_id: str, close: datetime) -> None:
    """The starter records the close it just wrote, so the next read skips the row."""
    if len(_CLOSES) > 256:
        _CLOSES.clear()
    _CLOSES[run_id] = close


def _read_close(run_id: str) -> Optional[datetime]:
    with unit_of_work() as session:
        context = session.scalar(
            select(WorkflowRun.trigger_context).where(WorkflowRun.run_id == run_id)
        )
    if not isinstance(context, dict) or not marked(context):
        return None
    return _parse_close(context.get("closed_at"))


def memory_as_of(run_id: Optional[str]) -> Optional[datetime]:
    """The moment this run's memory reads are frozen at, else None.

    A re-decision's close; for a look (``looks_of`` on its context), its group's
    first look's start, so no look recalls what a sibling concluded. Memory reads
    only: the search ceiling stays ``redecision_close``, as looks search live.
    """
    close = redecision_close(run_id)
    if close is not None or not run_id:
        return close
    if run_id in _LOOK_STARTS:
        return _LOOK_STARTS[run_id]
    start = _read_look_start(run_id)
    if start is not None:
        if len(_LOOK_STARTS) > 256:
            _LOOK_STARTS.clear()
        _LOOK_STARTS[run_id] = start
    return start


def _read_look_start(run_id: str) -> Optional[datetime]:
    with unit_of_work() as session:
        context = session.scalar(
            select(WorkflowRun.trigger_context).where(WorkflowRun.run_id == run_id)
        )
        first = context.get(LOOKS_OF) if isinstance(context, dict) else None
        if not isinstance(first, str) or not first:
            return None
        started = session.scalar(
            select(WorkflowRun.started_at).where(WorkflowRun.run_id == first)
        )
    return as_utc(started) if started is not None else None
