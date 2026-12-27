"""The cases behind each figure about agents (#7058).

A figure and the list it opens are the same rows: both come from
``agent_agreement(..., with_cases=True)``, which keeps each row's case beside the
count it adds to. Nothing here decides which rows a figure counts. Who closed is
``closer_kind`` and a side is ``closure_says_real`` / ``says_false``, both read
inside that query.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional, Union, get_args

from sqlalchemy import select, text

from core.auth.permissions import case_read_clause
from core.cases.closure import KIND_RUN, api_category, closer_kind, exact_outcome
from core.reporting.analytics_service import agent_agreement
from core.storage.models import CaseClosureInfo
from core.time import utcnow

Figure = Literal[
    "closed_by_agent_alone",
    "scored",
    "agreed",
    "disagreed",
    "agreed_unchecked",
    "agreed_unknown",
    "draws",
    "answered",
    "not_checked_yet",
    "false_closes",
    "overruled_or_false_closes",
    "unattributed",
    "same_way",
]
FIGURES = get_args(Figure)
# The model value for rows whose run used more than one model or none.
UNKNOWN_MODEL = "(unknown)"
PERIODS = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}
SAME_WAY_DAYS = 7
_EPOCH = datetime(1970, 1, 1)


class FigureError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class FigureList:
    ids: List[str]
    start: datetime
    end: datetime
    workflow_id: Optional[str]
    model: Optional[str]


def _instant(value: datetime) -> datetime:
    """A datetime as naive UTC."""
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def bounds(
    period: Optional[str],
    since: Union[date, datetime, None],
    until: Union[date, datetime, None],
    now: datetime,
) -> Optional[tuple[datetime, datetime]]:
    """The window as naive UTC, the agreement query's own clock: a named period back
    from now, or two bounds. A date opens at its day's start (``until``: ends at its
    day's end); a datetime is that exact instant. None when none is given.
    """
    if since is not None or until is not None:
        if isinstance(since, datetime):
            start = _instant(since)
        else:
            start = datetime(since.year, since.month, since.day) if since else _EPOCH
        if isinstance(until, datetime):
            end = _instant(until)
        elif until:
            end = datetime(until.year, until.month, until.day) + timedelta(
                days=1, microseconds=-1
            )
        else:
            end = now
        return start, end
    return (now - PERIODS[period], now) if period else None


def _ids_of(scopes: List[Dict[str, list]], keys: tuple[str, ...]) -> List[str]:
    """Each key's cases across the scopes, in order, each case once."""
    seen: Dict[str, None] = {}
    for key in keys:
        for scope in scopes:
            seen.update(dict.fromkeys(scope.get(key) or ()))
    return list(seen)


def _scopes(
    result: Dict[str, Any], workflow: Optional[str], model: Optional[str]
) -> List[Dict[str, list]]:
    """The ``case_ids`` of the overall tally, one workflow's, or one model's (across
    workflows, or within one); UNKNOWN_MODEL is the rows under no single model."""
    if not workflow and not model:
        return [result["overall"].get("case_ids") or {}]
    scopes = []
    for entry in result["by_workflow"]:
        if workflow and entry["workflow_id"] != workflow:
            continue
        if not model:
            scopes.append(entry.get("case_ids") or {})
        elif model == UNKNOWN_MODEL:
            scopes.append(entry.get("unknown_model") or {})
        else:
            scopes.extend(
                m.get("case_ids") or {}
                for m in entry["by_model"]
                if m["model"] == model
            )
    return scopes


def _anchor(session, like: str) -> tuple[datetime, str, Optional[str]]:
    """The close ``like`` names: when it was made, and its workflow and model (None
    for the rows under no single model)."""
    closed_at = session.execute(
        select(CaseClosureInfo.closed_at).where(CaseClosureInfo.case_id == like)
    ).scalar()
    if closed_at is not None:
        found = agent_agreement(
            session, closed_at, closed_at, readable=case_read_clause(), with_cases=True
        )
        for entry in found["by_workflow"]:
            if like not in (entry["case_ids"].get("closed_by_agent_alone") or ()):
                continue
            for m in entry["by_model"]:
                if like in (
                    (m.get("case_ids") or {}).get("closed_by_agent_alone") or ()
                ):
                    return closed_at, entry["workflow_id"], m["model"]
            return closed_at, entry["workflow_id"], UNKNOWN_MODEL
    raise FigureError(
        422,
        "That case is not a close by an agent that this list can read, so there is no "
        "workflow and model to match it against.",
    )


def figure_list(
    session,
    figure: str,
    *,
    workflow: Optional[str],
    model: Optional[str],
    like: Optional[str],
    window: Optional[tuple[datetime, datetime]],
) -> FigureList:
    """The cases ``figure`` counted in ``window`` (all time when None), for the
    caller: closures of cases they may not read are not in it, as in the figure."""
    start, end = window or (_EPOCH, utcnow())
    key = {"false_closes": "false_closed"}.get(figure, figure)
    # What a lowering counts (#7451): both kinds, each case once.
    keys = (
        ("disagreed", "false_closed")
        if figure == "overruled_or_false_closes"
        else (key,)
    )
    if figure == "unattributed":
        model = UNKNOWN_MODEL  # the rows under no single model, once per case
    if figure == "same_way":
        if not like:
            raise FigureError(
                422, "What else went the same way needs the close to match."
            )
        closed_at, workflow, model = _anchor(session, like)
        if window is None:
            span = timedelta(days=SAME_WAY_DAYS)
            start, end = closed_at - span, closed_at + span
    result = agent_agreement(
        session, start, end, readable=case_read_clause(), with_cases=True
    )
    scopes = _scopes(result, workflow, model)
    if figure == "same_way":
        # Closes no person has checked come first; the close asked about is not its own match.
        ids = [
            i for i in _ids_of(scopes, ("same_way", "same_way_checked")) if i != like
        ]
    else:
        ids = _ids_of(scopes, keys)
    return FigureList(ids, start, end, workflow, model)


def close_details(session, case_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    """Each case's standing close: when, as what, and what permitted it. The authority
    is read from the ``case.close`` entry; "not recorded" when none is stored."""
    from core.cases.disagreements import authority

    if not case_ids:
        return {}
    has_trail = session.execute(text("SELECT to_regclass('audit_trail')")).scalar()
    out: Dict[str, Dict[str, Any]] = {
        row.case_id: {
            "closed_at": row.closed_at,
            "closure_category": api_category(row.closure_category),
            "outcome": exact_outcome(row.closure_category),
            "permitted_by": "not recorded",
            # What else went the same way starts from a Vigil run's close.
            "closed_by_run": closer_kind(row.close_channel, row.closed_by_run_id)
            == KIND_RUN,
        }
        for row in session.execute(
            select(
                CaseClosureInfo.case_id,
                CaseClosureInfo.closed_at,
                CaseClosureInfo.closure_category,
                CaseClosureInfo.close_channel,
                CaseClosureInfo.closed_by_run_id,
            ).where(CaseClosureInfo.case_id.in_(case_ids))
        )
    }
    trail = (
        session.execute(
            text(
                "SELECT DISTINCT ON (payload->>'case_id') payload->>'case_id', payload"
                " FROM audit_trail WHERE payload->>'case_id' = ANY(:ids)"
                " AND payload->>'action' = 'case.close'"
                " ORDER BY payload->>'case_id', seq DESC"
            ),
            {"ids": case_ids},
        )
        if has_trail
        else ()
    )
    for case_id, payload in trail:
        if case_id in out:
            out[case_id]["permitted_by"] = authority(payload)
    return out
