"""Running a case's investigation again when it failed for a reason that passes.

The agent worker retries a model call for a few seconds (core/llm/gateway_retry.py);
an outage longer than that fails the whole run, and nothing else would run the
case again. The orchestrator asks ``retries_due`` on its tick and launches the
same workflow on the same findings through its ordinary launch path.

Only the orchestrator's own investigations are retried: a run started from the
console was started by a person, who sees it fail. Only a failure that passes is
retried: a refused call or a bad spec fails the same way every time. The agent
types a failed model call in ``workflow_runs.stop_cause`` (STOP_CAUSES in
services/agent/contracts/events.ts), and that cause decides alone; a failure
outside the model call has none, and its message is read instead for a passing
cause (a provider 5xx, a timeout, a dropped connection).

A run the gateway refused because the key's budget was spent
(``gateway_budget_refused``) ends budget_exhausted and is stored completed. It
is retried too, but only once the key's live quota has room again (the budget
reset or was raised): ``budget_room`` reads it once per tick. A hunt that
stopped at its own operator-set ceiling is also budget_exhausted but carries no
such cause, and is never retried. ``budget_warning`` turns the same quota into
the bell's live warning and the Overview's "investigations are waiting" state.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from core.time import utcnow

logger = logging.getLogger(__name__)

RETRY_ACTIVITY = "run_retried"

# How far back a failure is still worth retrying: a case that failed days ago
# and has sat since is an analyst's to re-run, not a surprise launch.
RETRY_WINDOW = timedelta(hours=24)

# A case nobody is working: closed, or parked until someone returns to it.
IDLE_CASE_STATUSES = ("closed", "parked")

_PASSING_CODES = r"(?:408|429|500|502|503|504|529)"
# A status code counts only where it reads as one ("HTTP 503", "Error code: 529",
# "502 Bad Gateway"), not as any number in the text ("limit of 500 results").
TRANSIENT = re.compile(
    rf"\b(?:HTTP\S*|status|code|error)[\s:=]*{_PASSING_CODES}\b"
    rf"|\b{_PASSING_CODES}\s+(?:Request Timeout|Too Many Requests"
    r"|Internal Server Error|Bad Gateway|Service Unavailable|Gateway Timeout)"
    r"|timed? ?out|timeout|overloaded|rate.?limit"
    r"|(?:service|temporarily) unavailable"
    r"|ECONNRESET|ECONNREFUSED|ETIMEDOUT|socket hang up|fetch failed"
    r"|failed to execute HTTP request|connection (reset|refused|error|closed)",
    re.IGNORECASE,
)


# Typed causes that pass. provider_auth_refused, output_truncated,
# content_filtered, nothing_left_to_hunt and unknown do not, whatever their
# message says. gateway_budget_refused passes only when the key has room again
# (budget_room).
PASSING_STOP_CAUSES = frozenset({"rate_limited", "model_unavailable"})
BUDGET_REFUSED = "gateway_budget_refused"

# A budget at or above this share of its limit is near spent, for the warning.
NEAR_AT = 0.9
BUDGETS_LINK = "/settings?section=ai-config&tab=budgets"


def transient(reason: Optional[str]) -> bool:
    """True when a run's failure message names a cause that passes."""
    return reason is not None and TRANSIENT.search(reason) is not None


def passes(stop_cause: Optional[str], reason: Optional[str]) -> bool:
    """True when a failed run failed for a cause that passes: its typed
    stop_cause when it has one, else its message."""
    if stop_cause:
        return stop_cause in PASSING_STOP_CAUSES
    return transient(reason)


def retries_due(
    session, after: timedelta, attempts: int, budget_room: bool = False
) -> List[Dict[str, Any]]:
    """Cases whose newest run is a failed orchestrator investigation, failed for
    a passing reason between ``RETRY_WINDOW`` and ``after`` ago, with no run
    live and no more than ``attempts`` failures in a row. A run the gateway
    refused for budget counts as failed, and is due only with ``budget_room``.
    Each: case_id, the failed run and its investigation, workflow, findings
    and priority."""
    from sqlalchemy import or_, select

    from core.storage.models import Case, Investigation, WorkflowRun
    from core.workflows.run_status import LIVE_RUN_STATUSES

    if attempts <= 0:
        return []
    now = utcnow()
    case_of = WorkflowRun.trigger_context["case_id"].astext
    failed = session.execute(
        select(WorkflowRun)
        .where(
            or_(
                WorkflowRun.status == "failed",
                WorkflowRun.stop_cause == BUDGET_REFUSED,
            ),
            WorkflowRun.deleted_at.is_(None),
            WorkflowRun.triggered_by == "orchestrator",
            case_of.isnot(None),
            WorkflowRun.trigger_context["investigation_id"].astext.isnot(None),
            WorkflowRun.finished_at.isnot(None),
            WorkflowRun.finished_at <= now - after,
            WorkflowRun.finished_at >= now - RETRY_WINDOW,
        )
        .order_by(WorkflowRun.started_at.desc())
    ).scalars()
    due: List[Dict[str, Any]] = []
    seen = set()
    for run in failed:
        case_id = run.trigger_context["case_id"]
        if case_id in seen:
            continue
        seen.add(case_id)
        if run.stop_cause == BUDGET_REFUSED:
            if not budget_room:
                continue
        elif run.status != "failed" or not passes(
            run.stop_cause, run.error or run.reason
        ):
            continue
        case = session.get(Case, case_id)
        if case is None or case.status in IDLE_CASE_STATUSES:
            continue
        runs = session.execute(
            select(WorkflowRun.status, WorkflowRun.started_at, WorkflowRun.stop_cause)
            .where(case_of == case_id, WorkflowRun.deleted_at.is_(None))
            .order_by(WorkflowRun.started_at.desc())
        ).all()
        # Anything live, or anything newer than this failure, means the case has
        # moved on without it.
        if any(status in LIVE_RUN_STATUSES for status, _, _ in runs):
            continue
        if runs and runs[0][1] > run.started_at:
            continue
        if (
            _failures_in_a_row([(status, cause) for status, _, cause in runs])
            > attempts
        ):
            continue
        # An investigation opened since, with or without a run, is the case
        # already being worked again.
        if session.execute(
            select(Investigation.investigation_id)
            .where(
                Investigation.case_id == case_id,
                Investigation.created_at > run.finished_at,
            )
            .limit(1)
        ).first():
            continue
        investigation = session.get(
            Investigation, run.trigger_context["investigation_id"]
        )
        if (
            investigation is None
            or investigation.trigger_type not in ("finding", "storm", "case_review")
            or not investigation.trigger_ids
        ):
            continue
        due.append(
            {
                "case_id": case_id,
                "run_id": run.run_id,
                "investigation_id": investigation.investigation_id,
                "workflow_id": investigation.workflow_id,
                "trigger_type": investigation.trigger_type,
                "finding_ids": list(investigation.trigger_ids),
                "priority": investigation.priority,
                "reason": run.error or run.reason,
                "stop_cause": run.stop_cause,
            }
        )
    return due


def _failures_in_a_row(runs: List[tuple]) -> int:
    """How many of a case's latest runs (status, stop_cause) failed or were
    refused for budget, newest first, before one that did not. A retry that
    fails too adds one, so this counts the retries."""
    count = 0
    for status, cause in runs:
        if status != "failed" and cause != BUDGET_REFUSED:
            break
        count += 1
    return count


def note_retry(session, item: Dict[str, Any]) -> None:
    """Record on the case that its investigation was run again, and why.

    Added under the case's lock, with its trail entry. Nothing retries the
    note, so it waits for a busy case."""
    from core.agents.builtins import ORCHESTRATOR_ACTOR
    from core.cases.agent_closure import activity_actor
    from core.storage.service import append_to_case, in_database

    entry = {
        "timestamp": utcnow().isoformat() + "Z",
        "activity_type": RETRY_ACTIVITY,
        "description": (
            "The investigation was refused because the model budget was "
            "spent and was run again after it had room"
            if item.get("stop_cause") == BUDGET_REFUSED
            else "The investigation failed for a passing reason"
            + (f" ({item['stop_cause']})" if item.get("stop_cause") else "")
            + f" and was run again: {str(item.get('reason') or '')[:200]}"
        ),
        "details": {
            "failed_run_id": item["run_id"],
            "failed_investigation_id": item["investigation_id"],
            "stop_cause": item.get("stop_cause"),
        },
        **activity_actor(ORCHESTRATOR_ACTOR, session),
    }
    append_to_case(
        in_database(session), item["case_id"], {"activities": entry}, wait=True
    )


# The Overview and the bell poll; one quota read serves them for this long.
_QUOTA_TTL = 30.0
_quota_cache: Dict[str, tuple] = {}


def _live_quota() -> tuple[bool, Optional[dict]]:
    """(enforced, quota): the configured key's live quota, None when unreadable."""
    import time

    from core.llm.bifrost.costs import get_vk_quota
    from core.llm.cost.budget import ENFORCED, enforcement_status

    reason, vk = enforcement_status()
    if reason != ENFORCED or not vk:
        return False, None
    cached = _quota_cache.get(vk)
    if cached and time.monotonic() - cached[0] < _QUOTA_TTL:
        return True, cached[1]
    quota = get_vk_quota(vk)
    _quota_cache.clear()
    _quota_cache[vk] = (time.monotonic(), quota)
    return True, quota


def budget_room() -> bool:
    """True when a budget-refused run could get through now: no key is
    enforced, or every budget on the key is below its limit. An unreadable
    quota is no room."""
    from core.reporting.capped_recheck import _remainder

    enforced, quota = _live_quota()
    if not enforced:
        return True
    if quota is None:
        return False
    remainder = _remainder(quota)
    return remainder is None or remainder > 0


_LONG_PERIODS = {
    "hourly": "1h",
    "daily": "1d",
    "weekly": "1w",
    "monthly": "1mo",
    "yearly": "1y",
}
_PERIOD = re.compile(r"^(\d+)(mo|M|y|w|d|h|m|s)$")
_SECONDS = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}


def _reset_at(budget: dict) -> Optional[datetime]:
    """last_reset + reset_duration, naive UTC; None when either is unknown."""
    from core.reporting.capped_recheck import _parse_time

    last = _parse_time(budget.get("last_reset"))
    period = str(budget.get("reset_duration") or "")
    found = _PERIOD.match(_LONG_PERIODS.get(period, period))
    if last is None or found is None:
        return None
    n, unit = int(found.group(1)), found.group(2)
    last = last.replace(tzinfo=None)
    if unit in _SECONDS:
        return last + timedelta(seconds=n * _SECONDS[unit])
    months = last.month - 1 + n * (12 if unit == "y" else 1)
    year, month = last.year + months // 12, months % 12 + 1
    for day in range(last.day, 0, -1):  # 31 Jan + 1mo is the month's last day
        try:
            return last.replace(year=year, month=month, day=day)
        except ValueError:
            continue
    return None


def budget_warning(session) -> Optional[Dict[str, Any]]:
    """The key's budget state when it is near (any budget at NEAR_AT of its
    limit) or spent (any at or over it): state, reset_at (ISO, when known),
    waiting (orchestrator cases a budget refusal holds back, by the same
    selection as retries_due) and message. None when no key is enforced, the
    quota can't be read, or every budget has room to spare."""
    from core.config import get_settings

    enforced, quota = _live_quota()
    if not enforced or not quota or not isinstance(quota.get("budgets"), list):
        return None
    usage = []
    for budget in quota["budgets"]:
        if not isinstance(budget, dict):
            continue
        limit, used = budget.get("max_limit"), budget.get("current_usage")
        if any(
            isinstance(v, bool) or not isinstance(v, (int, float))
            for v in (limit, used)
        ):
            continue
        if limit > 0:
            usage.append((used / limit, budget))
    spent = [b for share, b in usage if share >= 1]
    near = [(share, b) for share, b in usage if share >= NEAR_AT]
    if not near:
        return None
    if spent:
        # Every spent budget has to reset before a call gets through.
        resets = [_reset_at(b) for b in spent]
        reset = None if None in resets else max(resets)
    else:
        reset = _reset_at(max(near, key=lambda item: item[0])[1])
    when = reset.strftime("%Y-%m-%d %H:%M UTC") if reset else None
    if spent:
        waiting = sum(
            1
            for item in retries_due(
                session, timedelta(0), get_settings().case_run_retries, budget_room=True
            )
            if item["stop_cause"] == BUDGET_REFUSED
        )
        message = (
            f"The model budget is spent until {when}"
            if when
            else "The model budget is spent until it resets or is raised"
        ) + (
            f". {waiting} investigation{'s are' if waiting != 1 else ' is'} waiting"
            " and will run again once it has room."
            if waiting
            else ". New investigations are refused until then."
        )
    else:
        waiting = 0
        share = max(share for share, _ in near)
        message = f"The model budget is {int(share * 100)}% used" + (
            f"; it resets {when}." if when else "."
        )
    return {
        "state": "spent" if spent else "near",
        "reset_at": reset.isoformat() + "Z" if reset else None,
        "waiting": waiting,
        "message": message,
    }


def warning(user) -> List[Dict[str, str]]:
    """The bell's condition, for a holder of ``platform.write``."""
    from core.auth.permissions import missing_permission
    from core.storage.unit_of_work import unit_of_work

    if missing_permission(user.user_id, "platform.write") is not None:
        return []
    with unit_of_work() as session:
        found = budget_warning(session)
    return [{"message": found["message"], "link": BUDGETS_LINK}] if found else []


def register() -> None:
    from core.platform import notices

    notices.CONDITIONS.append(warning)


__all__ = [
    "RETRY_ACTIVITY",
    "budget_room",
    "budget_warning",
    "note_retry",
    "passes",
    "register",
    "retries_due",
    "transient",
]
