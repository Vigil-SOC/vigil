"""A run's report on a case is run content (``RUN_CONTENT_READ``).

A case reader without it gets the case with each report's text withheld. The
activity stays where it was, with its type, time and actor: the list keeps its
length and order, so the Record's journal join still lands on the right row.
"""

from collections.abc import Mapping
from typing import Any, Optional

from core.auth.permissions import (
    RUN_CONTENT_READ,
    missing_permission,
    run_content_refusal,
)

REPORT_ACTIVITIES = frozenset({"agent_run_report"})
REPORT_WITHHELD = (
    f"Run report withheld: reading it needs {' and '.join(RUN_CONTENT_READ)}."
)


def reads_run_content(user_id: str, session: Any = None) -> bool:
    """Whether ``user_id`` holds every one of ``RUN_CONTENT_READ``."""
    return all(
        missing_permission(user_id, p, session) is None for p in RUN_CONTENT_READ
    )


def withhold_reports(activities: Any) -> list:
    """``activities`` with each report's description replaced, in place."""
    return [
        (
            {**a, "description": REPORT_WITHHELD}
            if isinstance(a, Mapping) and a.get("activity_type") in REPORT_ACTIVITIES
            else a
        )
        for a in activities or []
    ]


def case_for_reader(
    case: Optional[dict],
    reads: bool,
    session: Any = None,
    *,
    target_case_id: Optional[str] = None,
) -> Optional[dict]:
    """A copy of ``case`` with reports withheld unless ``reads`` and hidden
    cross-case disagreements redacted (#7513)."""
    if not case:
        return case
    from core.cases.open_disagreements import (
        has_disagreements,
        redact_disagreement_activities,
    )

    activities = case.get("activities")
    changed = False
    if not reads:
        activities = withhold_reports(activities)
        changed = True
    if has_disagreements(activities):
        activities = redact_disagreement_activities(
            session, activities, target_case_id=target_case_id
        )
        changed = True
    return {**case, "activities": activities} if changed else case


def case_for_caller(case: Optional[dict]) -> Optional[dict]:
    """``case_for_reader`` for the bound caller (agent and MCP tool calls)."""
    from core.auth.tool_principal import current_claims
    from core.memory.recall import _run_case

    claims = current_claims()
    is_run = claims is not None and bool(claims.run_id)
    own_case = _run_case(claims) if is_run else None
    target_case_id = own_case or (case.get("case_id") if is_run and case else None)
    return case_for_reader(
        case, run_content_refusal() is None, target_case_id=target_case_id
    )
