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


def case_for_reader(case: Optional[dict], reads: bool) -> Optional[dict]:
    """A copy of ``case`` with reports withheld unless ``reads``, and another
    case's disagreement only named to a caller who may open it (#7513)."""
    from core.cases.open_disagreements import for_caller

    case = for_caller(None, case)
    if reads or not case:
        return case
    return {**case, "activities": withhold_reports(case.get("activities"))}


def case_for_caller(case: Optional[dict]) -> Optional[dict]:
    """``case_for_reader`` for the bound caller (agent and MCP tool calls); a
    run on the case reads what every reader of it may (#7513)."""
    from core.cases.open_disagreements import for_run

    return case_for_reader(for_run(case), run_content_refusal() is None)
