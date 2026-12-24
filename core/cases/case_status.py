from __future__ import annotations

from enum import Enum
from typing import Literal, Optional, get_args

from sqlalchemy.orm import Session

from core.cases.closure import ClosureCategory

CaseStatus = Literal["new", "open", "investigating", "closed"]
CASE_STATUSES: tuple[str, ...] = get_args(CaseStatus)
CLOSED = "closed"


class StatusChange(str, Enum):
    CLOSE = "close"
    REOPEN = "reopen"


def status_change(
    previous: Optional[str], new: Optional[CaseStatus]
) -> Optional[StatusChange]:
    """The close or reopen setting ``new`` over ``previous`` makes, if any."""
    if new is None or (previous == CLOSED) == (new == CLOSED):
        return None
    return StatusChange.CLOSE if new == CLOSED else StatusChange.REOPEN


def record_status_change(
    session: Session,
    case_id: str,
    change: StatusChange,
    *,
    closed_by: str,
    by_model: bool = False,
    take_ownership: bool = True,
    reason: Optional[str] = None,
    status: Optional[str] = None,
) -> None:
    """Record a status edit's close with no category stated, or its reopen.

    ``by_model`` is a close that passed the autonomy check (#4819).
    ``take_ownership`` is false when the same save named an owner (#4983).
    ``reason`` goes on the close's or reopen's trail entry, beside the hash;
    ``status`` is what a reopen set."""
    from core.cases.case_workflow_service import CaseWorkflowService

    workflow = CaseWorkflowService()
    if change is StatusChange.CLOSE:
        workflow.close_case(
            session,
            case_id,
            closure_category=ClosureCategory.UNSPECIFIED,
            closed_by=closed_by,
            by_model=by_model,
            take_ownership=take_ownership,
            reason=reason,
        )
    else:
        workflow.reopen_case(session, case_id, status=status or "open", reason=reason)
