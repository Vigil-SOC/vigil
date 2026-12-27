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
    authority: Optional[dict] = None,
    no_longer_holds: bool = False,
    answers: Optional[str] = None,
    closed_over: Optional[list] = None,
    answers_containment: bool = False,
) -> None:
    """Record a status edit's close with no category stated, or its reopen.

    ``by_model`` is a close that passed the autonomy check (#4819).
    ``take_ownership`` is false when the same save named an owner (#4983).
    ``reason`` goes beside the hash on the close's or the reopen's entry.
    ``no_longer_holds`` is a person's reopen withdrawing their conclusion (#7004).
    ``answers`` names the challenge a person's close answers (#7006).
    ``closed_over`` is the open work the close went over (#7151).
    ``answers_containment`` marks a reopen made to answer a containment item."""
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
            moved=True,
            reason=reason,
            authority=authority,
            answers=answers,
            closed_over=closed_over,
        )
    else:
        workflow.reopen_case(
            session,
            case_id,
            reason,
            no_longer_holds=no_longer_holds,
            reopened_by=closed_by,
            answers_containment=answers_containment,
        )


def record_created_closed(session: Session, case_id: str, *, closed_by: str) -> None:
    """The close entry of a case created or imported already closed (#7003).

    Closed with no category, so its Record line says it closed with no
    conclusion; the owner the case was created with stays."""
    from core.cases.case_workflow_service import CaseWorkflowService
    from core.storage.service import OPEN

    CaseWorkflowService().close_case(
        session,
        case_id,
        closure_category=ClosureCategory.UNSPECIFIED,
        closed_by=closed_by,
        take_ownership=False,
        no_conclusion=True,
        # Part of opening it, so not sealed against itself (#6967).
        write=OPEN,
    )
