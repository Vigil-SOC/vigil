"""Use case check: the latest record, the status line, and a start.

Read under ``platform.read``; starting a check takes ``platform.write``. The
start returns at once; the check runs in the background and the status line
says when its record is written or why it ended without one.
"""

from __future__ import annotations

from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from core.auth.permissions import require_permission
from core.reporting.use_case_check import NO_CHECK, read_record, start, status
from core.routing import Auth, RouterMeta
from core.storage.models import User

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/use-case-check",
    tags=["use-case-check"],
    auth=Auth.REQUIRED,
)

ScenarioOutcome = Literal["passed", "failed", "stopped", "not_configured"]


class UseCaseCheckStatus(BaseModel):
    running_since: Optional[str] = None
    incomplete_since: Optional[str] = None
    # Why the latest check ended with no record: the harness's failure, or stale.
    incomplete_reason: Optional[str] = None
    latest_id: Optional[str] = None
    latest_at: Optional[str] = None


class UseCaseExpectation(BaseModel):
    mark: Literal["must", "report"]
    kind: str
    tool: Optional[str] = None
    # disposition's "in"; renamed since "in" is a Python keyword.
    in_: Optional[List[str]] = Field(default=None, alias="in")
    with_: Optional[List[str]] = Field(default=None, alias="with")
    held: bool
    saw: str
    # The previous check's held for the same expectation; None when it had none.
    was_held: Optional[bool] = None

    model_config = {"populate_by_name": True}


class UseCaseHarnessCheck(BaseModel):
    check: str
    held: bool
    detail: str


class UseCaseChange(BaseModel):
    kind: Literal["new", "unchanged", "changed"]
    prior_outcome: Optional[ScenarioOutcome] = None


class UseCaseScenario(BaseModel):
    scenario: str
    use_case: str
    outcome: ScenarioOutcome
    reason: Optional[str] = None
    expectations: List[UseCaseExpectation] = Field(default_factory=list)
    elapsed_ms: Optional[int] = None
    cost_usd: Optional[float] = None
    calls: int = 0
    unpriced: bool = False
    # Checks over what the harness showed the model; absent on a record from before they existed.
    harness: List[UseCaseHarnessCheck] = Field(default_factory=list)
    # Since the previous check, worked out on read. None when there is none.
    change: Optional[UseCaseChange] = None


class UseCaseNotRun(BaseModel):
    scenario: Optional[str] = None
    use_case: Optional[str] = None


class UseCaseCompared(BaseModel):
    id: str
    recorded_at: str
    provider_type: Optional[str] = None
    model: Optional[str] = None


class UseCaseCheck(BaseModel):
    id: str
    run_id: str
    recorded_at: str
    started_at: str
    trigger: Literal["use_case_check"]
    actor_id: Optional[str] = None
    actor_name: Optional[str] = None
    vigil_version: str
    provider_type: Optional[str] = None
    model: Optional[str] = None
    # The investigation assignment's effort the check ran at; None for the model's own.
    effort: Optional[str] = None
    scenarios: List[UseCaseScenario]
    # Scenarios the previous check ran that this one did not.
    not_run: List[UseCaseNotRun] = Field(default_factory=list)
    compared: Optional[UseCaseCompared] = None


class UseCaseCheckStarted(BaseModel):
    run_id: str
    provider_type: str
    model: str
    effort: Optional[str] = None
    status: UseCaseCheckStatus


def presented(record_id: Optional[str]) -> Optional[dict]:
    """The record as GET /api/use-case-check returns it, or None. /mcp reads it here too."""
    body = read_record(record_id)
    return (
        None
        if body is None
        else UseCaseCheck.model_validate(body).model_dump(mode="json", by_alias=True)
    )


@router.get("/status", response_model=UseCaseCheckStatus)
def use_case_check_status(
    _user: User = Depends(require_permission("platform.read")),
) -> UseCaseCheckStatus:
    """Whether a check is running, ended with no record (and why), and the latest."""
    return UseCaseCheckStatus.model_validate(status())


@router.get("", response_model=UseCaseCheck)
def use_case_check(
    record: Optional[str] = Query(None),
    _user: User = Depends(require_permission("platform.read")),
) -> UseCaseCheck:
    """The latest use case check, or the one named by ``record``."""
    body = read_record(record)
    if body is None:
        raise HTTPException(status_code=404, detail=NO_CHECK)
    return UseCaseCheck.model_validate(body)


@router.post("", response_model=UseCaseCheckStarted, status_code=202)
async def start_use_case_check(
    user: User = Depends(require_permission("platform.write")),
) -> UseCaseCheckStarted:
    """Start a check on the install's investigation model. 503 with no model, 409 while one runs."""
    return UseCaseCheckStarted.model_validate(await start(user.principal_id))
