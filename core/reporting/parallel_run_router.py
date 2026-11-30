"""Parallel Run: read under ``platform.read``, controls under ``platform.write``.

A refusal is a 400 with its reason, never a 500.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from core.auth.permissions import missing_permission, require_permission
from core.deps import provide_process_health
from core.integrations.readiness import evaluate
from core.platform.process_health import ProcessHealth
from core.reporting import parallel_run as runs
from core.routing import Auth, RouterMeta
from core.storage.models import User

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/parallel-run",
    tags=["parallel-run"],
    auth=Auth.REQUIRED,
)


class ParallelRun(BaseModel):
    run_id: str
    # open | grace | waiting_for_tickets | frozen, worked out on every read
    state: str
    started_at: str
    planned_end: str
    cutoff: str
    length_days: int
    sources: List[str]
    started_by: str
    frozen_at: Optional[str] = None
    freeze_reason: Optional[str] = None


class Length(BaseModel):
    min: int
    max: int
    default: int
    rule: str


class StartGate(BaseModel):
    allowed: bool
    # Why a start is refused, or null when allowed.
    reason: Optional[str] = None


class ParallelRunStatus(BaseModel):
    # The run that is open, in grace or waiting for its tickets.
    run: Optional[ParallelRun] = None
    # The newest run of any state.
    latest: Optional[ParallelRun] = None
    length: Length
    # Only for a caller who may start one.
    start: Optional[StartGate] = None


class StartBody(BaseModel):
    length_days: int = runs.DEFAULT_DAYS


class ExtendBody(BaseModel):
    length_days: int


def _refuse(exc: runs.Rejected) -> HTTPException:
    return HTTPException(status_code=exc.status, detail=exc.detail)


async def _gate(processes: ProcessHealth) -> StartGate:
    """Whether a run can start now: live triage, then one at a time."""
    state = await evaluate(processes)
    reason = runs.start_refusal(state)
    if reason is None:
        current = await asyncio.to_thread(runs.unfrozen)
        if current is not None:
            reason = runs.blocked(current).detail
    return StartGate(allowed=reason is None, reason=reason)


@router.get("", response_model=ParallelRunStatus)
async def parallel_run_status(
    user: User = Depends(require_permission("platform.read")),
    processes: ProcessHealth = Depends(provide_process_health),
) -> Dict[str, Any]:
    """The unfrozen run and the newest one, with the length bounds and, to a writer, whether a start is allowed."""
    can_write = (
        await asyncio.to_thread(missing_permission, user.user_id, "platform.write")
        is None
    )
    return {
        "run": await asyncio.to_thread(runs.unfrozen),
        "latest": await asyncio.to_thread(runs.latest),
        "length": {
            "min": runs.MIN_DAYS,
            "max": runs.MAX_DAYS,
            "default": runs.DEFAULT_DAYS,
            "rule": runs.LENGTH_RULE,
        },
        "start": await _gate(processes) if can_write else None,
    }


@router.post("", response_model=ParallelRun)
async def start_parallel_run(
    body: StartBody,
    user: User = Depends(require_permission("platform.write")),
    processes: ProcessHealth = Depends(provide_process_health),
) -> Dict[str, Any]:
    """Start a run. The same comparison of the team's current decisions with Vigil's, for 1 to 60 days."""
    try:
        runs.check_length(body.length_days)
        state = await evaluate(processes)
        reason = runs.start_refusal(state)
        if reason is not None:
            raise runs.Rejected(reason)
        try:
            sources = await asyncio.to_thread(runs.alert_sources)
        except Exception:  # noqa: BLE001
            raise runs.Rejected(
                "Not available: no live triage. Reason: Could not read integration health."
            ) from None
        return await asyncio.to_thread(
            runs.start, body.length_days, sources, str(user.user_id), user.principal_id
        )
    except runs.Rejected as exc:
        raise _refuse(exc) from None


@router.post("/{run_id}/end", response_model=ParallelRun)
def end_parallel_run(
    run_id: str, user: User = Depends(require_permission("platform.write"))
) -> Dict[str, Any]:
    """End an open run now."""
    try:
        return runs.end_early(run_id, str(user.user_id))
    except runs.Rejected as exc:
        raise _refuse(exc) from None


@router.post("/{run_id}/extend", response_model=ParallelRun)
def extend_parallel_run(
    run_id: str,
    body: ExtendBody,
    user: User = Depends(require_permission("platform.write")),
) -> Dict[str, Any]:
    """Set a longer total length, 1 to 60 days from the start, before the cut-off."""
    try:
        return runs.extend(run_id, body.length_days, str(user.user_id))
    except runs.Rejected as exc:
        raise _refuse(exc) from None


@router.post("/{run_id}/freeze", response_model=ParallelRun)
def freeze_parallel_run(
    run_id: str, user: User = Depends(require_permission("platform.write"))
) -> Dict[str, Any]:
    """Freeze without the analysts' tickets, once the run is past its cut-off."""
    try:
        return runs.freeze_without_tickets(run_id, str(user.user_id))
    except runs.Rejected as exc:
        raise _refuse(exc) from None
