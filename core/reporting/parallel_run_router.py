"""Parallel Run: read under ``platform.read``, controls under ``platform.write``.
The analysts' ticket upload, its delete and the pull's Retry are ``findings.write``, as every import is.

A refusal is a 400 with its reason, never a 500.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from core.auth.permissions import missing_permission, require_permission
from core.deps import provide_process_health
from core.ingestion.upload_spool import (
    EXTENSION_FORMATS,
    MAX_HISTORY_UPLOAD_BYTES,
    spool_upload,
)
from core.integrations.readiness import evaluate
from core.platform.process_health import ProcessHealth
from core.reporting import parallel_run as runs
from core.reporting import parallel_run_pull as pull
from core.reporting import parallel_run_tickets as tickets
from core.routing import Auth, RouterMeta
from core.storage.models import User

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/parallel-run",
    tags=["parallel-run"],
    auth=Auth.REQUIRED,
)


class PullTry(BaseModel):
    source: str
    tried_at: str
    # Why the pull failed, with no credential in it; null when the last try worked.
    failure: Optional[str] = None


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
    # The sources whose tickets have arrived.
    arrived: List[str]
    # The connected pull's tries, one per pulled source.
    pulls: List[PullTry] = []


class TicketCounts(BaseModel):
    kept: int
    open: int
    # Closed with a verdict, not in bulk.
    closed: int
    closed_in_bulk: int
    closed_no_verdict: int
    # Closed, but a Sentinel incident last modified after the cut-off: its close time is unknown.
    close_unknown: int = 0
    # Rows left out, by reason: outside_window, no_creation_time, duplicate, unreadable.
    set_aside: Dict[str, int]


class TicketsArrived(BaseModel):
    run: ParallelRun
    counts: TicketCounts


class TicketsDeleted(BaseModel):
    removed: int
    run: ParallelRun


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


@router.post("/{run_id}/pull", response_model=ParallelRun)
async def retry_pull(
    run_id: str, user: User = Depends(require_permission("findings.write"))
) -> Dict[str, Any]:
    """Pull the analysts' tickets again from the run's connected sources that have not arrived.

    A pull that fails again is not an error: the run stays waiting and its ``pulls`` say why.
    """
    try:
        return await pull.retry(run_id, str(user.user_id))
    except runs.Rejected as exc:
        raise _refuse(exc) from None


@router.post("/{run_id}/tickets", response_model=TicketsArrived)
async def upload_tickets(
    run_id: str,
    source: str = Form("", max_length=200),
    file: UploadFile = File(...),
    user: User = Depends(require_permission("findings.write")),
) -> Dict[str, Any]:
    """The analysts' tickets for one of the run's sources, once the run is past its cut-off.

    Replaces that source's earlier upload. When the last source has arrived the run
    freezes. Memory and the Day 1 history are not touched; the response is counts only.
    """
    source = source.strip()
    try:
        # Refused before the file is read.
        refusal = runs.upload_refusal(
            await asyncio.to_thread(runs.read, run_id), source
        )
        if refusal:
            raise runs.Rejected(refusal)
        name = file.filename or "upload"
        fmt = EXTENSION_FORMATS.get(Path(name).suffix.lower())
        if fmt is None:
            raise runs.Rejected("Use a .json, .csv, .jsonl or .parquet file.")
        path = await spool_upload(file, f".{fmt}", MAX_HISTORY_UPLOAD_BYTES)
        try:
            try:
                rows = await run_in_threadpool(tickets.read_rows, path, fmt)
            except ValueError as exc:
                raise runs.Rejected(str(exc)) from None
        finally:
            path.unlink(missing_ok=True)
        return await run_in_threadpool(
            runs.record_arrival,
            run_id,
            source,
            str(user.user_id),
            lambda session, run: tickets.store(session, run, source, rows),
        )
    except runs.Rejected as exc:
        raise _refuse(exc) from None


@router.delete("/{run_id}/tickets", response_model=TicketsDeleted)
def delete_tickets(
    run_id: str, user: User = Depends(require_permission("findings.write"))
) -> Dict[str, Any]:
    """Remove the run's ticket rows, and so every ticket's close and text. On an unfrozen
    run the arrivals go too; a frozen run stays frozen and keeps only the arrival counts.
    """
    try:
        return runs.delete_tickets(run_id, str(user.user_id))
    except runs.Rejected as exc:
        raise _refuse(exc) from None
