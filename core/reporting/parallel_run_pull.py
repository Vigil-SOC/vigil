"""Parallel Run: pull the analysts' tickets from Defender and Sentinel (#5468).

After the cut-off, each source of the run that is the base Defender or Sentinel
integration is read once for exactly the run's window, whatever each alert's state,
and stored through ``record_arrival`` like a file. An instance (``microsoft-defender-eu``)
is never pulled: its tickets arrive by upload, or the run freezes without them.
A failed pull is kept per (run, source) with its reason, and stays until a Retry or
the freeze. Nothing here touches ``history_*`` or memory.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy import text

from core.integrations.health import polled_federation_id
from core.reporting import parallel_run as runs
from core.reporting import parallel_run_tickets as tickets
from core.storage.models import ParallelRun, ParallelRunPull
from core.storage.source_health import FEDERATION_INTEGRATION
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

# Advisory lock key: one replica claims a (run, source) pull. Distinct from the sweep's.
LOCK = 5468
_VENDOR = {
    "microsoft_defender": "Microsoft Defender",
    "azure_sentinel": "Azure Sentinel",
}
_REASON_MAX = 300
UNFINISHED = "The pull did not finish."
# The readiness sweep's interval: an UNFINISHED row younger than this is still in flight.
SWEEP_SECONDS = 3600


def pullable(source: str) -> Optional[str]:
    """The federation source name for a run source that is the base Defender or
    Sentinel integration, or None. An instance of either is not pulled."""
    fed = polled_federation_id(source)
    return fed if fed in _VENDOR and FEDERATION_INTEGRATION.get(fed) == source else None


def pullable_sources(sources: List[str]) -> List[str]:
    return [s for s in sources if pullable(s)]


def reason_of(fed: str, exc: BaseException) -> str:
    """Why a pull failed, in words that hold no credential, URL or response body."""
    vendor = _VENDOR[fed]
    status = getattr(exc, "status_code", None)
    if isinstance(exc, httpx.HTTPStatusError):  # before HTTPError, its parent
        status = exc.response.status_code
    elif isinstance(exc, httpx.TimeoutException):
        return f"{vendor} did not answer in time."
    elif isinstance(exc, httpx.HTTPError):
        return f"{vendor} could not be reached."
    if status:
        return (
            f"{vendor} answered HTTP {status}. Check its credentials and permissions."
        )
    if type(exc).__name__ == "ClientAuthenticationError":
        return f"{vendor} refused the sign-in. Check its credentials."
    if isinstance(exc, RuntimeError):
        # The adapters' own fixed sentences (not configured, SDK missing).
        return str(exc)[:_REASON_MAX]
    return f"{vendor} could not be read ({type(exc).__name__})."


def _mark(session, run_id: str, source: str, failure: Optional[str]) -> None:
    row = session.get(ParallelRunPull, (run_id, source))
    if row is None:
        session.add(
            ParallelRunPull(
                run_id=run_id, source=source, tried_at=utcnow(), failure=failure
            )
        )
    else:
        row.tried_at, row.failure = utcnow(), failure


def _note_failure(run_id: str, source: str, failure: str) -> None:
    with unit_of_work() as session:
        _mark(session, run_id, source, failure)


def _service(fed: str):
    from core.ingestion.ingestion_jobs import _connected_service

    return _connected_service(fed)


async def attempt(run_id: str, source: str, user_id: str) -> Optional[str]:
    """Pull one source's tickets for a run. Returns the failure reason, or None when
    they arrived. Raises ``Rejected`` when the run cannot take them now."""
    view = await asyncio.to_thread(runs.read, run_id)
    refusal = runs.upload_refusal(view, source)
    fed = pullable(source)
    if refusal is None and fed is None:
        refusal = f"'{source}' is not pulled; its tickets arrive by upload."
    if refusal or fed is None or view is None:
        raise runs.Rejected(refusal or "No such Parallel Run.")
    start = runs.naive_utc(_when(view["started_at"]))
    end = runs.naive_utc(_when(view["planned_end"]))
    try:
        rows = await _service(fed).fetch_window_history(start, end)
    except Exception as exc:  # noqa: BLE001 - kept as the run's failed pull
        logger.warning("Parallel Run pull of %s failed: %s", source, type(exc).__name__)
        reason = reason_of(fed, exc)
        await asyncio.to_thread(_note_failure, run_id, source, reason)
        return reason

    def store(session, run: ParallelRun) -> Dict[str, Any]:
        _mark(session, run.run_id, source, None)
        return tickets.store(session, run, source, rows)

    try:
        await asyncio.to_thread(runs.record_arrival, run_id, source, user_id, store)
    except runs.Rejected:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.exception("Parallel Run tickets of %s were not stored", source)
        reason = (
            f"The tickets were read but could not be stored ({type(exc).__name__})."
        )
        await asyncio.to_thread(_note_failure, run_id, source, reason)
        return reason
    return None


def _when(iso: str) -> datetime:
    return datetime.fromisoformat(iso.rstrip("Z"))


def claim() -> List[tuple[str, str]]:
    """The (run, source) pairs due their one pull, marked tried so no replica repeats
    them: the unfrozen run past its cut-off, each pullable source not arrived and never tried.
    """
    now = utcnow()
    out: List[tuple[str, str]] = []
    with unit_of_work() as session:
        session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": LOCK})
        for row in session.query(ParallelRun).filter(ParallelRun.frozen_at.is_(None)):
            if runs.state_of(row, now) != runs.WAITING:
                continue
            done = {a.source for a in row.arrivals} | {
                p.source
                for p in session.query(ParallelRunPull).filter(
                    ParallelRunPull.run_id == row.run_id
                )
            }
            for source in pullable_sources(list(row.sources or [])):
                if source not in done:
                    # Reads as failed until the pull arrives, so a crash leaves a Retry.
                    _mark(session, row.run_id, source, UNFINISHED)
                    out.append((row.run_id, source))
    return out


async def sweep() -> None:
    """The readiness sweep's step: the one pull each due (run, source) is owed."""
    for run_id, source in await asyncio.to_thread(claim):
        try:
            await attempt(run_id, source, "system")
        except runs.Rejected:
            pass  # the run froze, or was ended, meanwhile
        except Exception:  # noqa: BLE001 - the next source still gets its try
            logger.exception("Parallel Run pull of %s did not run", source)


async def retry(run_id: str, user_id: str) -> Dict[str, Any]:
    """Pull again every pullable source of a waiting run whose tickets have not arrived."""
    view = await asyncio.to_thread(runs.read, run_id)
    if view is None:
        raise runs.Rejected("No such Parallel Run.", 404)
    due = [s for s in pullable_sources(view["sources"]) if s not in view["arrived"]]
    if not due:
        raise runs.Rejected("There is nothing left to pull for this Parallel Run.")
    for source in due:
        await attempt(run_id, source, user_id)
    return await asyncio.to_thread(runs.read, run_id)
