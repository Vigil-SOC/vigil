from __future__ import annotations

import logging
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

MAX_TRACKED_JOBS = 20

DETERMINATE_FORMATS = frozenset({"parquet", "json"})  # row count known upfront

# Pre-install alerts and closed tickets, written to episodic memory (#3965).
HISTORY = "history"

# Connected sources whose closed records carry a disposition RAW_LABELS maps
# (#3981); each source's import id is fixed, so a re-run re-derives it.
CONNECTED_HISTORY_SOURCES = {
    "microsoft_defender": "Microsoft Defender",
    "azure_sentinel": "Azure Sentinel",
}

RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"

_PROGRESS_KEYS = tuple(
    f"{kind}_{outcome}"
    for kind in ("findings", "cases")
    for outcome in ("imported", "skipped", "errors")
)
# A history import counts rows as it reads them; the write is one transaction.
_HISTORY_ROWS = ("alerts_total", "tickets_total", "rows_unreadable")


class IngestionJobConflict(RuntimeError):
    def __init__(self, active: "IngestionJob"):
        super().__init__(f"Ingestion job {active.job_id} is already running")
        self.active = active


class IngestionJob:
    def __init__(
        self,
        filename: str,
        fmt: str,
        data_type: str,
        actor: str = "",
        source_system: str = "",
    ):
        self.job_id = f"ing-{uuid.uuid4().hex[:12]}"
        self.filename = filename
        self.format = fmt
        self.data_type = data_type
        self.actor = actor
        self.source_system = source_system
        self.status = RUNNING
        self.created_at = datetime.now(timezone.utc)
        self.finished_at: Optional[datetime] = None
        self.message = ""
        self.error: Optional[str] = None
        self._stats: Dict[str, int] = {}
        # A history import's lock connection (imported_history.take_import_lock),
        # held until the job ends.
        self.history_lock: Any = None

    def track(self, stats: Dict[str, int]) -> None:
        """Adopt the service's stats dict as this job's live progress source."""
        self._stats = stats

    def finish(self, message: str) -> None:
        self.status = SUCCEEDED
        self.message = message
        self.finished_at = datetime.now(timezone.utc)

    def fail(self, error: str) -> None:
        self.status = FAILED
        self.error = error
        self.message = error
        self.finished_at = datetime.now(timezone.utc)

    def snapshot(self) -> Dict[str, Any]:
        """Readable while the job runs; counts are ints written by one thread."""
        stats = dict(self._stats)
        processed = sum(stats.get(key, 0) for key in _PROGRESS_KEYS + _HISTORY_ROWS)
        total = (
            stats.get("findings_total", 0)
            + stats.get("cases_total", 0)
            + sum(stats.get(key, 0) for key in _HISTORY_ROWS)
        )
        return {
            "job_id": self.job_id,
            "filename": self.filename,
            "format": self.format,
            "data_type": self.data_type,
            "status": self.status,
            "determinate": self.format in DETERMINATE_FORMATS,
            "processed": processed,
            "total": total,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "message": self.message,
            "error": self.error,
            "stats": stats,
        }


class IngestionJobRegistry:
    """Bounded, in-memory job store admitting one running ingest at a time."""

    def __init__(self, max_tracked: int = MAX_TRACKED_JOBS):
        self._lock = threading.Lock()
        self._jobs: Dict[str, IngestionJob] = {}
        self._max_tracked = max_tracked

    def start(self, job: IngestionJob) -> None:
        """Admit a job, or raise IngestionJobConflict if one is still running."""
        with self._lock:
            active = self._active_locked()
            if active is not None:
                raise IngestionJobConflict(active)
            self._jobs[job.job_id] = job
            self._prune_locked()

    def active(self) -> Optional[IngestionJob]:
        with self._lock:
            return self._active_locked()

    def get(self, job_id: str) -> Optional[IngestionJob]:
        with self._lock:
            return self._jobs.get(job_id)

    def recent(self) -> List[IngestionJob]:
        """Tracked jobs, newest first."""
        with self._lock:
            return list(reversed(self._jobs.values()))

    def _active_locked(self) -> Optional[IngestionJob]:
        for job in reversed(self._jobs.values()):
            if job.status == RUNNING:
                return job
        return None

    def _prune_locked(self) -> None:
        while len(self._jobs) > self._max_tracked:
            oldest = next(iter(self._jobs))
            if self._jobs[oldest].status == RUNNING:
                break
            del self._jobs[oldest]


_registry = IngestionJobRegistry()


def get_job_registry() -> IngestionJobRegistry:
    return _registry


def summarize_stats(
    stats: Dict[str, int],
    first_error: Optional[str] = None,
    unmapped: Optional[Dict[str, int]] = None,
    dropped_columns: Optional[Dict[str, int]] = None,
) -> tuple:
    """Reduce ingestion stats to a (success, human message) pair.

    ``first_error`` is the reason the first row failed; it follows the counts.
    ``unmapped`` is a history import's unmapped disposition values.
    ``dropped_columns`` is its alert columns whose values were not stored.
    """
    if "verdicts_written" in stats or "alerts_total" in stats:
        return _summarize_history(
            stats, first_error, unmapped or {}, dropped_columns or {}
        )
    imported = stats.get("findings_imported", 0) + stats.get("cases_imported", 0)
    skipped = stats.get("findings_skipped", 0) + stats.get("cases_skipped", 0)
    errors = stats.get("findings_errors", 0) + stats.get("cases_errors", 0)
    success = errors == 0 and (imported > 0 or skipped > 0)

    messages = []
    if stats.get("findings_imported", 0) > 0:
        messages.append(f"Imported {stats['findings_imported']} findings")
    if stats.get("findings_skipped", 0) > 0:
        messages.append(f"Skipped {stats['findings_skipped']} duplicate findings")
    if stats.get("cases_imported", 0) > 0:
        messages.append(f"Imported {stats['cases_imported']} cases")
    if stats.get("cases_skipped", 0) > 0:
        messages.append(f"Skipped {stats['cases_skipped']} duplicate cases")
    if stats.get("findings_errors", 0) > 0:
        messages.append(f"{stats['findings_errors']} finding errors")
    if stats.get("cases_errors", 0) > 0:
        messages.append(f"{stats['cases_errors']} case errors")
    if errors and first_error:
        messages.append(f"First error: {first_error}")

    return success, ". ".join(messages) if messages else "No data imported"


def _summarize_history(
    stats: Dict[str, int],
    first_error: Optional[str],
    unmapped: Dict[str, int],
    dropped_columns: Dict[str, int],
) -> tuple:
    """A history import: what memory got, and what was left out and why."""
    from core.memory.imported_history import describe_dropped, describe_unmapped

    if "verdicts_written" not in stats:
        return False, first_error or "Nothing was written to memory"
    verdicts = stats.get("verdicts_written", 0)
    sightings = stats.get("sightings_written", 0)
    messages = [
        f"Wrote {verdicts} verdicts and {sightings} sightings to memory",
        f"Kept {stats.get('tickets_kept', 0)} closed tickets in the import's record",
    ]
    for kind in ("tickets", "alerts"):
        dropped = {
            key[len(f"{kind}_dropped_") :].replace("_", " "): n
            for key, n in stats.items()
            if key.startswith(f"{kind}_dropped_") and n
        }
        if dropped:
            reasons = ", ".join(f"{n} {why}" for why, n in sorted(dropped.items()))
            messages.append(f"Left out {kind}: {reasons}")
    if stats.get("rows_unreadable"):
        messages.append(f"{stats['rows_unreadable']} unreadable rows")
    if unmapped_line := describe_unmapped(unmapped):
        messages.append(unmapped_line)
    if dropped_line := describe_dropped(dropped_columns):
        messages.append(dropped_line)
    if first_error:
        messages.append(first_error)
    success = first_error is None
    return success, ". ".join(messages)


def _connected_service(source: str):
    if source == "microsoft_defender":
        from core.integrations.microsoft_defender.ingestion import (
            MicrosoftDefenderIngestion,
        )

        return MicrosoftDefenderIngestion()
    from core.integrations.azure_sentinel.ingestion import AzureSentinelIngestion

    return AzureSentinelIngestion()


def run_connected_history_job(job: IngestionJob, days: int) -> None:
    """Read a connected source's closed records into one import on a worker
    thread. Never raises: any failure, a missing Azure SDK included, fails the job."""
    import asyncio

    from core.ingestion.ingestion_service import IngestionService
    from core.memory.imported_history import start_run, write_import
    from core.storage.unit_of_work import unit_of_work

    investigation_id = f"{job.source_system}:connected"
    started = False
    try:
        service = IngestionService()
        service.reset_stats()
        service.stats.update(alerts_total=0, tickets_total=0, rows_unreadable=0)
        job.track(service.stats)
        start_run(investigation_id, pull_days=days)
        started = True
        rows = asyncio.run(
            _connected_service(job.source_system).fetch_closed_history(days)
        )
        service.stats["tickets_total"] = len(rows)
        with unit_of_work() as session:
            result = write_import(
                session,
                investigation_id=investigation_id,
                alerts=[],
                tickets=rows,
                actor=job.actor,
                stats=service.stats,
                pull_days=days,
            )
        success, message = summarize_stats(
            service.stats,
            service.first_error,
            result["unmapped"],
            result["dropped_columns"],
        )
        job.finish(message) if success else job.fail(message)
    except Exception as e:
        logger.error(f"Ingestion job {job.job_id} failed: {e}", exc_info=True)
        job.fail(f"Import failed: {e}")
        if started:
            _fail_run(investigation_id, job.message)
    finally:
        _release(job)


def _fail_run(investigation_id: str, message: str) -> None:
    from core.memory.imported_history import fail_run

    try:
        fail_run(investigation_id, message)
    except Exception:  # noqa: BLE001 - the row then reads "didn't complete"
        logger.warning(
            "Could not mark import %s failed", investigation_id, exc_info=True
        )


def _release(job: IngestionJob) -> None:
    """Drop the history import lock, if this job holds it."""
    from core.memory.imported_history import release_import_lock

    if job.history_lock is not None:
        release_import_lock(job.history_lock)
        job.history_lock = None


def run_job(job: IngestionJob, source_path: Path) -> None:
    """Ingest source_path on a worker thread, then delete it. Never raises."""
    from core.ingestion.ingestion_service import IngestionService
    from core.ingestion.triage_signal import signal_new_findings

    try:
        service = IngestionService()
        job.track(service.stats)
        if job.data_type == HISTORY:
            # Memory only: no findings are stored, so there is nothing to triage.
            stats = service.ingest_history_file(
                source_path, job.format, job.source_system, job.actor
            )
        else:
            stats = service._ingest_file_by_format(
                source_path,
                job.format,
                # CSV only: a parquet file's label (loglm/flow) marks its schema.
                data_source=(
                    (job.source_system.strip() or None) if job.format == "csv" else None
                ),
                data_type=job.data_type,
            )
            signal_new_findings(service.stored_ids)
        success, message = summarize_stats(
            stats or {},
            service.first_error,
            getattr(service, "unmapped", None),
            getattr(service, "dropped_columns", None),
        )
        if success:
            job.finish(message)
        else:
            job.fail(message)
    except Exception as e:
        logger.error(f"Ingestion job {job.job_id} failed: {e}", exc_info=True)
        job.fail(f"Ingestion failed: {e}")
    finally:
        try:
            _release(job)
        finally:
            source_path.unlink(missing_ok=True)
