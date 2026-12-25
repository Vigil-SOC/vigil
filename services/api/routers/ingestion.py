"""
Data Ingestion API endpoints.

Handles uploading and ingesting findings/cases from various file formats:
- JSON files
- CSV files
- JSONL (JSON Lines) files
- Parquet files
- S3 objects (by key or prefix)
"""

import asyncio
import logging
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Literal, Optional

from botocore.exceptions import ClientError
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from core.auth.current_user import get_current_user
from core.auth.permissions import deny_unless, permission_gate
from core.config import is_demo_mode
from core.ingestion.ingestion_jobs import (
    CONNECTED_HISTORY_SOURCES,
    HISTORY,
    IngestionJob,
    IngestionJobConflict,
    get_job_registry,
    run_connected_history_job,
    run_job,
    summarize_stats,
)
from core.ingestion.ingestion_service import IngestionService
from core.ingestion.sample_alerts import (
    SAMPLE_DATA_SOURCE,
    SAMPLE_KINDS,
    SampleKind,
    build_sample_alerts,
    sample_count,
    sample_ids,
)
from core.ingestion.triage_signal import signal_new_findings
from core.ingestion.upload_spool import (
    EXTENSION_FORMATS,
    MAX_HISTORY_UPLOAD_BYTES,
    MAX_UPLOAD_SIZE_BYTES,
    spool_upload,
)
from core.memory.imported_history import release_import_lock, take_import_lock
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.storage.s3_service import S3_LIST_ERRORS, describe_s3_error

logger = logging.getLogger(__name__)

router = APIRouter()
router.dependencies.append(permission_gate("findings.read"))

ROUTER_META = RouterMeta(
    prefix="/api/ingest",
    tags=["ingestion"],
    auth=Auth.REQUIRED,
)

# Importing findings is findings.write. Upload, string, and single-file
# routes ask for cases.write only when the payload can create cases.
_FINDINGS_WRITE = [permission_gate("findings.write")]

_running_tasks: set = set()  # asyncio only weak-refs tasks; unheld ones get GC'd


def _can_create_cases(data_type: str, fmt: Optional[str]) -> bool:
    """JSON ingestion imports a ``cases`` array whatever ``data_type`` says.
    A history import writes episodic memory only."""
    return data_type == "case" or (fmt == "json" and data_type != HISTORY)


def _require_cases_write(user: User) -> None:
    deny_unless(str(user.user_id), "cases.write")


class IngestionStats(BaseModel):
    """Ingestion statistics response."""

    findings_total: int
    findings_imported: int
    findings_skipped: int
    findings_errors: int
    cases_total: int
    cases_imported: int
    cases_skipped: int
    cases_errors: int
    success: bool
    message: str


class IngestionJobStatus(BaseModel):
    """Snapshot of a background ingestion job."""

    job_id: str
    filename: str
    format: str
    data_type: str
    status: str
    determinate: bool
    processed: int
    total: int
    created_at: datetime
    finished_at: Optional[datetime]
    message: str
    error: Optional[str]
    stats: Dict[str, int]


async def _admit(job: IngestionJob) -> None:
    """Admit a job, or 409. A history import first takes the import lock, which
    every API process shares; the job releases it when it ends."""
    if job.data_type == HISTORY:
        # Inline, not in a thread: a cancelled await would strand the lock.
        job.history_lock = take_import_lock()
        if job.history_lock is None:
            raise HTTPException(
                status_code=409,
                detail="A history import is already running. Wait for it to finish.",
            )
    try:
        get_job_registry().start(job)
    except IngestionJobConflict as conflict:
        if job.history_lock is not None:
            release_import_lock(job.history_lock)
            job.history_lock = None
        raise HTTPException(
            status_code=409,
            detail=f"Already ingesting '{conflict.active.filename}'. Wait for it to finish.",
        )


@router.post(
    "/upload",
    response_model=IngestionJobStatus,
    status_code=202,
    dependencies=_FINDINGS_WRITE,
)
async def upload_and_ingest_file(
    file: UploadFile = File(...),
    data_type: str = Form("finding"),
    format: Optional[str] = Form(None),
    source_system: str = Form("", max_length=64),
    current_user: User = Depends(get_current_user),
):
    """Accept a file and ingest it as a background job; poll /ingest/jobs/{id}.

    ``history`` takes alerts and closed tickets (a JSON object may carry both
    arrays) into episodic memory as one import named ``<source_system>:<hash>``;
    it creates no findings or Cases."""
    if data_type not in ["finding", "case", HISTORY]:
        raise HTTPException(
            status_code=400,
            detail="data_type must be 'finding', 'case' or 'history'",
        )

    filename = file.filename or "upload"
    if not format:
        format = EXTENSION_FORMATS.get(Path(filename).suffix.lower())
        if format is None:
            raise HTTPException(
                status_code=400,
                detail="Unable to detect file format. Please specify format parameter or use .json, .csv, .jsonl, or .parquet extension",
            )

    if format not in ["json", "csv", "jsonl", "parquet"]:
        raise HTTPException(
            status_code=400,
            detail="format must be 'json', 'csv', 'jsonl', or 'parquet'",
        )

    if _can_create_cases(data_type, format):
        _require_cases_write(current_user)

    temp_path = await spool_upload(
        file,
        f".{format}",
        MAX_HISTORY_UPLOAD_BYTES if data_type == HISTORY else MAX_UPLOAD_SIZE_BYTES,
    )

    job = IngestionJob(
        filename=filename,
        fmt=format,
        data_type=data_type,
        actor=current_user.principal_id,  # the trail names people by principal id
        source_system=source_system.strip(),
    )
    try:
        await _admit(job)
    except HTTPException:
        temp_path.unlink(missing_ok=True)
        raise

    task = asyncio.create_task(run_in_threadpool(run_job, job, temp_path))
    _running_tasks.add(task)
    task.add_done_callback(_running_tasks.discard)

    return IngestionJobStatus(**job.snapshot())


class ConnectedHistoryRequest(BaseModel):
    source: Literal["microsoft_defender", "azure_sentinel"]
    days: int = Field(90, ge=1, le=180)


@router.post(
    "/history/connected",
    response_model=IngestionJobStatus,
    status_code=202,
    dependencies=_FINDINGS_WRITE,
)
async def import_connected_history(
    request: ConnectedHistoryRequest,
    current_user: User = Depends(get_current_user),
):
    """Read a connected source's closed, classified records from the last
    ``days`` into episodic memory as the import ``<source>:connected``; running
    it again re-derives that import. Poll /ingest/jobs/{id}."""
    from core.federation import registry as fed_registry

    adapter = fed_registry.get_adapter(request.source)
    try:
        configured = adapter is not None and bool(adapter.is_configured())
    except Exception:
        configured = False
    label = CONNECTED_HISTORY_SOURCES[request.source]
    if not configured:
        raise HTTPException(
            status_code=400, detail=f"{label} is not configured. Set it up first."
        )

    job = IngestionJob(
        filename=f"{label}, last {request.days} days",
        fmt="connected",
        data_type=HISTORY,
        actor=current_user.principal_id,  # the trail names people by principal id
        source_system=request.source,
    )
    await _admit(job)

    task = asyncio.create_task(
        run_in_threadpool(run_connected_history_job, job, request.days)
    )
    _running_tasks.add(task)
    task.add_done_callback(_running_tasks.discard)

    return IngestionJobStatus(**job.snapshot())


@router.get("/jobs", response_model=List[IngestionJobStatus])
async def list_ingestion_jobs():
    """List recent jobs newest first, so the UI can re-attach to a running one."""
    return [IngestionJobStatus(**job.snapshot()) for job in get_job_registry().recent()]


@router.get("/jobs/{job_id}", response_model=IngestionJobStatus)
async def get_ingestion_job(job_id: str):
    """Get one job's status, progress, and final statistics."""
    job = get_job_registry().get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Unknown ingestion job '{job_id}'")
    return IngestionJobStatus(**job.snapshot())


@router.post(
    "/ingest-string", response_model=IngestionStats, dependencies=_FINDINGS_WRITE
)
async def ingest_from_string(
    data: str = Form(...),
    format: str = Form("json"),
    data_type: str = Form("finding"),
    current_user: User = Depends(get_current_user),
):
    """Ingest data from a string; format is 'json', 'csv', or 'jsonl'."""
    if data_type not in ["finding", "case"]:
        raise HTTPException(
            status_code=400, detail="data_type must be 'finding' or 'case'"
        )

    if format not in ["json", "csv", "jsonl"]:
        raise HTTPException(
            status_code=400, detail="format must be 'json', 'csv', or 'jsonl'"
        )

    if _can_create_cases(data_type, format):
        _require_cases_write(current_user)

    ingestion_service = IngestionService()
    # The import is synchronous; on the event loop it would stall every request.
    stats = await run_in_threadpool(
        ingestion_service.ingest_from_string, data, format, data_type
    )
    await run_in_threadpool(signal_new_findings, ingestion_service.stored_ids)
    success, message = summarize_stats(stats)
    return IngestionStats(**stats, success=success, message=message)


def _s3_list_http_error(exc: Exception) -> HTTPException:
    """Map an S3 listing failure to an HTTP error carrying the botocore error code."""
    denied = (
        isinstance(exc, ClientError)
        and exc.response.get("Error", {}).get("Code") == "AccessDenied"
    )
    return HTTPException(
        status_code=403 if denied else 502,
        detail=f"S3 listing failed: {describe_s3_error(exc)}",
    )


def _get_s3_service():
    """
    Build an S3Service directly from saved config.

    Skips head_bucket so it works with IAM policies that only grant
    list/get permissions.
    """
    from core.secrets_manager import get_secret
    from core.storage.config_service import get_config_service
    from core.storage.s3_service import S3Service

    config_service = get_config_service()
    s3_integration = config_service.get_integration_config("s3")
    if not s3_integration:
        return None

    cfg = (
        s3_integration.get("config")
        if isinstance(s3_integration.get("config"), dict)
        else s3_integration
    )

    raw_bucket = cfg.get("bucket_name", "")
    if raw_bucket.startswith("s3://"):
        bucket_name = raw_bucket[5:].split("/", 1)[0]
    else:
        bucket_name = raw_bucket

    if not bucket_name:
        return None

    auth_method = cfg.get("auth_method", "credentials")
    aws_profile = cfg.get("aws_profile", "")

    if auth_method == "profile" and aws_profile:
        return S3Service(
            bucket_name=bucket_name,
            region_name=cfg.get("region", "us-east-1"),
            aws_profile=aws_profile,
        )

    access_key = get_secret("AWS_ACCESS_KEY_ID")
    secret_key = get_secret("AWS_SECRET_ACCESS_KEY")
    session_token = get_secret("AWS_SESSION_TOKEN")

    return S3Service(
        bucket_name=bucket_name,
        region_name=cfg.get("region", "us-east-1"),
        aws_access_key_id=access_key or None,
        aws_secret_access_key=secret_key or None,
        aws_session_token=session_token or None,
    )


@router.get("/s3-files")
def list_s3_files(prefix: Optional[str] = Query("")):
    """
    List files in the configured S3 bucket with metadata.

    Args:
        prefix: S3 key prefix to filter by (default: "")

    Returns:
        List of files with key, size, and last_modified
    """
    s3 = _get_s3_service()
    if s3 is None:
        raise HTTPException(
            status_code=400,
            detail="S3 is not configured. Please configure S3 in Settings first.",
        )

    try:
        files = s3.list_files_detailed(prefix=prefix or "")
    except S3_LIST_ERRORS as e:
        raise _s3_list_http_error(e) from e
    return {"files": files, "count": len(files), "prefix": prefix or ""}


class S3FileIngestRequest(BaseModel):
    key: str


@router.post("/s3-file", response_model=IngestionStats, dependencies=_FINDINGS_WRITE)
def ingest_s3_file(
    request: S3FileIngestRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Download and ingest a single file from S3 by key.

    Auto-detects the file format from the extension.

    Args:
        request: S3 object key to ingest

    Returns:
        Ingestion statistics
    """
    key = request.key
    requested_ext = Path(key).suffix.lower()
    # Take the temp-file suffix from the allowlist, never from the key itself.
    ext = next((e for e in EXTENSION_FORMATS if e == requested_ext), None)
    fmt = EXTENSION_FORMATS.get(ext) if ext else None
    if ext is None or fmt is None:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension '{requested_ext}'. Supported: {', '.join(EXTENSION_FORMATS.keys())}",
        )

    if _can_create_cases("finding", fmt):
        _require_cases_write(current_user)

    s3 = _get_s3_service()
    if s3 is None:
        raise HTTPException(
            status_code=400,
            detail="S3 is not configured. Please configure S3 in Settings first.",
        )

    content = s3.get_file(key)
    if content is None:
        raise HTTPException(
            status_code=404, detail=f"Failed to download '{key}' from S3"
        )

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
            tmp.write(content)
            tmp_path = Path(tmp.name)

        ingestion_service = IngestionService()
        stats = ingestion_service._ingest_file_by_format(tmp_path, fmt)
        signal_new_findings(ingestion_service.stored_ids)
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink()

    success, message = summarize_stats(stats, ingestion_service.first_error)

    return IngestionStats(
        findings_total=stats.get("findings_total", 0),
        findings_imported=stats.get("findings_imported", 0),
        findings_skipped=stats.get("findings_skipped", 0),
        findings_errors=stats.get("findings_errors", 0),
        cases_total=stats.get("cases_total", 0),
        cases_imported=stats.get("cases_imported", 0),
        cases_skipped=stats.get("cases_skipped", 0),
        cases_errors=stats.get("cases_errors", 0),
        success=success,
        message=message,
    )


class SampleAlertsStatus(BaseModel):
    """How many sample alerts are stored, out of the sets loaded."""

    loaded: int
    total: int
    # The sets with any alert stored: office, plant or both.
    kinds: List[SampleKind] = []
    # site.applied holds Vigil's example site (revision example:<kind>).
    example_site: Optional[SampleKind] = None
    # Memory rows practice wrote, which a clear removes (epic #7196).
    learned: int = 0


class SampleAlertsLoaded(SampleAlertsStatus):
    # Whether the example site is applied after this load, and why not.
    site_applied: bool
    site_not_applied_reason: Optional[str] = None


class SampleAlertsCleared(BaseModel):
    findings_deleted: int
    cases_deleted: int
    # Restricted cases the caller may not read, kept whole with their alerts.
    restricted_cases_kept: int = 0
    # site.applied held an example site and was cleared.
    example_site_cleared: bool = False
    # Memory rows practice wrote, removed, by table, and their total.
    memory_deleted: Dict[str, int] = {}
    learned_deleted: int = 0


# Clearing deletes the cases that held only sample alerts.
_SAMPLE_CLEAR = [*_FINDINGS_WRITE, permission_gate("cases.delete")]


def _sample_db():
    """The database the sample alerts live in. Demo mode reads its own
    in-memory set, so stored samples would never show up there."""
    if is_demo_mode():
        raise HTTPException(
            status_code=409,
            detail="Turn demo mode off first. Sample alerts are stored in your database.",
        )
    from core.storage.service import DatabaseService

    return DatabaseService()


def _sample_status(db) -> Dict:
    from core.memory.practice_sweep import learned
    from core.site import applied_site
    from core.site_example import EXAMPLE_PREFIX, is_example

    ids = db.finding_ids_from_source(SAMPLE_DATA_SOURCE)
    kinds = [k for k in SAMPLE_KINDS if ids & set(sample_ids(k))]
    row = applied_site(fresh=True)
    return {
        "loaded": len(ids),
        "total": sum(sample_count(k) for k in kinds or ["office"]),
        "kinds": kinds,
        "example_site": (
            row["revision"].removeprefix(EXAMPLE_PREFIX) if is_example(row) else None
        ),
        "learned": learned(SAMPLE_DATA_SOURCE),
    }


@router.get("/sample-alerts", response_model=SampleAlertsStatus)
async def sample_alerts_status():
    """How many sample alerts are stored, which sets, and whether the example
    site is applied."""
    db = _sample_db()
    return SampleAlertsStatus(**await run_in_threadpool(_sample_status, db))


@router.post(
    "/sample-alerts", response_model=SampleAlertsLoaded, dependencies=_FINDINGS_WRITE
)
async def load_sample_alerts(
    kind: SampleKind = Query("office"),
    current_user: User = Depends(get_current_user),
):
    """Store the office or plant sample alerts as findings, and apply the
    matching example site when no site is applied and no directory is
    declared. The daemon triages them like any other alert. Loading again
    while they are there adds nothing."""
    from core.site_example import apply_example

    db = _sample_db()

    def _load():
        alerts = build_sample_alerts(kind)
        result = db.bulk_create_findings(alerts)
        if result.get("errors"):
            raise HTTPException(
                status_code=503,
                detail=result.get("first_error") or "Sample alerts could not be saved",
            )
        if result.get("imported"):
            signal_new_findings(a["finding_id"] for a in alerts)
        applied, why = apply_example(kind, current_user.username)
        return SampleAlertsLoaded(
            **_sample_status(db), site_applied=applied, site_not_applied_reason=why
        )

    return await run_in_threadpool(_load)


@router.delete(
    "/sample-alerts",
    response_model=SampleAlertsCleared,
    dependencies=_SAMPLE_CLEAR,
)
async def clear_sample_alerts(
    current_user: User = Depends(get_current_user),
):
    """Delete the sample alerts and the cases that held only them, what
    practice wrote to memory, and the example site when it is the one applied."""
    from core.memory.practice_sweep import sweep_cleared_cases
    from core.site_example import clear_example
    from core.storage.config_service import get_config_service

    db = _sample_db()
    # Also removes what practice taught memory, in the same transaction.
    result = await run_in_threadpool(
        db.delete_findings_from_source, SAMPLE_DATA_SOURCE, sweep_cleared_cases
    )
    live = result["live"]
    if live:
        plural = "s" if len(live) != 1 else ""
        raise HTTPException(
            status_code=409,
            detail=(
                f"a sample case has {len(live)} live investigation{plural} "
                f"({', '.join(live)}); kill or finish them first"
            ),
        )
    get_config_service(user_id=str(current_user.user_id)).record_audit(
        config_type="findings",
        config_key=SAMPLE_DATA_SOURCE,
        action="delete",
        old_value={
            "findings": result["findings"],
            "cases": result["cases"],
            "memory": result["swept"],
        },
        new_value=None,
        change_reason="Sample alerts cleared via API",
    )
    cleared = await run_in_threadpool(clear_example, current_user.username)
    return SampleAlertsCleared(
        findings_deleted=result["findings"],
        cases_deleted=result["cases"],
        restricted_cases_kept=result["kept"],
        example_site_cleared=cleared,
        memory_deleted=result["swept"],
        learned_deleted=sum(result["swept"].values()),
    )
