"""Exports — ``/api/v1/exports``: whole datasets as CSV, and JSON previews of them.

``GET /api/v1/exports/{dataset}.csv`` streams every matching row (no row cap)
and ``GET /api/v1/exports/{dataset}/preview`` returns a page of them as JSON,
for a table on screen or for copying into a spreadsheet page by page.
Findings and evidence need ``findings.read``; cases and case metrics need
``cases.read``, and only cases the reader may read are included. Each export,
and each preview larger than the default page, writes one audit entry. At most
``EXPORT_SLOTS`` run at once; the rest get 503 with ``Retry-After``.

Marked ``x-vigil-beta``: versioned, not yet in the frozen contract snapshot.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Any, Callable, Dict, Iterator, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from core.auth.permissions import current_case_reader, require_permission
from core.reporting.exports import (
    BUSY_RETRY_SECONDS,
    PREVIEW_DEFAULT,
    PREVIEW_MAX,
    SLOTS,
    START_MAX,
    CaseFilters,
    FindingFilters,
    Table,
    case_metrics_table,
    cases_table,
    csv_chunks,
    evidence_preview_table,
    evidence_table,
    findings_table,
    preview,
    record_export,
)
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.storage.score_floor import INCLUDE_UNSCORED_TEXT

logger = logging.getLogger(__name__)

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/v1/exports",
    tags=["exports"],
    auth=Auth.REQUIRED,
)

_BETA = {"openapi_extra": {"x-vigil-beta": True}}
_FINDINGS_READ = require_permission("findings.read")
_CASES_READ = require_permission("cases.read")
_CSV_RESPONSE = {
    "response_class": StreamingResponse,
    "responses": {200: {"content": {"text/csv": {}}, "description": "The CSV."}},
}
BUSY_DETAIL = "Too many exports are running. Try again in a few seconds."

FindingState = Literal["open", "dismissed", "resolved"]
# core.storage.ip_exclusion_repository.EXCLUSION_VIEWS
ExclusionView = Literal["include", "hide", "only"]


def _window(start: Optional[datetime], end: Optional[datetime]) -> None:
    if start is not None and end is not None and end <= start:
        raise HTTPException(status_code=422, detail="'from' must be before 'to'.")


def finding_filters(
    data_source: Optional[str] = Query(None, max_length=50),
    severity: Optional[str] = Query(None, max_length=20),
    status: Optional[FindingState] = Query(
        None,
        description="open (not dismissed, in no closed case), dismissed, or "
        "resolved (in a closed case). Absent is all.",
    ),
    min_anomaly_score: Optional[float] = Query(None),
    max_anomaly_score: Optional[float] = Query(None),
    include_unscored: bool = Query(True, description=INCLUDE_UNSCORED_TEXT),
    start: Optional[datetime] = Query(
        None, alias="from", description="Findings created at or after this."
    ),
    end: Optional[datetime] = Query(
        None, alias="to", description="Findings created before this."
    ),
    exclusions: ExclusionView = Query(
        "include",
        description="Findings naming an analyst-excluded IP: include them "
        "(default), hide them, or export only them, as the findings list does.",
    ),
) -> FindingFilters:
    _window(start, end)
    return FindingFilters(
        data_source=data_source or None,
        severity=severity or None,
        state=status,
        min_anomaly_score=min_anomaly_score,
        max_anomaly_score=max_anomaly_score,
        include_unscored=include_unscored,
        start=start,
        end=end,
        exclusions=exclusions,
    )


def case_filters(
    status: Optional[str] = Query(None, max_length=50),
    priority: Optional[str] = Query(None, max_length=20),
    start: Optional[datetime] = Query(
        None, alias="from", description="Cases created at or after this."
    ),
    end: Optional[datetime] = Query(
        None, alias="to", description="Cases created before this."
    ),
) -> CaseFilters:
    _window(start, end)
    # The reader is taken now, in the request's context: the stream runs later.
    return CaseFilters(
        status=status or None,
        priority=priority or None,
        start=start,
        end=end,
        reader=current_case_reader(),
    )


def _busy() -> JSONResponse:
    return JSONResponse(
        {"detail": BUSY_DETAIL},
        status_code=503,
        headers={"Retry-After": str(BUSY_RETRY_SECONDS)},
    )


class _Export:
    """One export's end, recorded once however it ends: ran out, stopped, failed."""

    def __init__(self, user: User, dataset: str, filters: Dict[str, Any]):
        self.user, self.dataset, self.filters = user, dataset, filters
        self.rows = 0
        self._lock = threading.Lock()
        self._finished = False

    def finish(self, outcome: str) -> None:
        with self._lock:
            if self._finished:
                return
            self._finished = True
        SLOTS.release()
        record_export(
            actor=getattr(self.user, "principal_id", None),
            dataset=self.dataset,
            kind="csv",
            rows=self.rows,
            outcome=outcome,
            filters=self.filters,
        )


class _CSVResponse(StreamingResponse):
    """Closes the body and finishes the export when the response ends, also when
    the reader leaves before the first byte (a body never started runs no
    ``finally`` of its own)."""

    def __init__(self, body: Iterator[bytes], export: _Export, filename: str):
        self._body, self._export = body, export
        super().__init__(
            body,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    async def __call__(self, scope, receive, send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            try:
                self._body.close()
            except ValueError:  # still running in its thread; it finishes itself
                pass
            self._export.finish("cancelled")


def _csv_body(export: _Export, make: Callable[[], Table], bom: bool):
    outcome = "failed"
    try:
        for chunk, rows in csv_chunks(make(), bom=bom):
            export.rows += rows
            yield chunk
        outcome = "done"
    except GeneratorExit:
        outcome = "cancelled"
        raise
    finally:
        export.finish(outcome)


def _export(
    dataset: str, user: User, filters: Any, make: Callable[[], Table], bom: bool
):
    if not SLOTS.try_acquire():
        return _busy()
    export = _Export(user, dataset, filters.audit())
    return _CSVResponse(
        _csv_body(export, make, bom), export, filename=f"vigil-{dataset}.csv"
    )


def _preview(
    dataset: str,
    user: User,
    filters: Any,
    make: Callable[[], Table],
    start: int,
    rows: int,
):
    if not SLOTS.try_acquire():
        return _busy()
    try:
        page = preview(dataset, make(), start, rows)
    finally:
        SLOTS.release()
    # A default page is what the screen shows; a larger one is a copy, so it is
    # recorded as an export.
    if rows > PREVIEW_DEFAULT:
        record_export(
            actor=getattr(user, "principal_id", None),
            dataset=dataset,
            kind="preview",
            rows=page["returned"],
            outcome="done",
            filters={**filters.audit(), "start": start},
        )
    return page


_BOM = Query(False, description="Start with a UTF-8 byte order mark, for Excel.")
_ROWS = Query(PREVIEW_DEFAULT, ge=1, le=PREVIEW_MAX)
_START = Query(0, ge=0, le=START_MAX, description="Rows to skip, for paging.")


class ExportPreview(BaseModel):
    dataset: str
    columns: List[str] = Field(default_factory=list)
    # Cell text in column order: full-precision numbers, ISO UTC times, no
    # formula defusing (a client copying cells applies its own rules).
    rows: List[List[str]] = Field(default_factory=list)
    start: int
    returned: int
    has_more: bool


@router.get("/findings.csv", **_CSV_RESPONSE, **_BETA)
def export_findings(
    filters: FindingFilters = Depends(finding_filters),
    bom: bool = _BOM,
    user: User = Depends(_FINDINGS_READ),
):
    """Every finding matching the filters, oldest first."""
    return _export("findings", user, filters, lambda: findings_table(filters), bom)


@router.get("/findings/preview", response_model=ExportPreview, **_BETA)
def preview_findings(
    filters: FindingFilters = Depends(finding_filters),
    rows: int = _ROWS,
    start: int = _START,
    user: User = Depends(_FINDINGS_READ),
):
    return _preview(
        "findings", user, filters, lambda: findings_table(filters, start), start, rows
    )


@router.get("/evidence.csv", **_CSV_RESPONSE, **_BETA)
def export_evidence(
    filters: FindingFilters = Depends(finding_filters),
    bom: bool = _BOM,
    user: User = Depends(_FINDINGS_READ),
):
    """One row per source evidence record of the matching findings. The columns
    after the first six are the records' own fields."""
    return _export("evidence", user, filters, lambda: evidence_table(filters), bom)


@router.get("/evidence/preview", response_model=ExportPreview, **_BETA)
def preview_evidence(
    filters: FindingFilters = Depends(finding_filters),
    rows: int = _ROWS,
    start: int = _START,
    columns: Optional[List[str]] = Query(
        None,
        alias="column",
        description="Repeated column names from page 1 to keep fixed across pages.",
    ),
    user: User = Depends(_FINDINGS_READ),
):
    fixed_columns = list(columns) if columns is not None else None
    return _preview(
        "evidence",
        user,
        filters,
        lambda: evidence_preview_table(filters, start, rows, fixed_columns),
        start,
        rows,
    )


@router.get("/cases.csv", **_CSV_RESPONSE, **_BETA)
def export_cases(
    filters: CaseFilters = Depends(case_filters),
    bom: bool = _BOM,
    user: User = Depends(_CASES_READ),
):
    """Every case the reader may read matching the filters, oldest first."""
    return _export("cases", user, filters, lambda: cases_table(filters), bom)


@router.get("/cases/preview", response_model=ExportPreview, **_BETA)
def preview_cases(
    filters: CaseFilters = Depends(case_filters),
    rows: int = _ROWS,
    start: int = _START,
    user: User = Depends(_CASES_READ),
):
    return _preview(
        "cases", user, filters, lambda: cases_table(filters, start), start, rows
    )


@router.get("/case-metrics.csv", **_CSV_RESPONSE, **_BETA)
def export_case_metrics(
    filters: CaseFilters = Depends(case_filters),
    bom: bool = _BOM,
    user: User = Depends(_CASES_READ),
):
    """Per case, the times Metrics averages: to first activity (MTTD) and to
    close (MTTR), in seconds from creation."""
    return _export(
        "case-metrics", user, filters, lambda: case_metrics_table(filters), bom
    )


@router.get("/case-metrics/preview", response_model=ExportPreview, **_BETA)
def preview_case_metrics(
    filters: CaseFilters = Depends(case_filters),
    rows: int = _ROWS,
    start: int = _START,
    user: User = Depends(_CASES_READ),
):
    return _preview(
        "case-metrics",
        user,
        filters,
        lambda: case_metrics_table(filters, start),
        start,
        rows,
    )
