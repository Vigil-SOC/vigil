"""Versioned Findings CSV download, without a legacy console alias."""

from threading import BoundedSemaphore
from typing import Annotated

import anyio
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from core.auth import trail_events
from core.auth.permissions import permission_gate
from core.config import is_demo_mode
from core.findings.demo_reads import parse_utc
from core.reporting.findings_export import ExportFilters, csv_batches
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.time import utcnow

router = APIRouter()
ROUTER_META = RouterMeta(
    prefix="/api/v1/findings", tags=["findings"], auth=Auth.REQUIRED
)
_EXPORT_SLOTS = BoundedSemaphore(4)


class _FindingsCsv(StreamingResponse):
    def __init__(self, filters: ExportFilters, user: User, demo: bool):
        self.rows = 0
        self.outcome = "cancelled"
        self.actor = user.principal_id
        self.filters = filters.model_dump(mode="json", exclude_none=True)
        filename = utcnow().strftime("vigil-findings-%Y%m%d-%H%M%S.csv")

        def body():
            for chunk, count in csv_batches(filters, demo):
                yield chunk
                self.rows += count
            self.outcome = "done"

        super().__init__(
            body(),
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
            },
        )

    async def __call__(self, scope, receive, send):
        if not _EXPORT_SLOTS.acquire(blocking=False):
            busy = JSONResponse(
                {"detail": "Four exports are already running. Try again shortly."},
                status_code=503,
                headers={"Retry-After": "15"},
            )
            return await busy(scope, receive, send)
        try:
            await super().__call__(scope, receive, send)
        except ClientDisconnect:
            raise
        except Exception:
            self.outcome = "failed"
            raise
        finally:
            _EXPORT_SLOTS.release()
            with anyio.CancelScope(shield=True):
                await run_in_threadpool(
                    trail_events.safety,
                    "data.export",
                    actor=self.actor,
                    object="findings",
                    kind="csv",
                    rows=self.rows,
                    outcome=self.outcome,
                    filters=self.filters,
                )


@router.get(
    "/export.csv",
    response_class=StreamingResponse,
    responses={
        200: {"content": {"text/csv": {"schema": {"type": "string"}}}},
        503: {
            "description": "Four exports are already running.",
            "headers": {"Retry-After": {"schema": {"type": "integer"}}},
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"detail": {"type": "string"}},
                    }
                }
            },
        },
    },
    openapi_extra={"x-vigil-beta": True},
)
def export_findings(
    filters: Annotated[ExportFilters, Query()],
    user: User = permission_gate("findings.read"),
):
    """Download every finding matching the filters as CSV."""
    if (
        filters.start_date
        and filters.end_date
        and parse_utc(filters.end_date) <= parse_utc(filters.start_date)
    ):
        raise HTTPException(422, "end_date must be after start_date.")
    return _FindingsCsv(filters, user, is_demo_mode())
