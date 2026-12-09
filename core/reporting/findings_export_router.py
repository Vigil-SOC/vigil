"""Versioned Findings CSV download, without a legacy console alias."""

import logging
from functools import partial
from tempfile import TemporaryFile
from threading import BoundedSemaphore

import anyio
from fastapi import APIRouter, Body, HTTPException
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from core.auth import trail_events
from core.auth.permissions import permission_gate
from core.config import is_demo_mode
from core.findings.demo_reads import parse_utc
from core.reporting.findings_export import (
    ExportCancel,
    ExportCancelled,
    ExportFilters,
    write_findings_csv,
)
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.time import utcnow

logger = logging.getLogger(__name__)
router = APIRouter()
ROUTER_META = RouterMeta(
    prefix="/api/v1/findings", tags=["findings"], auth=Auth.REQUIRED
)
_EXPORT_SLOTS = BoundedSemaphore(4)
_CANCEL_LIMITER = anyio.CapacityLimiter(4)
_ERROR_CONTENT = {
    "application/json": {
        "schema": {"type": "object", "properties": {"detail": {"type": "string"}}}
    }
}


async def _generate_until_disconnect(output, filters, demo, receive):
    """Join the worker before closing its file or returning its export slot."""
    cancel_event = ExportCancel()
    count = None
    async with anyio.create_task_group() as tasks:

        async def generate():
            nonlocal count
            try:
                count = await run_in_threadpool(
                    write_findings_csv, output, filters, demo, cancel_event
                )
            except ExportCancelled:
                pass
            finally:
                tasks.cancel_scope.cancel()

        tasks.start_soon(generate)
        try:
            while True:
                if (await receive())["type"] == "http.disconnect":
                    tasks.cancel_scope.cancel()
                    return None
        finally:
            cancel_event.mark_cancelled()
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(
                    cancel_event.cancel_query, limiter=_CANCEL_LIMITER
                )
    return count


class _FindingsCsv(Response):
    def __init__(self, filters: ExportFilters, user: User, demo: bool):
        super().__init__()
        self.filters = filters
        self.actor = user.principal_id
        self.demo = demo

    async def __call__(self, scope, receive, send):
        if not _EXPORT_SLOTS.acquire(blocking=False):
            busy = JSONResponse(
                {"detail": "Four exports are already running. Try again shortly."},
                status_code=503,
                headers={"Retry-After": "15"},
            )
            return await busy(scope, receive, send)
        rows_generated = 0
        outcome = "failed"
        try:
            with TemporaryFile(mode="w+", encoding="utf-8", newline="") as output:
                count = await _generate_until_disconnect(
                    output, self.filters, self.demo, receive
                )
                if count is None:
                    outcome = "cancelled"
                    # Complete the ASGI exchange for middleware after the peer leaves.
                    return await Response(status_code=499)(scope, receive, send)
                rows_generated = count
                length = output.buffer.tell()
                output.seek(0)
                filename = utcnow().strftime("vigil-findings-%Y%m%d-%H%M%S.csv")
                download = StreamingResponse(
                    iter(partial(output.buffer.read, 64 * 1024), b""),
                    media_type="text/csv",
                    headers={
                        "Content-Disposition": f'attachment; filename="{filename}"',
                        "Content-Length": str(length),
                        "Cache-Control": "no-store",
                    },
                )
                outcome = "cancelled"

                async def send_chunk(message):
                    nonlocal outcome
                    await send(message)
                    if message["type"] == "http.response.body" and not message.get(
                        "more_body"
                    ):
                        outcome = "done"

                await download(scope, receive, send_chunk)
        except anyio.get_cancelled_exc_class():
            outcome = "cancelled"
            raise
        except Exception:
            if outcome != "failed":
                raise
            logger.exception("Could not generate Findings CSV")
            error = JSONResponse(
                {"detail": "Failed to generate findings CSV."}, status_code=500
            )
            await error(scope, receive, send)
        finally:
            _EXPORT_SLOTS.release()
            with anyio.CancelScope(shield=True):
                await run_in_threadpool(
                    trail_events.safety,
                    "data.export",
                    actor=self.actor,
                    object="findings",
                    kind="csv",
                    rows_generated=rows_generated,
                    outcome=outcome,
                    filters={
                        **self.filters.model_dump(
                            mode="json",
                            include={
                                "severity",
                                "data_source",
                                "state",
                                "exclusions",
                                "start_date",
                                "end_date",
                                "min_anomaly_score",
                                "bom",
                                "sort_by",
                                "sort_order",
                            },
                            exclude_none=True,
                        ),
                        "search_used": bool(self.filters.search),
                    },
                )


@router.post(
    "/exports/findings.csv",
    response_class=StreamingResponse,
    responses={
        200: {
            "headers": {"Content-Length": {"schema": {"type": "integer"}}},
            "content": {"text/csv": {"schema": {"type": "string"}}},
        },
        500: {
            "description": "The export could not be generated.",
            "content": _ERROR_CONTENT,
        },
        503: {
            "description": "Four exports are already running.",
            "headers": {"Retry-After": {"schema": {"type": "integer"}}},
            "content": _ERROR_CONTENT,
        },
    },
    openapi_extra={"x-vigil-beta": True},
)
def export_findings(
    filters: ExportFilters = Body(default_factory=ExportFilters),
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
