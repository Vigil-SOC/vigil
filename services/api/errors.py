"""Application-wide exception handlers.

Route handlers raise ``core.exceptions.SOCError`` subclasses for expected
failures and let anything else propagate. ``BudgetExceeded`` is not a
``SOCError``; it has its own handler so a spent virtual key is a 402 rather
than an internal error. ``AccountLockedError`` is a 423, with ``Retry-After`` when the lock is timed;
Medic's gateway reads it to time its next login. ``trail.Paused`` is a 503
with ``Retry-After`` while a feed-on restore's entry waits to leave the box.
A pool checkout timeout (SQLAlchemy's ``TimeoutError``) is a 503 with a short
``Retry-After``: the database is busy, not the request wrong.
These handlers render them as JSON, so no route needs its own ``try``/``except`` to produce an HTTP
error response.

Unexpected exceptions never put their text in the response body: the detail is
logged with the OTEL trace id, and the client gets that id to quote instead.
"""

import logging
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from core.audit.trail import Paused
from core.auth.auth_service import AccountLockedError
from core.exceptions import SOCError
from core.llm.cost.budget import BudgetExceeded
from core.platform.email_service import mail_is_configured
from core.telemetry import current_trace_ids
from core.time import utcnow

logger = logging.getLogger(__name__)

# What a handler that returns an error field in a 200 body says instead of the
# exception text; the real one goes to the log.
INTERNAL_ERROR_DETAIL = "Internal server error"

# Bifrost's own text can name the key and the spend. That stays in the log.
# The ceiling an operator can raise is the virtual key under AI Config.
BUDGET_EXCEEDED_DETAIL = (
    "The virtual-key budget is spent. Raise its ceiling under AI Config → Virtual Keys."
)


async def soc_error_handler(request: Request, exc: SOCError) -> JSONResponse:
    status = getattr(exc, "status_code", 500)

    # A 4xx message is written for the client and is safe to pass on. A 5xx one
    # describes a failure the client cannot act on, and tends to carry whatever
    # the underlying library said -- DatabaseError quotes psycopg2, host, port
    # and user included. Same rule as an unhandled exception: log it, hand back
    # the trace id.
    detail = exc.message if status < 500 else "Internal server error"
    body: dict = {"detail": detail, "code": exc.code}
    # A refusal's own fields (a closed case's who and when), never on a 5xx.
    if status < 500 and isinstance(extra := getattr(exc, "body", None), dict):
        body.update(extra)

    trace_id, _ = current_trace_ids()
    if trace_id:
        body["trace_id"] = trace_id

    log = logger.exception if status >= 500 else logger.warning
    log("%s %s -> %d: %s", request.method, request.url.path, status, exc.message)
    return JSONResponse(status_code=status, content=body)


async def budget_exceeded_handler(
    request: Request, exc: BudgetExceeded
) -> JSONResponse:
    trace_id, _ = current_trace_ids()
    logger.warning(
        "%s %s -> 402 budget exceeded (%s): %s",
        request.method,
        request.url.path,
        exc.tier,
        exc.message,
    )
    body = {
        "detail": BUDGET_EXCEEDED_DETAIL,
        "code": "BUDGET_EXCEEDED",
        "tier": exc.tier,
    }
    if trace_id:
        body["trace_id"] = trace_id
    return JSONResponse(status_code=402, content=body)


def account_locked_detail(locked_until) -> str:
    """The lock's message: a timed lock says when it ends; a lock until unlocked
    says what ends it, and whether mail can carry a reset link."""
    if locked_until:
        return (
            "Account locked after repeated failed sign-ins. It ends at "
            f"{locked_until:%H:%M} UTC on {locked_until:%Y-%m-%d}."
        )
    return (
        "Account locked after repeated failed sign-ins. Waiting will not end "
        "it: an administrator's Unlock or a password reset link does. "
        + (
            "Use Forgot password to have a reset link mailed."
            if mail_is_configured()
            else "Mail is not set up on this server, so a reset link cannot be "
            "mailed: ask an administrator."
        )
    )


async def account_locked_handler(
    request: Request, exc: AccountLockedError
) -> JSONResponse:
    """A timed lock sends Retry-After; a lock until unlocked has no end to wait for."""
    detail = account_locked_detail(exc.locked_until)
    headers = {}
    if exc.locked_until:
        retry_after = max(1, int((exc.locked_until - utcnow()).total_seconds()))
        headers = {"Retry-After": str(retry_after)}
    return JSONResponse(
        status_code=423,
        content={
            "detail": detail,
            "code": "ACCOUNT_LOCKED",
            "locked_until": (
                exc.locked_until.isoformat() + "Z" if exc.locked_until else None
            ),
        },
        headers=headers,
    )


async def trail_paused_handler(request: Request, exc: Paused) -> JSONResponse:
    retry_after = max(1, int(exc.until.timestamp() - time.time()) + 1)
    return JSONResponse(
        status_code=503,
        content={
            "detail": "The audit trail is waiting for the restore entry to leave "
            "the box. Try again shortly.",
            "code": "AUDIT_PAUSED",
        },
        headers={"Retry-After": str(retry_after)},
    )


async def pool_timeout_handler(
    request: Request, exc: PoolTimeoutError
) -> JSONResponse:
    # Every connection is checked out; a retry shortly is likely to get one.
    logger.warning(
        "%s %s -> 503 database pool exhausted", request.method, request.url.path
    )
    body = {
        "detail": "The database is busy. Try again shortly.",
        "code": "DB_POOL_BUSY",
    }
    trace_id, _ = current_trace_ids()
    if trace_id:
        body["trace_id"] = trace_id
    return JSONResponse(status_code=503, content=body, headers={"Retry-After": "2"})


async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    trace_id, _ = current_trace_ids()
    logger.exception(
        "Unhandled error: %s %s", request.method, request.url.path, exc_info=exc
    )
    body = {"detail": "Internal server error", "code": "INTERNAL_ERROR"}
    if trace_id:
        body["trace_id"] = trace_id
    return JSONResponse(status_code=500, content=body)


class CatchUnhandledMiddleware:
    """Render unhandled exceptions as JSON from inside the CORS layer.

    Starlette runs the ``Exception`` handler in ServerErrorMiddleware, which is
    the outermost layer — its response never passes back through CORSMiddleware,
    so a browser sees an opaque CORS failure instead of the 500. This catches
    the exception below CORS, leaving the response to be decorated on the way
    out. Must therefore be added *before* CORSMiddleware.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        started = False

        async def _send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, _send)
        except Exception as exc:
            if started:  # headers already flushed; nothing sendable remains
                raise
            request = Request(scope, receive)
            # A pool timeout raised outside ExceptionMiddleware (e.g. from a
            # middleware touching the DB) still gets its 503.
            handler = (
                pool_timeout_handler
                if isinstance(exc, PoolTimeoutError)
                else unhandled_error_handler
            )
            response = await handler(request, exc)  # type: ignore[arg-type]
            await response(scope, receive, send)


def register_exception_handlers(app: FastAPI) -> None:
    """Register JSON error handlers. Call before adding CORSMiddleware."""
    app.add_exception_handler(SOCError, soc_error_handler)  # type: ignore[arg-type]
    # Own class, not a SOCError: Starlette routes it inside ExceptionMiddleware
    # so the 402 still passes back through CORS. Exception stays on the outer net.
    app.add_exception_handler(BudgetExceeded, budget_exceeded_handler)  # type: ignore[arg-type]
    app.add_exception_handler(AccountLockedError, account_locked_handler)  # type: ignore[arg-type]
    app.add_exception_handler(Paused, trail_paused_handler)  # type: ignore[arg-type]
    app.add_exception_handler(PoolTimeoutError, pool_timeout_handler)  # type: ignore[arg-type]
    # Terminal net for the case above where the response had already started.
    app.add_exception_handler(Exception, unhandled_error_handler)
    app.add_middleware(CatchUnhandledMiddleware)
