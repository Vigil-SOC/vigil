"""Correlate HTTP requests and optionally capture the event loop's stack during stalls."""

import asyncio
import logging
import math
import re
import secrets
import sys
import threading
import time
import traceback
from contextlib import contextmanager
from urllib.parse import quote

from opentelemetry import trace
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from core.telemetry import request_ids

logger = logging.getLogger(__name__)
REQUEST_ID_HEADER = "X-Request-Id"
_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_CLOUD_TRACE = re.compile(r"([a-fA-F0-9]{32})(?:/[0-9]+)?(?:;o=[01])?")
_TRACEPARENT = TraceContextTextMapPropagator()


def _trace_id(headers: Headers) -> str:
    if parent := headers.get("traceparent"):
        context = _TRACEPARENT.extract({"traceparent": parent})
        span = trace.get_current_span(context).get_span_context()
        if span.is_valid:
            return format(span.trace_id, "032x")
    match = _CLOUD_TRACE.fullmatch(headers.get("x-cloud-trace-context", ""))
    return match[1].lower() if match and int(match[1], 16) else ""


class RequestTraceMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        supplied = headers.get(REQUEST_ID_HEADER, "")
        request_id = (
            supplied if _REQUEST_ID.fullmatch(supplied) else secrets.token_hex(16)
        )
        scope.setdefault("state", {})["request_id"] = request_id
        token = request_ids.set((request_id, _trace_id(headers)))
        method, path = scope["method"], quote(scope["path"], safe="/")
        start = time.monotonic()
        status = 0

        async def send_with_id(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                MutableHeaders(scope=message)[REQUEST_ID_HEADER] = request_id
            await send(message)

        try:
            logger.info("request start %s %s %s", request_id, method, path)
            await self.app(scope, receive, send_with_id)
        except Exception:
            status = status or 500
            raise
        finally:
            elapsed_ms = round((time.monotonic() - start) * 1000)
            try:
                logger.info(
                    "request end %s %s %s %d %d ms",
                    request_id,
                    method,
                    path,
                    status,
                    elapsed_ms,
                )
            finally:
                request_ids.reset(token)


@contextmanager
def loop_watchdog(seconds: float):
    """Sample the loop thread once per stall. Zero disables the watchdog."""
    if seconds <= 0 or not math.isfinite(seconds):
        yield
        return

    loop = asyncio.get_running_loop()
    loop_thread = threading.get_ident()
    interval = min(seconds / 4, 0.5)
    stopped = threading.Event()
    last_beat = time.monotonic()

    def beat() -> None:
        nonlocal last_beat, handle
        last_beat = time.monotonic()
        handle = loop.call_later(interval, beat)

    def watch() -> None:
        reported_beat = None
        while not stopped.wait(interval):
            observed = last_beat
            delay = time.monotonic() - observed
            if delay >= seconds and observed != reported_beat:
                reported_beat = observed
                frame = sys._current_frames().get(loop_thread)
                if frame is not None:
                    stack = "".join(traceback.format_stack(frame))
                    del frame
                    logger.warning("event loop stalled for %.3fs\n%s", delay, stack)

    handle = loop.call_later(interval, beat)
    worker = threading.Thread(target=watch, name="event-loop-watchdog", daemon=True)
    worker.start()
    try:
        yield
    finally:
        stopped.set()
        handle.cancel()
