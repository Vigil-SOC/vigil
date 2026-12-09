import asyncio
import json
import logging
import re
import threading

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.datastructures import Headers
from starlette.responses import Response

from core import telemetry
from services.api.errors import register_exception_handlers
from services.api.middleware.request_trace import RequestTraceMiddleware, loop_watchdog


@pytest.mark.parametrize("route", ["/reset-password", "/accept-invite"])
def test_configured_access_logger_scrubs_record_before_emission(
    route, monkeypatch, tmp_path
):
    access = logging.getLogger("uvicorn.access")
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "level", root.level)
    for name in telemetry._NOISY_LOGGERS:
        noisy = logging.getLogger(name)
        monkeypatch.setattr(noisy, "level", noisy.level)
    monkeypatch.setattr(access, "filters", [])
    monkeypatch.setattr(access, "propagate", False)
    monkeypatch.setattr(access, "level", logging.INFO)
    monkeypatch.setattr(telemetry, "vigil_path", lambda **kwargs: tmp_path)
    records = []
    handler = logging.Handler()
    handler.emit = records.append
    monkeypatch.setattr(access, "handlers", [handler])
    try:
        telemetry.configure_logging()
        access.info(
            '%s - "%s %s HTTP/%s" %d',
            "192.0.2.1",
            "GET",
            route + "?token=synthetic",
            "1.1",
            200,
        )
        (record,) = records
        assert route in record.getMessage()
        assert "?token=" not in repr(vars(record))
        assert "synthetic" not in record.getMessage()
    finally:
        for configured_handler in root.handlers:
            configured_handler.close()


TRACE = "1" * 32
CLOUD_TRACE = "2" * 32
PARENT = f"00-{TRACE}-{'3' * 16}-01"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("headers", "expected", "given"),
    [
        ({}, "", None),
        ({"traceparent": PARENT}, TRACE, "client-request-42"),
        ({"x-cloud-trace-context": CLOUD_TRACE + "/12;o=1"}, CLOUD_TRACE, "invalid id"),
        ({"traceparent": PARENT, "x-cloud-trace-context": CLOUD_TRACE}, TRACE, None),
        (
            {"traceparent": "invalid", "x-cloud-trace-context": CLOUD_TRACE},
            CLOUD_TRACE,
            None,
        ),
        ({"x-cloud-trace-context": "untrusted-input"}, "", None),
    ],
)
async def test_request_correlation(headers, expected, given, caplog):
    headers = dict(headers)
    if given:
        headers["x-request-id"] = given
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/reset-password",
        "query_string": b"token=synthetic",
        "headers": [(key.encode(), value.encode()) for key, value in headers.items()],
    }
    messages = []
    inside = []

    async def endpoint(scope, receive, send):
        inside.append(telemetry.request_ids.get())
        logger = logging.getLogger(__name__)
        logger.info("handling request")
        await Response(status_code=204)(scope, receive, send)

    async def send(message):
        messages.append(message)

    rendered = []
    handler = logging.Handler()
    formatter = telemetry._OTELJsonFormatter()
    handler.emit = lambda record: rendered.append(json.loads(formatter.format(record)))
    logger = logging.getLogger(__name__)
    logger.addHandler(handler)
    try:
        with caplog.at_level(logging.INFO):
            await RequestTraceMiddleware(endpoint)(scope, None, send)
    finally:
        logger.removeHandler(handler)
    returned = Headers(scope=messages[0])["x-request-id"]
    if given == "client-request-42":
        assert returned == given
    else:
        assert re.fullmatch(r"[a-f0-9]{32}", returned)
    assert inside == [(returned, expected)]
    assert rendered[0]["request_id"] == returned
    assert rendered[0].get("vigil.incoming_trace_id", "") == expected
    assert telemetry.request_ids.get() == ("", "")
    assert f"request end {returned} GET /reset-password 204" in caplog.text
    assert "token=" not in caplog.text
    assert "synthetic" not in caplog.text


@pytest.mark.asyncio
async def test_watchdog_logs_blocking_stack_once(caplog):
    logged = threading.Event()
    logger = logging.getLogger(loop_watchdog.__module__)
    handler = logging.Handler()
    handler.emit = lambda record: logged.set()
    logger.addHandler(handler)
    try:
        with loop_watchdog(0.04):
            # The loop cannot resume until the watchdog has captured this frame.
            assert logged.wait(timeout=3)
            await asyncio.sleep(0)
    finally:
        logger.removeHandler(handler)
    reports = [r for r in caplog.records if "event loop stalled" in r.getMessage()]
    assert len(reports) == 1
    assert "test_watchdog_logs_blocking_stack_once" in reports[0].getMessage()


def test_disabled_watchdog_needs_no_event_loop():
    with loop_watchdog(0):
        pass


def test_outer_middleware_exception_still_returns_request_id():
    app = FastAPI()
    register_exception_handlers(app)

    class BoomMiddleware:
        def __init__(self, inner):
            self.inner = inner

        async def __call__(self, scope, receive, send):
            if scope["type"] == "http":
                raise RuntimeError("outer failure")
            await self.inner(scope, receive, send)

    app.add_middleware(BoomMiddleware)
    app.add_middleware(RequestTraceMiddleware)

    client = TestClient(app, raise_server_exceptions=False)
    response = client.get("/boom", headers={"X-Request-Id": "outer-boom-42"})
    assert response.status_code == 500
    assert response.headers["x-request-id"] == "outer-boom-42"
