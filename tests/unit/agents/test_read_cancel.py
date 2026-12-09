"""Request-scoped cancellation of blocking reads, with optional PostgreSQL coverage."""

import asyncio
import json
import os
import socket
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from unittest.mock import MagicMock, Mock

import pytest
from fastapi import FastAPI
from psycopg2 import extensions
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from starlette.middleware.base import BaseHTTPMiddleware

from core.agents import internal_auth, read_cancel, tool_registry, tools_router
from core.auth import tool_principal
from core.integrations.mcp.registry import MCPRegistry


@pytest.fixture
def pool():
    with ThreadPoolExecutor(max_workers=1) as executor:
        yield executor


@pytest.fixture
def engine(tmp_path):
    db = create_engine(f"sqlite:///{tmp_path}/db", pool_size=1, max_overflow=0)
    yield db
    db.dispose()


async def test_normal_completion_keeps_connection(engine):
    with engine.connect() as connection:
        original = connection.connection.dbapi_connection

    def read():
        with engine.connect() as connection:
            assert connection.connection.dbapi_connection is original
            return connection.scalar(text("SELECT 1"))

    assert await tool_registry._run_read(read) == 1
    assert read_cancel._WATCH.get() is None
    assert original.execute("SELECT 2").fetchone() == (2,)


def test_queued_cancel_runs_when_slot_opens_and_skips_finished_reads(monkeypatch):
    started = threading.Event()
    release = threading.Event()
    seen: list[int] = []
    seen_lock = threading.Lock()
    fifth_done = threading.Event()

    def slow_cancel(target, idle):
        with seen_lock:
            seen.append(target.pid)
            if len(seen) == read_cancel._MAX_CANCEL_WORKERS:
                started.set()
        if target.pid <= read_cancel._MAX_CANCEL_WORKERS:
            release.wait(2)
        elif target.pid == 6:
            fifth_done.set()

    monkeypatch.setattr(read_cancel, "_cancel_backend", slow_cancel)

    watches = []
    for pid in range(1, 7):
        w = read_cancel._Watch()
        w.begin(read_cancel._Target(pid, datetime.now(timezone.utc), {}))
        watches.append(w)

    for w in watches[: read_cancel._MAX_CANCEL_WORKERS]:
        w.abandon()
    assert started.wait(2)

    # Queue #5 and #6 while all 4 workers are busy; #5 finishes before a slot opens.
    watches[4].abandon()
    watches[5].abandon()
    watches[4].end()

    release.set()
    assert fifth_done.wait(2)
    assert 6 in seen
    assert 5 not in seen


async def test_receive_failure_does_not_cancel_a_connected_reader(pool):
    failed = threading.Event()

    async def broken_receive():
        failed.set()
        raise OSError("receive channel unavailable")

    with read_cancel.watching_client(broken_receive):
        assert await read_cancel.run_abandonable(pool, failed.wait, 2)


async def test_worker_retaining_request_context_does_not_watch_a_finished_request(pool):
    start = asyncio.Event()
    receive = Mock(side_effect=AssertionError("request already ended"))

    async def later():
        await start.wait()
        return await read_cancel.run_abandonable(pool, lambda: 42)

    with read_cancel.watching_client(receive):
        work = asyncio.create_task(later())
    start.set()
    assert await work == 42
    receive.assert_not_called()


@pytest.mark.parametrize("disconnect", [False, True])
async def test_queued_read_never_enters_tool(pool, disconnect):
    release = threading.Event()
    pool.submit(release.wait, 3)
    invoked = Mock()

    async def receive():
        return {"type": "http.disconnect"}

    try:
        if disconnect:
            with read_cancel.watching_client(receive), pytest.raises(
                read_cancel.Abandoned
            ):
                await read_cancel.run_abandonable(pool, invoked)
        else:
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(read_cancel.run_abandonable(pool, invoked), 0.02)
    finally:
        release.set()
    await read_cancel.run_abandonable(pool, lambda: None)
    invoked.assert_not_called()
    assert read_cancel._RECEIVE.get() is None


@pytest.mark.parametrize("interrupt", [True, False])
async def test_abandoned_statement_quarantines_only_its_connection(
    engine, pool, monkeypatch, interrupt
):
    entered, release = threading.Event(), threading.Event()
    signalled = []

    def pause():
        entered.set()
        release.wait(3)
        return 1

    with engine.connect() as conn:
        original = conn.connection.dbapi_connection
        original.create_function("pause", 0, pause)

    def signal(connection, idle):
        signalled.append(connection)
        if interrupt:
            connection.interrupt()
        release.set()

    monkeypatch.setattr(read_cancel, "_target", lambda conn, dbapi: dbapi)
    monkeypatch.setattr(read_cancel, "_cancel_backend", signal)
    seen = []

    def read():
        try:
            with engine.connect() as conn:
                conn.scalar(
                    text(
                        "WITH RECURSIVE n(i) AS (SELECT pause() UNION ALL "
                        "SELECT i + 1 FROM n WHERE i < 1000) SELECT sum(i) FROM n"
                    )
                )
        except (read_cancel.Abandoned, DBAPIError) as exc:
            seen.append(type(exc))
        with pytest.raises(read_cancel.Abandoned, match="no further statement"):
            with engine.connect() as conn:
                conn.execute(text("SELECT 3"))
        seen.append("refused")

    task = asyncio.create_task(read_cancel.run_abandonable(pool, read))
    assert await asyncio.to_thread(entered.wait, 3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.wrap_future(pool.submit(lambda: None))
    assert signalled == [original]
    assert len(seen) == 2 and seen[1] == "refused"
    assert issubclass(seen[0], DBAPIError if interrupt else read_cancel.Abandoned)
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        original.execute("SELECT 1")
    with engine.connect() as conn:
        assert conn.scalar(text("SELECT 4")) == 4
    assert engine.pool.checkedout() == 0


async def test_abandonment_between_statements_keeps_idle_session(
    engine, pool, monkeypatch
):
    entered, release = threading.Event(), threading.Event()
    cancel = Mock()
    monkeypatch.setattr(read_cancel, "_cancel_backend", cancel)
    with engine.connect() as conn:
        original = conn.connection.dbapi_connection
    outcomes = []

    def read():
        with engine.connect() as conn:
            outcomes.append(conn.scalar(text("SELECT 1")))
            entered.set()
            release.wait(3)
            with pytest.raises(read_cancel.Abandoned):
                conn.execute(text("SELECT 2"))
            outcomes.append("refused")

    task = asyncio.create_task(read_cancel.run_abandonable(pool, read))
    assert await asyncio.to_thread(entered.wait, 3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    await asyncio.wrap_future(pool.submit(lambda: None))
    cancel.assert_not_called()
    assert outcomes == [1, "refused"]
    with engine.connect() as conn:
        assert conn.connection.dbapi_connection is original


@pytest.mark.parametrize("phase", ["connect", "reply"])
def test_unresponsive_cancel_connection_has_a_client_deadline(monkeypatch, phase):
    with closing(socket.socket()) as link:
        link.bind(("127.0.0.1", 0))
        link.listen()
        connection = Mock()
        connection.fileno.return_value = link.fileno()
        connection.poll.side_effect = (
            [extensions.POLL_OK, extensions.POLL_READ]
            if phase == "reply"
            else [extensions.POLL_READ]
        )
        cursor = MagicMock()
        connection.cursor.return_value = cursor
        connect = Mock(return_value=connection)
        monkeypatch.setattr(read_cancel.psycopg2, "connect", connect)
        monkeypatch.setattr(read_cancel, "_CONNECT_SECONDS", 0.05)
        monkeypatch.setattr(read_cancel, "_REPLY_SECONDS", 0.05)
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            read_cancel._cancel_backend(
                read_cancel._Target(42, datetime.now(timezone.utc), {}),
                threading.Event(),
            )
        assert time.monotonic() - started < 1
        assert connect.call_args.kwargs["async_"] is True
        connection.close.assert_called_once()


def test_repeated_cancel_stops_at_overall_deadline(monkeypatch):
    connection = MagicMock()
    connection.poll.return_value = extensions.POLL_OK
    cursor = connection.cursor.return_value.__enter__.return_value
    cursor.fetchone.return_value = (True,)
    monkeypatch.setattr(read_cancel.psycopg2, "connect", lambda **kw: connection)
    monkeypatch.setattr(read_cancel, "_TOTAL_SECONDS", 0.1)
    monkeypatch.setattr(read_cancel, "_RETRY_SECONDS", 0.01)

    target = read_cancel._Target(42, datetime.now(timezone.utc), {})
    started = time.monotonic()
    read_cancel._cancel_backend(target, threading.Event())
    assert time.monotonic() - started < 1
    assert cursor.execute.call_count >= 2
    connection.close.assert_called_once()


@pytest.mark.parametrize("ending", ["ok", "timeout", "disconnect", "denied"])
async def test_invoke_read_lifecycle(monkeypatch, engine, ending):
    entered, release = threading.Event(), threading.Event()
    claims = tool_principal.Claims(
        username="reader", person_id="person", run_id=None, agent_id=None, origin=None
    )
    monkeypatch.setattr(internal_auth, "get_secret", lambda name: "internal")
    monkeypatch.setattr(tool_principal, "read", lambda token: claims)
    monkeypatch.setattr(tools_router.bindings, "is_emulator", lambda *a, **kw: False)
    monkeypatch.setattr(tools_router, "permission_refusal", lambda perm: None)
    monkeypatch.setattr(tools_router, "lost_reader", lambda: None)
    monkeypatch.setattr(tools_router, "_stopped", lambda tool: False)
    monkeypatch.setattr(tools_router, "_recording", lambda *args: None)
    monkeypatch.setattr(tool_registry, "permission_refusal", lambda perm: None)
    monkeypatch.setattr(read_cancel, "_target", lambda conn, dbapi: dbapi)
    monkeypatch.setattr(
        read_cancel, "_cancel_backend", lambda target, idle: release.set()
    )
    observed = []

    def read(**kwargs):
        observed.append(
            (tool_principal.current_claims(), threading.current_thread().name)
        )
        with engine.connect() as conn:

            def pause():
                entered.set()
                return int(release.wait(3))

            conn.connection.dbapi_connection.create_function("pause", 0, pause)
            return [conn.scalar(text("SELECT pause()"))]

    monkeypatch.setattr(tool_registry, "list_findings", read)
    app = FastAPI()
    app.state.mcp_registry = MCPRegistry()
    app.include_router(tools_router.router)

    async def through(request, call_next):
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=through)
    app.add_middleware(BaseHTTPMiddleware, dispatch=through)
    budget = 150 if ending == "timeout" else 4000
    body = json.dumps(
        {
            "tool": "list_findings",
            "principal": "test",
            "bounds": {"max_rows": 2, "timeout_ms": budget},
        }
    ).encode()
    messages = asyncio.Queue()
    messages.put_nowait({"type": "http.request", "body": body})
    sent = []

    async def send(message):
        sent.append(message)

    token = b"wrong" if ending == "denied" else b"internal"
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "POST",
        "path": "/invoke",
        "query_string": b"",
        "headers": [
            (b"authorization", b"Bearer " + token),
            (b"content-type", b"application/json"),
        ],
    }
    request = asyncio.create_task(app(scope, messages.get, send))
    if ending in {"ok", "disconnect"}:
        assert await asyncio.to_thread(entered.wait, 3)
        if ending == "ok":
            release.set()
        else:
            messages.put_nowait({"type": "http.disconnect"})
    await asyncio.wait_for(request, 5)
    if ending == "denied":
        assert sent[0]["status"] == 401
        assert not observed
        return
    assert observed[0][0] == claims
    assert observed[0][1].startswith("tool-read")
    assert release.is_set() or await asyncio.to_thread(release.wait, 1)
    content = b"".join(item.get("body", b"") for item in sent)
    if ending == "ok":
        assert json.loads(content)["ok"] is True
    elif ending == "timeout" or content:
        assert json.loads(content) == {
            "ok": False,
            "failure": {"kind": "timeout", "timeoutMs": budget},
        }


@pytest.fixture
def postgres():
    url = os.environ.get("READ_CANCEL_PG_URL")
    if not url:
        pytest.skip("set READ_CANCEL_PG_URL to a disposable PostgreSQL database")
    engine = create_engine(
        make_url(url).set(drivername="postgresql+psycopg2"),
        pool_size=1,
        max_overflow=0,
        pool_pre_ping=True,
        connect_args={"options": "-c statement_timeout=6000"},
    )
    yield engine
    engine.dispose()


async def test_postgres_cancels_sleep_and_discards_session(postgres, pool):
    entered = threading.Event()
    with postgres.connect() as conn:
        pid = conn.scalar(text("SELECT pg_backend_pid()"))

    @event.listens_for(postgres, "before_cursor_execute")
    def delayed_send(conn, cursor, sql, *args):
        if "pg_sleep" in sql:
            entered.set()
            # An early cancellation can arrive before the statement is sent.
            time.sleep(0.4)

    outcomes = []

    def read():
        with pytest.raises(DBAPIError) as exc:
            with postgres.connect() as conn:
                conn.execute(text("SELECT pg_sleep(10)"))
        outcomes.append(exc.value.orig.diag.message_primary)
        with pytest.raises(read_cancel.Abandoned):
            with postgres.connect() as conn:
                conn.execute(text("SELECT 2"))
        outcomes.append("refused")

    task = asyncio.create_task(read_cancel.run_abandonable(pool, read))
    assert await asyncio.to_thread(entered.wait, 3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.wait_for(asyncio.wrap_future(pool.submit(lambda: None)), 4)
    assert outcomes == ["canceling statement due to user request", "refused"]
    with postgres.connect() as conn:
        assert conn.scalar(text("SELECT pg_backend_pid()")) != pid
        assert conn.scalar(text("SELECT 42")) == 42
    assert postgres.pool.checkedout() == 0


def test_postgres_cancel_checks_session_start(postgres):
    with postgres.connect() as conn:
        dbapi = conn.connection.dbapi_connection
        target = read_cancel._target(conn, dbapi)
        assert read_cancel._target(conn, dbapi) is target
        assert dbapi.info.transaction_status == extensions.TRANSACTION_STATUS_IDLE
        stale = read_cancel._Target(
            target.pid, datetime(2000, 1, 1, tzinfo=timezone.utc), target.parameters
        )
        read_cancel._cancel_backend(stale, threading.Event())
        assert conn.scalar(text("SELECT 1")) == 1


def test_identity_probe_preserves_existing_transaction(postgres):
    with postgres.connect() as conn:
        dbapi = conn.connection.dbapi_connection
        conn.execute(text("SELECT 1"))
        assert read_cancel._target(conn, dbapi) is None
        assert dbapi.info.transaction_status == extensions.TRANSACTION_STATUS_INTRANS
        conn.rollback()
        assert read_cancel._target(conn, dbapi) is not None
