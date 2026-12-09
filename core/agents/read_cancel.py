"""Cancel SQL running for a read tool after its request ends."""

from __future__ import annotations

import asyncio
import contextvars
import logging
import os
import selectors
import socket
import threading
import time
from collections import deque
from concurrent.futures import Executor
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Awaitable, Callable, Iterator, Optional

import psycopg2
from psycopg2 import extensions
from sqlalchemy import event
from sqlalchemy.engine import Engine

logger = logging.getLogger(__name__)

_CONNECT_SECONDS = 3
_REPLY_SECONDS = 5
_RETRY_SECONDS = 0.25
_TOTAL_SECONDS = 32
_MAX_CANCEL_WORKERS = 4
_CANCEL_LOCK = threading.Lock()
_CANCEL_PENDING: deque[tuple[_Target, threading.Event]] = deque()
_CANCEL_ACTIVE = 0


class Abandoned(RuntimeError):
    """The caller has stopped waiting for this read."""


@dataclass(frozen=True)
class _Target:
    pid: int
    started: datetime
    parameters: dict = field(repr=False)


def _target(conn, dbapi) -> Optional[_Target]:
    if conn.dialect.driver != "psycopg2":
        return None
    cache_key = "agent_read_cancel_target"
    if cache_key in conn.info:
        return conn.info[cache_key]
    info = dbapi.info
    if info.transaction_status != extensions.TRANSACTION_STATUS_IDLE:
        return None
    # Identify the backend on its own connection. A pooler's client PID may
    # differ from the server PID. A later session may reuse a closed PID.
    try:
        with dbapi.cursor() as cursor:
            cursor.execute(
                "SELECT backend_start FROM pg_stat_activity "
                "WHERE pid = pg_backend_pid() AND pid = %s",
                (info.backend_pid,),
            )
            row = cursor.fetchone()
        if not row:
            conn.info[cache_key] = None
            return None
        params = dict(info.dsn_parameters, host=info.host, port=info.port)
        if info.password:
            params["password"] = info.password
        # Reuse the connected address to avoid DNS or multi-host fallback on
        # the cancel path. Keep the host name for TLS identity verification.
        with socket.socket(fileno=os.dup(dbapi.fileno())) as link:
            if link.family in (socket.AF_INET, socket.AF_INET6):
                params["hostaddr"], params["port"] = link.getpeername()[:2]
        target = _Target(info.backend_pid, row[0], params)
        conn.info[cache_key] = target
        return target
    except (psycopg2.Error, OSError):
        return None
    finally:
        if not dbapi.autocommit:
            dbapi.rollback()


def _poll(connection, deadline: float) -> None:
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("database cancellation timed out")
        state = connection.poll()
        if state == extensions.POLL_OK:
            return
        events = {
            extensions.POLL_READ: selectors.EVENT_READ,
            extensions.POLL_WRITE: selectors.EVENT_WRITE,
        }
        with selectors.DefaultSelector() as selector:
            selector.register(connection, events[state])
            selector.select(remaining)


def _cancel_backend(target: _Target, idle: threading.Event) -> None:
    deadline = time.monotonic() + _TOTAL_SECONDS
    params = dict(
        target.parameters,
        application_name="agent-read-cancel",
        connect_timeout=_CONNECT_SECONDS,
        options="-c statement_timeout=3000",
    )
    # An async libpq connection lets the cancel thread bound both login and
    # reading a reply, even if the server stops answering after login.
    with closing(psycopg2.connect(async_=True, **params)) as connection:
        _poll(connection, min(deadline, time.monotonic() + _CONNECT_SECONDS))
        with connection.cursor() as cursor:
            while not idle.is_set() and time.monotonic() < deadline:
                cursor.execute(
                    "SELECT pg_cancel_backend(pid) FROM pg_stat_activity "
                    "WHERE pid = %s AND backend_start = %s::timestamptz",
                    (target.pid, target.started),
                )
                _poll(connection, min(deadline, time.monotonic() + _REPLY_SECONDS))
                row = cursor.fetchone()
                if not row or not row[0]:
                    return
                # A cancel sent just before the query arrives has no effect.
                idle.wait(max(0, min(_RETRY_SECONDS, deadline - time.monotonic())))


class _Watch:
    def __init__(self):
        self.lock = threading.Lock()
        self.idle = threading.Event()
        self.idle.set()
        self.gone = False
        self.target: Optional[_Target] = None

    def check(self) -> None:
        if self.gone:
            raise Abandoned("the caller has left; no further statement is run")

    def begin(self, target: Optional[_Target]) -> None:
        with self.lock:
            self.check()
            self.target = target
            self.idle.clear()

    def end(self, *, succeeded: bool = False) -> bool:
        with self.lock:
            abandoned = self.gone and not self.idle.is_set()
            if abandoned and succeeded:
                # SQL finished before the cancel arrived. Raising here takes
                # the same invalidation path as a cancelled DBAPI execute.
                raise Abandoned("the caller left while the statement ran")
            self.target = None
            self.idle.set()
            return abandoned

    def abandon(self) -> None:
        with self.lock:
            self.gone = True
            target = self.target
        if target is None or self.idle.is_set():
            return
        _enqueue_cancel(target, self.idle)


def _drain_cancels() -> None:
    global _CANCEL_ACTIVE
    decremented = False
    try:
        while True:
            with _CANCEL_LOCK:
                while _CANCEL_PENDING and _CANCEL_PENDING[0][1].is_set():
                    _CANCEL_PENDING.popleft()
                if not _CANCEL_PENDING:
                    _CANCEL_ACTIVE -= 1
                    decremented = True
                    return
                target, idle = _CANCEL_PENDING.popleft()
            try:
                if not idle.is_set():
                    _cancel_backend(target, idle)
            except (psycopg2.Error, OSError):
                logger.warning(
                    "Could not cancel abandoned read before its statement timeout"
                )
    finally:
        if not decremented:
            with _CANCEL_LOCK:
                _CANCEL_ACTIVE -= 1


def _enqueue_cancel(target: _Target, idle: threading.Event) -> None:
    global _CANCEL_ACTIVE
    start_worker = False
    with _CANCEL_LOCK:
        while _CANCEL_PENDING and _CANCEL_PENDING[0][1].is_set():
            _CANCEL_PENDING.popleft()
        _CANCEL_PENDING.append((target, idle))
        if _CANCEL_ACTIVE < _MAX_CANCEL_WORKERS:
            _CANCEL_ACTIVE += 1
            start_worker = True
    if start_worker:
        try:
            threading.Thread(
                target=_drain_cancels, name="agent-read-cancel", daemon=True
            ).start()
        except RuntimeError:
            with _CANCEL_LOCK:
                _CANCEL_ACTIVE -= 1
            logger.warning("Could not start database cancellation thread")


_WATCH = contextvars.ContextVar[Optional[_Watch]]("agent_read_watch", default=None)
_Receive = Callable[[], Awaitable[dict]]


@dataclass
class _Client:
    receive: Optional[_Receive]


_RECEIVE = contextvars.ContextVar[Optional[_Client]]("agent_read_receive", default=None)


@contextmanager
def watching_client(receive: _Receive) -> Iterator[None]:
    """Watch the request after the framework has consumed the body."""
    client = _Client(receive)
    token = _RECEIVE.set(client)
    try:
        yield
    finally:
        # A background task can retain a copy of the request context.
        client.receive = None
        _RECEIVE.reset(token)


@event.listens_for(Engine, "before_cursor_execute")
def _before(conn, cursor, statement, parameters, context, executemany):
    if watch := _WATCH.get():
        watch.check()
        watch.begin(_target(conn, conn.connection.dbapi_connection))


@event.listens_for(Engine, "after_cursor_execute")
def _after(conn, cursor, statement, parameters, context, executemany):
    if watch := _WATCH.get():
        watch.end(succeeded=True)


@event.listens_for(Engine, "handle_error")
def _failed(exception_context):
    if (watch := _WATCH.get()) and watch.end():
        exception_context.is_disconnect = True
        exception_context.invalidate_pool_on_disconnect = False


async def _disconnected(receive: _Receive) -> bool:
    try:
        while (await receive()).get("type") != "http.disconnect":
            pass
    except Exception:
        return False
    return True


async def run_abandonable(
    pool: Executor, fn: Callable, /, *args: Any, **kwargs: Any
) -> Any:
    watch = _Watch()

    def run():
        watch.check()  # also covers a job dequeued as its caller left
        _WATCH.set(watch)
        try:
            return fn(*args, **kwargs)
        finally:
            watch.end()

    work = pool.submit(contextvars.copy_context().run, run)
    result = asyncio.wrap_future(work)
    client = _RECEIVE.get()
    receive = client.receive if client else None
    left = asyncio.create_task(_disconnected(receive)) if receive else None
    try:
        if left is not None:
            await asyncio.wait((result, left), return_when=asyncio.FIRST_COMPLETED)
            if not result.done() and left.result():
                raise Abandoned("the caller disconnected")
        return await result
    except (asyncio.CancelledError, Abandoned):
        watch.abandon()
        work.cancel()  # discard a queued job before it enters the worker
        if not result.cancel() and not result.cancelled():
            result.exception()  # the worker failed as its caller was cancelled
        raise
    finally:
        if left is not None:
            left.cancel()
