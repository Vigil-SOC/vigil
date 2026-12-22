"""Owns each running server: its child process, stdio session and HTTP bridge.

A server lives in one long-lived task, started on PUT and cancelled on DELETE
or restart. The task spawns the child, enters a ``StreamableHTTPSessionManager``
for it (whose ``run()`` is once per manager, so a restart builds a new one) and
exits the contexts in the order it entered them. Request handlers only look the
manager up; they never enter it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
import subprocess
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings

from core.integrations._base.aws_profile import HOST_PREFIX
from core.integrations.mcp.child_env import (
    AWS_CHAIN_SERVERS,
    KEY_FILE_DIR,
    aws_pointer_env,
    key_file_name,
    take_key_files,
)
from core.integrations.mcp.client import PersistentServerSession
from services.mcp_runner import egress
from services.mcp_runner.catalog import (
    INSTANCE_DIR,
    INSTANCE_GID,
    INSTANCE_UID_BASE,
    INSTANCE_UID_MAP,
    INSTANCE_UID_SLOTS,
    TMP_DIR,
    Catalog,
)

logger = logging.getLogger(__name__)

STDERR_TAIL_LINES = 40
EXIT_POLL_SECONDS = 0.5
# By path: a bare name would be looked up on the child env's PATH, as root.
SETPRIV = "/usr/bin/setpriv"

# The AWS file pointers of the AWS_CHAIN_SERVERS. What they name (an IRSA or Pod
# Identity token projected root-owned 0600, a config mounted root-owned 0600) is
# readable by this root process but not by the server's uid, and the runner can
# neither chown nor chmod it. So the server gets a private copy in its own 0700
# HOME, written as its uid, and the pointer names the copy.
AWS_FILE_VARS = (
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
)
AWS_COPY_DIR = ".aws-vigil"
AWS_COPY_MAX_BYTES = 1 << 20
# Well inside kubelet's rotation margin (it rotates at 80% of a token's life,
# and a projected token lives at least 10 minutes).
AWS_COPY_REFRESH_SECONDS = 60
# Run as the server's uid: umask 077, then an atomic replace so botocore never
# reads a half-written token. Also writes a card's key file (key_file_vars).
_WRITE_COPY = 'umask 077 && mkdir -p "${1%/*}" && cat > "$1.tmp" && mv -f "$1.tmp" "$1"'


def _read_regular(path: str) -> bytes:
    """A regular file's bytes, refusing a FIFO or device (it could block or never
    end) and anything over AWS_COPY_MAX_BYTES."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > AWS_COPY_MAX_BYTES:
            raise ValueError("not a regular file under 1 MiB")
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(AWS_COPY_MAX_BYTES + 1)[:AWS_COPY_MAX_BYTES]
    finally:
        os.close(fd)


class ShuttingDown(Exception):
    """A start was refused because the supervisor is stopping."""


class _ChildSession(PersistentServerSession):
    """``PersistentServerSession`` with the child's stderr and process in reach.

    Only ``connect`` differs: it hands ``stdio_client`` a pipe for stderr and
    keeps the process, which the SDK does not expose, for its pid and exit code.
    """

    def __init__(
        self,
        name: str,
        params: StdioServerParameters,
        errlog_fd: int,
        start_timeout: float,
    ):
        super().__init__(name, params)
        self._errlog_fd = errlog_fd
        self._start_timeout = start_timeout
        self.process: Any = None

    async def connect(self) -> bool:
        errlog = os.fdopen(self._errlog_fd, "wb", buffering=0)
        try:
            self.transport_context = stdio_client(self.server_params, errlog=errlog)  # type: ignore[arg-type]
            self.read_stream, self.write_stream = (
                await self.transport_context.__aenter__()
            )
            # The suspended generator's frame holds the anyio Process.
            self.process = self.transport_context.gen.ag_frame.f_locals.get("process")  # type: ignore[attr-defined]
            errlog.close()  # the child holds its own copy
            self.session_context = ClientSession(self.read_stream, self.write_stream)
            self.session = await self.session_context.__aenter__()
            # Only the handshake is timed: a scope around the whole connect
            # would close before the task groups entered under it.
            with anyio.fail_after(self._start_timeout):
                await self.session.initialize()
            self.is_connected = True
            return True
        except BaseException:
            errlog.close()
            await self._cleanup()
            raise


def _bridge(name: str, session: ClientSession) -> Server:
    """A low-level server whose tools are the child's, called straight through.

    Not through ``PersistentServerSession.call_tool``: its lock would serialise
    calls the SDK session multiplexes.
    """

    async def list_tools(ctx, params):
        return await session.list_tools(params=params)

    async def call_tool(ctx, params):
        return await session.call_tool(params.name, params.arguments)

    return Server(name, on_list_tools=list_tools, on_call_tool=call_tool)


@dataclass
class Child:
    name: str
    env: Dict[str, str]
    uid: int
    # An instance's base entry (#5353): launched from it, as its own uid.
    of: Optional[str] = None
    stop: anyio.Event = field(default_factory=anyio.Event)
    ready: anyio.Event = field(default_factory=anyio.Event)
    done: anyio.Event = field(default_factory=anyio.Event)
    stderr: Deque[str] = field(default_factory=lambda: deque(maxlen=STDERR_TAIL_LINES))
    state: str = "starting"
    pid: Optional[int] = None
    exit_code: Optional[int] = None
    error: Optional[str] = None
    manager: Optional[StreamableHTTPSessionManager] = None
    # AWS_FILE_VARS name -> [source path, copy path, digest last written]
    copies: Dict[str, list] = field(default_factory=dict)

    def status(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"state": self.state, "pid": self.pid, "uid": self.uid}
        if self.state in ("failed", "exited"):
            out.update(
                exit_code=self.exit_code, error=self.error, stderr="".join(self.stderr)
            )
        return out


class Supervisor:
    def __init__(
        self,
        catalog: Catalog,
        state_dir: Path,
        uids: Dict[str, int],
        switch_uid: bool,
        start_timeout: float = 60.0,
    ):
        self.catalog = catalog
        self.state_dir = Path(state_dir)
        self.uids = uids
        self.switch_uid = switch_uid
        self.start_timeout = start_timeout
        self.children: Dict[str, Child] = {}
        self._locks: Dict[str, anyio.Lock] = {}
        self._tg: Optional[anyio.abc.TaskGroup] = None
        self._closing = False
        path = self.state_dir / INSTANCE_UID_MAP
        self.instance_uids: Dict[str, int] = (
            json.loads(path.read_text()) if path.exists() else {}
        )
        if not switch_uid:
            logger.warning(
                "MCP runner is not root: servers run as this process's uid, without setpriv"
            )

    async def __aenter__(self) -> "Supervisor":
        self._tg = anyio.create_task_group()
        await self._tg.__aenter__()
        return self

    async def __aexit__(self, *exc) -> None:
        assert self._tg is not None
        # Refuse new starts, then stop each child under its lock so a start
        # in flight finishes first and is stopped by event, not cancellation.
        # All at once: each may take its stdin grace period.
        self._closing = True
        async with anyio.create_task_group() as stops:
            for name in list(self.children):
                stops.start_soon(self._stop_locked, name)
        self._tg.cancel_scope.cancel()
        await self._tg.__aexit__(*exc)
        self._tg = None

    def _lock(self, name: str) -> anyio.Lock:
        return self._locks.setdefault(name, anyio.Lock())

    def running(self, name: str) -> Optional[Child]:
        child = self.children.get(name)
        return child if child is not None and child.state == "running" else None

    def status(self) -> Dict[str, Dict[str, Any]]:
        names = {*self.catalog.names(), *self.children}
        return {
            name: (
                self.children[name].status()
                if name in self.children
                else {"state": "stopped"}
            )
            for name in sorted(names)
        }

    async def put(
        self, name: str, env: Dict[str, str], of: Optional[str] = None
    ) -> tuple[str, Child]:
        """Start ``name`` with ``env``; a no-op when it already runs with it.

        ``of`` makes ``name`` an instance of that catalog entry: the caller has
        checked ``name`` is ``<integration-id>-<label>`` of the integration
        that launches ``of``.
        """
        entry = of or name
        async with self._lock(name):
            if self._closing:
                raise ShuttingDown
            current = self.running(name)
            if current is not None and current.env == env and current.of == of:
                return "unchanged", current
            action = "restarted" if current is not None else "started"
            await self._stop(name)
            uid: Optional[int] = self.uids.get(entry, os.getuid())
            if self.switch_uid and of is not None and entry in self.uids:
                uid = self._instance_uid(name)
            if self.switch_uid and (entry not in self.uids or uid is None):
                child = Child(
                    name, env, -1, of, state="failed", error="no uid provisioned"
                )
                self.children[name] = child
                return "failed", child
            assert uid is not None
            # Re-resolve the egress allow list: a profile service started
            # after the runner (elasticsearch) has an address now.
            await anyio.to_thread.run_sync(
                egress.refresh, self._credential_uids(name, entry, uid)
            )
            child = Child(name, dict(env), uid, of)
            self.children[name] = child
            assert self._tg is not None
            self._tg.start_soon(self._serve, child)
            await child.ready.wait()
            logger.info(
                "MCP server %s %s: %s (env keys: %s)",
                name,
                action,
                child.state,
                sorted(env),
            )
            return (action if child.state == "running" else "failed"), child

    def _credential_uids(self, name: str, entry: str, uid: int) -> List[int]:
        """The uids that may reach the AWS credential endpoint: those of the
        AWS_CHAIN_SERVERS, their live instances', and ``name``'s when it is one."""
        if not self.switch_uid:
            return [os.getuid()]
        uids = {
            c.uid
            for c in self.children.values()
            if c.name != name
            and (c.of or c.name) in AWS_CHAIN_SERVERS
            and c.uid >= 0
            and not c.done.is_set()
        }
        uids.update(self.uids[s] for s in AWS_CHAIN_SERVERS if s in self.uids)
        if entry in AWS_CHAIN_SERVERS:
            uids.add(uid)
        return sorted(uids)

    def _instance_uid(self, name: str) -> Optional[int]:
        """The uid reserved for instance ``name``, reserving the next free one
        on its first start; None once every slot is taken. No await between
        the read and the write, so two starts can't take the same one."""
        if name in self.instance_uids:
            return self.instance_uids[name]
        taken = set(self.instance_uids.values())
        uid = next(
            (
                u
                for u in range(
                    INSTANCE_UID_BASE, INSTANCE_UID_BASE + INSTANCE_UID_SLOTS
                )
                if u not in taken
            ),
            None,
        )
        if uid is None:
            logger.warning("MCP server %s: every instance uid is taken", name)
            return None
        self.instance_uids[name] = uid
        path = self.state_dir / INSTANCE_UID_MAP
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.instance_uids, indent=2, sort_keys=True))
        tmp.replace(path)
        return uid

    async def delete(self, name: str) -> None:
        async with self._lock(name):
            await self._stop(name)
            self.children.pop(name, None)

    async def _stop_locked(self, name: str) -> None:
        async with self._lock(name):
            await self._stop(name)

    async def _stop(self, name: str) -> None:
        child = self.children.get(name)
        if child is not None and not child.done.is_set():
            child.stop.set()
            await child.done.wait()

    def _home(self, child: Child) -> Path:
        """The child's HOME. An instance's is made by its own uid (the runner
        cannot chown) in INSTANCE_DIR, outside its base's HOME."""
        if child.of is None:
            home = self.state_dir / child.name
            if not self.switch_uid:  # as root, provisioned at image build
                (home / TMP_DIR).mkdir(parents=True, exist_ok=True)
            return home
        # The name is <integration-id>-<label>, checked by the caller.
        home = self.state_dir / INSTANCE_DIR / child.name
        if not self.switch_uid:
            (home / TMP_DIR).mkdir(parents=True, exist_ok=True)
            return home
        self._as_child(
            child,
            ["/bin/mkdir", "-p", "-m", "0700", str(home), str(home / TMP_DIR)],
            gid=INSTANCE_GID,
        )
        return home

    def _as_child(
        self, child: Child, argv: list, data: bytes = b"", gid: Optional[int] = None
    ) -> None:
        """Run ``argv`` as the child's uid (this process's when not switching),
        and as ``gid`` if given, else the uid's; OSError with its stderr when it
        fails."""
        if self.switch_uid:
            argv = [
                SETPRIV,
                f"--reuid={child.uid}",
                f"--regid={child.uid if gid is None else gid}",
                "--clear-groups",
                "--inh-caps=-all",
                "--",
                *argv,
            ]
        done = subprocess.run(
            argv,
            input=data,
            env={"PATH": "/usr/bin:/bin"},
            capture_output=True,
            timeout=10,
        )
        if done.returncode != 0:
            raise OSError(done.stderr.decode("utf-8", "replace").strip())

    def _key_files(self, child: Child, home: Path, env: Dict[str, str]) -> None:
        """A card's key (a file field) leaves ``env`` for a 0600 file in the
        child's HOME, written once per spawn: a new key arrives by restart.
        With none saved, a file left from before is removed."""
        for pointer, value in take_key_files(env, child.name).items():
            dst = str(home / KEY_FILE_DIR / key_file_name(child.name, pointer))
            if value:
                self._as_child(
                    child, ["/bin/sh", "-c", _WRITE_COPY, "sh", dst], value.encode()
                )
                env[pointer] = dst
                continue
            try:
                self._as_child(child, ["/bin/rm", "-f", dst])
            except (OSError, subprocess.SubprocessError) as exc:
                logger.warning(
                    "MCP server %s: cannot remove %s (%s)", child.name, dst, exc
                )

    def _params(self, child: Child) -> StdioServerParameters:
        home = self._home(child)
        entry = child.of or child.name
        launch = self.catalog.launch(entry, child.env, str(home))
        command, args = launch.command, launch.args
        if self.switch_uid and entry in AWS_CHAIN_SERVERS:
            # Only paths from this runner's own env: root must never read a
            # path the request env names (it may override a pointer, and then
            # the child reads that path as its own uid). aws-security's and aws-mcp's arrive
            # under HOST_PREFIX names (its own name the bridge profile), and
            # are copied under those.
            for var, src in aws_pointer_env(entry).items():
                bare = var.removeprefix(HOST_PREFIX)
                if bare in AWS_FILE_VARS and launch.env.get(var) == src:
                    dst = str(home / AWS_COPY_DIR / bare.lower())
                    child.copies[var] = [src, dst, None]
                    launch.env[var] = dst
        self._key_files(child, home, launch.env)
        if self.switch_uid:
            args = [
                f"--reuid={child.uid}",
                f"--regid={child.uid}",
                "--clear-groups",
                "--inh-caps=-all",
                "--",
                command,
                *args,
            ]
            command = SETPRIV
        return StdioServerParameters(
            command=command, args=args, cwd=launch.cwd, env=launch.env
        )

    def _sync_copies(self, child: Child, strict: bool = False) -> None:
        """Rewrite each copy whose source changed (a rotated token, an edited
        config), and remove each whose source is gone or unreadable: a copy
        must not outlive what it copies. ``strict`` (before a spawn) raises when
        a copy can be neither written nor removed; a refresh retries instead."""
        for entry in child.copies.values():
            src, dst, last = entry
            try:
                data = _read_regular(src)
            except (OSError, ValueError) as exc:
                logger.warning(
                    "MCP server %s: cannot read %s (%s); withdrawing its copy",
                    child.name,
                    src,
                    exc,
                )
                argv, data, digest = ["/bin/rm", "-f", dst], b"", None
            else:
                digest = hashlib.sha256(data).digest()
                if digest == last:
                    continue
                argv = ["/bin/sh", "-c", _WRITE_COPY, "sh", dst]
            try:
                self._as_child(child, argv, data)
            except (OSError, subprocess.SubprocessError) as exc:
                error = str(exc) if type(exc) is OSError else type(exc).__name__
                logger.warning(
                    "MCP server %s: syncing the copy of %s failed: %s",
                    child.name,
                    src,
                    error,
                )
                if strict:
                    raise
            else:
                entry[2] = digest

    async def _refresh_copies(self, child: Child) -> None:
        while True:
            await anyio.sleep(AWS_COPY_REFRESH_SECONDS)
            await anyio.to_thread.run_sync(self._sync_copies, child)

    async def _drain(self, fd: int, child: Child, drained: anyio.Event) -> None:
        """Forward the child's stderr to the log and keep its tail."""
        buffer = b""
        try:
            while True:
                await anyio.wait_readable(fd)
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                *lines, buffer = (buffer + chunk).split(b"\n")
                for line in lines:
                    text = line.decode("utf-8", "replace")
                    child.stderr.append(text + "\n")
                    logger.info("[%s] %s", child.name, text)
            if buffer:
                child.stderr.append(buffer.decode("utf-8", "replace"))
        finally:
            os.close(fd)
            drained.set()

    async def _serve(self, child: Child) -> None:
        read_fd, write_fd = os.pipe()
        os.set_blocking(read_fd, False)
        drained = anyio.Event()
        session: Optional[_ChildSession] = None
        try:
            async with anyio.create_task_group() as tg:
                tg.start_soon(self._drain, read_fd, child, drained)
                try:
                    # Off the loop: an instance's HOME is made by a subprocess.
                    params = await anyio.to_thread.run_sync(self._params, child)
                    if child.copies:
                        # Off the loop: a slow mount must not stall other servers.
                        await anyio.to_thread.run_sync(self._sync_copies, child, True)
                        tg.start_soon(self._refresh_copies, child)
                    session = _ChildSession(
                        child.name, params, write_fd, self.start_timeout
                    )
                    write_fd = -1  # connect owns it now
                    await self._run_child(child, session)
                except Exception as exc:
                    child.state, child.error = "failed", type(exc).__name__
                    logger.warning("MCP server %s failed: %s", child.name, child.error)
                finally:
                    if write_fd != -1:
                        os.close(write_fd)
                        write_fd = -1
                    # Not under a shield: exiting the session and stdio task
                    # groups from inside a scope entered after them is out of
                    # order. Stop is an event, so nothing here is cancelled.
                    if session is not None:
                        await session.disconnect()
                    # A kill survivor could hold the pipe open.
                    with anyio.move_on_after(1):
                        await drained.wait()
                tg.cancel_scope.cancel()
        finally:
            if session is not None and session.process is not None:
                child.exit_code = session.process.returncode
            if child.state == "running":
                child.state = "stopped" if child.stop.is_set() else "exited"
            elif child.state == "starting":
                child.state = "stopped"
            child.manager = None
            child.ready.set()
            child.done.set()

    async def _run_child(self, child: Child, session: _ChildSession) -> None:
        await session.connect()
        assert session.session is not None and session.process is not None
        manager = StreamableHTTPSessionManager(
            app=_bridge(child.name, session.session),
            # Stated, not left to the SDK default, which refuses any Host but
            # localhost; the bearer middleware is what gates this surface.
            security_settings=TransportSecuritySettings(
                enable_dns_rebinding_protection=False
            ),
            # A caller that never DELETEs its session must not hold it forever.
            session_idle_timeout=1800,
        )
        async with manager.run():
            child.manager = manager
            child.pid = session.process.pid
            child.state = "running"
            child.ready.set()
            while session.process.returncode is None and not child.stop.is_set():
                with anyio.move_on_after(EXIT_POLL_SECONDS):
                    await child.stop.wait()
            # Unroute before the manager stops: a request reaching a stopped
            # manager raises instead of answering.
            child.manager = None
            if not child.stop.is_set():
                logger.warning(
                    "MCP server %s exited with %s",
                    child.name,
                    session.process.returncode,
                )
