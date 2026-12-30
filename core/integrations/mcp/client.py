"""MCP client service for connecting to MCP servers and using their tools with persistent connections."""

import asyncio
import contextlib
import hashlib
import json
import logging
import ssl
import threading
import urllib.request
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Optional
from urllib.parse import urlsplit

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    MCP_AVAILABLE = True
except ImportError:
    try:
        # Try alternative import path
        from mcp.client import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        MCP_AVAILABLE = True
    except ImportError:
        MCP_AVAILABLE = False
        # Define dummy types for when MCP is not available
        if TYPE_CHECKING:
            from mcp import ClientSession, StdioServerParameters
        else:
            ClientSession = Any
            StdioServerParameters = Any

from core.integrations._base.config import missing as missing_fields
from core.integrations._base.config import resolve
from core.integrations.cribl_stream.descriptor import CRIBL_STREAM, cribl_missing
from core.integrations.crowdstrike.descriptor import CROWDSTRIKE
from core.integrations.elastic.descriptor import ELASTIC, ELASTIC_REQUIRED
from core.integrations.gcp_secops.descriptor import GCP_SECOPS, GCP_SECOPS_REQUIRED
from core.integrations.integration_bridge_service import launched_server
from core.integrations.mcp.child_env import ca_bundle_env, proxy_env, stdio_env
from core.integrations.mcp.runner import (
    RunnerError,
    RunnerServer,
    runner_env,
    runner_url,
)
from core.integrations.mcp.service import MCPService, owned_values
from core.integrations.netbox.descriptor import NETBOX, NETBOX_REQUIRED
from core.integrations.opencti.descriptor import OPENCTI, OPENCTI_REQUIRED
from core.integrations.opensearch.descriptor import OPENSEARCH, OPENSEARCH_REQUIRED
from core.integrations.sentinelone.descriptor import SENTINELONE, SENTINELONE_REQUIRED
from core.integrations.splunk.descriptor import SPLUNK, splunk_missing
from core.integrations.wazuh.descriptor import WAZUH, WAZUH_REQUIRED
from core.secrets import get_secret
from core.sources import TEMPLATE, credential_key

logger = logging.getLogger(__name__)

# Servers whose tool.py reads its config through resolve(), so there is no
# ${VAR} placeholder to gate on, or whose placeholders a Settings save fills
# from the integration row rather than the secret store (gcp-secops). Not
# keyed off descriptor.mcp_server_names: a remote entry such as the official
# "splunk" gates on its ${VAR} placeholders.
_DESCRIPTOR_GATED = {
    "elastic": (ELASTIC, ELASTIC_REQUIRED),
    "opensearch": (OPENSEARCH, OPENSEARCH_REQUIRED),
    "wazuh": (WAZUH, WAZUH_REQUIRED),
    "opencti": (OPENCTI, OPENCTI_REQUIRED),
    "netbox": (NETBOX, NETBOX_REQUIRED),
    "sentinelone": (SENTINELONE, SENTINELONE_REQUIRED),
    "gcp-secops": (GCP_SECOPS, GCP_SECOPS_REQUIRED),
}


def _missing_crowdstrike() -> List[str]:
    """Which of falcon-mcp's credentials are absent, under the names it reads.

    A Client ID saved in Settings sits on the integration row (or
    ``CROWDSTRIKE_CLIENT_ID``). The secret is already ``FALCON_CLIENT_SECRET``.
    ``FALCON_CLIENT_ID`` set on the process still counts. The region is not a
    credential: unset stays the catalog's US-1 URL.
    """
    fields: Dict[str, Any] = {}
    try:
        fields = resolve(CROWDSTRIKE)
    except Exception as exc:  # noqa: BLE001 - a lookup failure is not configured
        logger.warning("Config lookup for crowdstrike failed: %s", type(exc).__name__)
    missing: List[str] = []
    if not (fields.get("client_id") or get_secret("FALCON_CLIENT_ID")):
        missing.append("FALCON_CLIENT_ID")
    if not (fields.get("client_secret") or get_secret("FALCON_CLIENT_SECRET")):
        missing.append("FALCON_CLIENT_SECRET")
    return missing


def _missing_cribl() -> List[str]:
    """Cribl's credentials for the auth mode it will launch in, by ``CRIBL_*`` name.

    Either/or, so not a ``_DESCRIPTOR_GATED`` tuple: a base URL plus
    username/password for ``local``, client id/secret otherwise (the launch's
    ``cloud`` default).
    """
    from core.integrations.integration_secrets import env_var_for

    fields: Dict[str, Any] = {}
    try:
        fields = resolve(CRIBL_STREAM)
    except Exception as exc:  # noqa: BLE001 - a lookup failure is not configured
        logger.warning("Config lookup for cribl-stream failed: %s", type(exc).__name__)
    return [env_var_for(CRIBL_STREAM.id, f) for f in cribl_missing(fields)]


def _missing_splunk() -> List[str]:
    """Self-hosted Splunk's absent fields: either/or (a token, or username and
    password), so not a ``_DESCRIPTOR_GATED`` tuple."""
    try:
        return list(splunk_missing(resolve(SPLUNK)))
    except Exception as exc:  # noqa: BLE001 - a lookup failure is not configured
        logger.warning("Config lookup for splunk failed: %s", type(exc).__name__)
        return ["server_url", "username", "password"]


def _missing_github(integration_id: str = "github") -> List[str]:
    """The github card's (or an instance's) credential for its mode, by the name
    it is saved under."""
    from core.detections import github_auth
    from core.integrations.integration_bridge_service import instance_keys
    from core.integrations.integration_secrets import env_var_for

    names = instance_keys(integration_id) if integration_id != "github" else {}

    def var(field: str) -> str:
        return names.get(field) or env_var_for("github", field)

    try:
        saved = github_auth.fields(integration_id)
        if github_auth.mode(saved) == github_auth.APP:
            return [var(f) for f in github_auth.missing_app_fields(saved)]
        return [] if saved.get("token") else [var("token")]
    except Exception as exc:  # noqa: BLE001 - a lookup failure is not configured
        logger.warning("Config lookup for github failed: %s", type(exc).__name__)
        return [var("token")]


def _missing_gcp_threat_intel() -> List[str]:
    """GTI takes its card's key, else the VirusTotal key the launch falls back to.

    Either/or, so not the placeholder rule: that reads only the nested
    ``VIRUSTOTAL_API_KEY`` and would call a card-only install not set up.
    """
    if get_secret("GCP_THREAT_INTEL_API_KEY") or get_secret("VIRUSTOTAL_API_KEY"):
        return []
    return ["GCP_THREAT_INTEL_API_KEY"]


# The last HTTP error status a remote server answered, by server name: the SDK
# reports any non-2xx as "Server returned an error response", which hides a 401.
_remote_refusals: Dict[str, int] = {}


def _describe(e: BaseException, server_name: Optional[str] = None) -> str:
    """A connect failure as Settings shows it: the runner's own words, else the
    first error inside a task group (the HTTP transports raise one), by type,
    with the HTTP status a remote server refused it with."""
    from core.integrations.mcp.oauth_client import GrantHeld
    from core.platform.log_redaction import safe_summary

    while isinstance(e, BaseExceptionGroup) and e.exceptions:
        e = e.exceptions[0]
    if isinstance(e, GrantHeld):
        if server_name:
            _remote_refusals.pop(server_name, None)
        return safe_summary(str(e))
    msg = str(e) if isinstance(e, RunnerError) else f"{type(e).__name__}: {e}"
    status = _remote_refusals.pop(server_name, None) if server_name else None
    # The status stays visible however long the message is.
    suffix = f" (HTTP {status})" if status else ""
    return safe_summary(msg, 240 - len(suffix)) + suffix


# Declared source -> the last failure this process wrote to its health, so a
# source retried every few seconds on one missing credential writes it once.
_source_health_written: Dict[str, str] = {}


def note_source_health(name: str, ok: bool, error: Optional[str]) -> None:
    """Integration Health for declared source ``name``, keyed ``source-<name>``:
    a connect attempt and its outcome. A repeat of the same failure is skipped."""
    from core.integrations.health import record_test
    from core.sources import integration_id

    if not ok and _source_health_written.get(name) == error:
        return
    _source_health_written[name] = "" if ok else (error or "connect failed")
    record_test(integration_id(name), success=ok, error=None if ok else error)


@dataclass(frozen=True)
class RemoteParams:
    """A remote catalog entry as resolved for one connect."""

    name: str
    url: str
    headers: Dict[str, str]
    # The entry's oauth marker: reads then carry its stored grant (#6678).
    oauth: Optional[Dict[str, str]] = None
    # The entry takes http as well as https (#7371).
    plain_http: bool = False


def _remote_http_client(params: RemoteParams, on_response=()):
    """An HTTP client carrying only the entry's headers, and for an ``oauth``
    entry its stored grant (``oauth_client.provider``).

    ``trust_env`` off, so TLS trust and the proxy come only from what a spawned
    server would get (``ca_bundle_env`` / ``proxy_env``), never from anything
    else in this process's environment (``.netrc``, stray SSL variables). The
    grant's discovery and token requests go out through the same trust, proxy
    and destination guard.
    """
    import httpx2
    from mcp.shared._httpx_utils import (
        MCP_DEFAULT_SSE_READ_TIMEOUT,
        MCP_DEFAULT_TIMEOUT,
    )

    from core.platform.url_safety import guard_request_async

    parts = urlsplit(params.url)
    schemes = ("https", "http") if params.plain_http else ("https",)
    if parts.scheme not in schemes or not parts.hostname:
        # Never the URL itself: it may carry a credential.
        raise ValueError(
            f"{params.name}: url must resolve to an "
            f"{' or '.join(schemes)} URL with a host "
            f"(got scheme {parts.scheme or 'none'!r}"
            f"{', no host' if not parts.hostname else ''})"
        )
    bundle = ca_bundle_env()
    verify: Any = True
    if "SSL_CERT_FILE" in bundle:
        verify = ssl.create_default_context(cafile=bundle["SSL_CERT_FILE"])
    elif "SSL_CERT_DIR" in bundle:
        verify = ssl.create_default_context(capath=bundle["SSL_CERT_DIR"])
    env = proxy_env()

    def var(name: str) -> str:  # lower-case first, as curl and urllib read them
        return env.get(name.lower()) or env.get(name) or ""

    proxy = var(f"{parts.scheme.upper()}_PROXY") or var("ALL_PROXY") or None
    if proxy and urllib.request.proxy_bypass_environment(
        parts.hostname, {"no": var("NO_PROXY")}
    ):
        proxy = None
    if proxy and "://" not in proxy:
        proxy = f"http://{proxy}"

    async def note_refusal(response) -> None:
        if response.status_code >= 400:
            _remote_refusals[params.name] = response.status_code

    _remote_refusals.pop(params.name, None)
    auth = None
    if params.oauth is not None:
        from core.integrations.mcp.oauth_client import provider

        auth = provider(params.name, params.url)
    return httpx2.AsyncClient(
        headers=params.headers,
        auth=auth,
        event_hooks={
            "request": [guard_request_async],
            "response": [note_refusal, *on_response],
        },
        timeout=httpx2.Timeout(MCP_DEFAULT_TIMEOUT, read=MCP_DEFAULT_SSE_READ_TIMEOUT),
        verify=verify,
        proxy=proxy,
        trust_env=False,
    )


@asynccontextmanager
async def open_transport(
    server_params,
    runner: Optional[RunnerServer] = None,
    *,
    recheck: bool = False,
    on_response=(),
):
    """The (read, write) streams to one server: remote, the runner's, or a stdio child's.

    In runner mode this PUTs the server first, so a reconnect also restarts one
    that stopped. ``recheck`` refuses a server disabled since the session opened:
    a reconnect must not start what another process turned off.
    ``on_response`` hooks see every HTTP response (not a stdio child's).
    """
    if isinstance(server_params, RemoteParams):
        from mcp.client.streamable_http import streamable_http_client

        async with _remote_http_client(
            server_params, on_response
        ) as http, streamable_http_client(server_params.url, http_client=http) as (
            read,
            write,
        ):
            yield read, write
        return
    if runner is None:
        async with stdio_client(server_params) as (read, write):
            yield read, write
        return
    if recheck and not runner.enabled():
        raise RunnerError(f"{runner.name} is disabled")
    await runner.start()
    async with runner.streams(on_response) as (read, write):
        yield read, write


def _blob_part(item: Any) -> Optional[Dict[str, Any]]:
    """An embedded resource carrying a blob (#7656), kept whole: its mime type,
    name and base64 bytes as the SDK holds them, never ``str()``-ed."""
    resource = getattr(item, "resource", None)
    blob = getattr(resource, "blob", None)
    if not isinstance(blob, str):
        return None
    uri = str(getattr(resource, "uri", "") or "")
    mime = getattr(resource, "mime_type", None) or getattr(resource, "mimeType", None)
    meta = getattr(resource, "meta", None) or getattr(item, "meta", None) or {}
    name = (meta.get("name") if isinstance(meta, dict) else None) or (
        uri.rstrip("/").rsplit("/", 1)[-1] or "capture"
    )
    return {
        "type": "resource",
        "uri": uri,
        "mime_type": mime,
        "name": name,
        "blob": blob,
    }


def _annotate_span(span: Any, url: Optional[str], session_id: Optional[str]) -> None:
    """``server.address``/``server.port`` and ``mcp.session.id``, HTTP only."""
    if span is None:
        return
    try:
        parts = urlsplit(url or "")
        if parts.hostname:
            span.set_attribute("server.address", parts.hostname)
            port = parts.port or {"https": 443, "http": 80}.get(parts.scheme)
            if port:
                span.set_attribute("server.port", port)
        if url and session_id:
            span.set_attribute("mcp.session.id", session_id)
    except Exception:  # noqa: BLE001 - telemetry never fails a tool call
        pass


def _current(span: Any):
    """``span`` as the current span, for the SDK's own ``MCP send`` span to nest
    under. The SDK writes that span's ``traceparent`` into ``params._meta``
    (SEP-414), replacing any ``meta`` passed in, and sends none untraced."""
    try:
        from opentelemetry import trace

        if span is not None and span.get_span_context().is_valid:
            return trace.use_span(span, end_on_exit=False)
    except Exception:  # noqa: BLE001 - no SDK, or a no-op span
        pass
    return contextlib.nullcontext()


class PersistentServerSession:
    """Manages a persistent connection to an MCP server."""

    def __init__(
        self, server_name: str, server_params, runner: Optional[RunnerServer] = None
    ):
        self.server_name = server_name
        self.server_params = server_params
        self.runner = runner
        self.session: Optional[ClientSession] = None
        self.read_stream = None
        self.write_stream = None
        self.transport_context = None
        self.session_context = None
        # The task holding the transport and session open (see _open).
        self._holder: Optional[asyncio.Task] = None
        self._closing = asyncio.Event()
        self.is_connected = False
        self.last_error: Optional[str] = None
        self.lock = asyncio.Lock()
        # The server's mcp-session-id for the open transport; new on each reconnect.
        self.mcp_session_id: Optional[str] = None
        # Digest of the saved settings it was started with (MCPClient._settings_digest).
        self.settings: Optional[str] = None
        # Set when a POST carrying our session id got a 404: the server no longer
        # knows the session and never handled the request (MCP session management).
        self.session_lost = False

    @property
    def url(self) -> Optional[str]:
        """The streamable-HTTP endpoint, or None for a stdio child."""
        if isinstance(self.server_params, RemoteParams):
            return self.server_params.url
        if self.runner is not None:
            return self.runner.mcp_url
        return None

    async def connect(self) -> bool:
        """Establish persistent connection to the server."""
        async with self.lock:
            if self.is_connected and self.session:
                return True

            try:
                await self._open()
                logger.info(
                    f"✓ Established persistent connection to {self.server_name}"
                )
                return True

            except Exception as e:
                # The runner's own words, so Settings shows why it refused.
                self.last_error = _describe(e, self.server_name)
                logger.error(
                    f"Failed to connect to {self.server_name}: {self.last_error}"
                )
                await self._cleanup()
                return False

    async def _open(self, recheck: bool = False) -> None:
        """Open transport and session (must be called with lock held).

        Held open by a task of its own, which also closes them: the transport's
        task groups must exit in the task, and the order, they were entered in,
        and sessions are opened by one request and closed by another, or all
        at once by ``close_all``.
        """
        ready = asyncio.get_running_loop().create_future()
        closing = asyncio.Event()
        self.mcp_session_id = None

        async def note_session(response) -> None:
            # Not the GET stream, nor an initialize POST (no session id yet).
            request = response.request
            if (
                response.status_code == 404
                and request.method == "POST"
                and self.mcp_session_id
                and request.headers.get("mcp-session-id") == self.mcp_session_id
            ):
                self.session_lost = True
            if sid := response.headers.get("mcp-session-id"):
                self.mcp_session_id = sid

        async def hold():
            try:
                async with open_transport(
                    self.server_params,
                    self.runner,
                    recheck=recheck,
                    on_response=[note_session],
                ) as (read, write), ClientSession(read, write) as session:
                    await session.initialize()
                    self.session = session
                    ready.set_result(None)
                    await closing.wait()
            except BaseException as e:  # noqa: BLE001 - handed to the opener
                if ready.done():
                    logger.debug("MCP session to %s ended: %s", self.server_name, e)
                elif isinstance(e, asyncio.CancelledError):
                    ready.cancel()
                else:
                    ready.set_exception(e)
            finally:
                self.is_connected = False

        self._closing = closing
        self._holder = asyncio.create_task(hold())
        await ready
        self.is_connected = True

    async def disconnect(self):
        """Disconnect from the server."""
        async with self.lock:
            await self._cleanup()

    async def _cleanup(self):
        """Internal cleanup method (must be called with lock held)."""
        holder, self._holder = self._holder, None
        if holder is not None:
            self._closing.set()
            try:
                await asyncio.wait_for(holder, timeout=10)  # hold() never raises
            except asyncio.TimeoutError:
                logger.warning("Closing %s timed out", self.server_name)
        try:
            if self.session_context:
                try:
                    await self.session_context.__aexit__(None, None, None)
                except Exception:
                    pass

            if self.transport_context:
                try:
                    await self.transport_context.__aexit__(None, None, None)
                except Exception:
                    pass

            self.session = None
            self.session_context = None
            self.transport_context = None
            self.read_stream = None
            self.write_stream = None
            self.is_connected = False

        except Exception as e:
            logger.debug(f"Error during cleanup of {self.server_name}: {e}")

    async def call_tool(
        self, tool_name: str, arguments: Dict[str, Any], span: Any = None
    ) -> Dict[str, Any]:
        """Call a tool using the persistent session.

        ``span`` (the ``mcp.call_tool`` span) gets the server's address and
        session id, and is current for the SDK call (see ``_current``).
        """
        async with self.lock:
            if not self.is_connected or not self.session:
                # Try to reconnect
                logger.warning(
                    f"Session not connected for {self.server_name}, attempting to reconnect..."
                )
                if not await self._reconnect_internal():
                    raise ConnectionError(f"Failed to connect to {self.server_name}")

            # Read now: a reconnect above has a new session id.
            _annotate_span(span, self.url, self.mcp_session_id)
            try:
                self.session_lost = False
                try:
                    with _current(span):
                        result = await self.session.call_tool(tool_name, arguments)
                except Exception as e:
                    if not self.session_lost:
                        raise
                    # 404 for our session: the tool never ran, so send it once
                    # more on a new session. A second failure is raised as is.
                    logger.warning(
                        f"Session for {self.server_name} expired ({e}); reconnecting to retry {tool_name}"
                    )
                    if not await self._reconnect_internal():
                        raise ConnectionError(
                            f"Failed to connect to {self.server_name}"
                        ) from e
                    _annotate_span(span, self.url, self.mcp_session_id)
                    with _current(span):
                        result = await self.session.call_tool(tool_name, arguments)

                # Convert result to dictionary
                content_list = []
                for content_item in result.content:
                    blob = _blob_part(content_item)
                    if blob is not None:
                        content_list.append(blob)
                    elif hasattr(content_item, "text"):
                        content_list.append({"type": "text", "text": content_item.text})
                    elif hasattr(content_item, "type"):
                        content_list.append(
                            {"type": str(content_item.type), "text": str(content_item)}
                        )
                    else:
                        content_list.append({"type": "text", "text": str(content_item)})

                # A typed failure's {kind, owner?, detail} (#6340); read only from
                # servers whose kinds Vigil trusts (mcp_tools._typed).
                structured = getattr(result, "structured_content", None)
                return {
                    "error": result.is_error,
                    "content": content_list,
                    **(
                        {"structuredContent": structured}
                        if result.is_error and structured
                        else {}
                    ),
                }

            except Exception as e:
                logger.error(
                    f"Tool call failed for {self.server_name}.{tool_name}: {e}"
                )
                # Mark as disconnected and try to reconnect on next call
                self.is_connected = False
                raise

    async def _reconnect_internal(self) -> bool:
        """Internal reconnect (must be called with lock held)."""
        await self._cleanup()
        return await self._connect_internal()

    async def _connect_internal(self) -> bool:
        """Internal connect (must be called with lock held)."""
        try:
            await self._open(recheck=True)
            return True

        except Exception as e:
            logger.error(f"Reconnect failed for {self.server_name}: {e}")
            await self._cleanup()
            return False


class MCPClient:
    """Client for connecting to MCP servers and using their tools with persistent connections."""

    def __init__(self, mcp_service: MCPService):
        """
        Initialize MCP client with persistent connection support.

        Args:
            mcp_service: MCPService instance for managing server processes
        """
        self.mcp_service = mcp_service
        self.persistent_sessions: Dict[str, PersistentServerSession] = {}
        self.tools_cache: Dict[str, List[Dict]] = {}
        self._connection_locks: Dict[str, threading.Lock] = (
            {}
        )  # Locks per server to prevent concurrent connections
        # Populated by connect_to_server — string reason on failure, and a
        # structured list of env var names when credentials are missing.
        self.last_errors: Dict[str, str] = {}
        self.last_missing_credentials: Dict[str, List[str]] = {}
        # Servers held back because the install has not set them up (rules not
        # fetched), keyed to the reason. Retried once that clears.
        self.last_setup_required: Dict[str, str] = {}
        # One settings check-and-restart per server at a time.
        self._settings_locks: Dict[str, asyncio.Lock] = {}

    async def connect_to_server(
        self,
        server_name: str,
        persistent: bool = True,
        skip_enabled_check: bool = False,
    ) -> bool:
        """Connect, and for a declared source write its Integration Health
        (``source-<name>``) with the outcome. See ``_connect_to_server``."""
        server = self.mcp_service.servers.get(server_name)
        if not getattr(server, "source", False):
            return await self._connect_to_server(
                server_name, persistent, skip_enabled_check
            )
        session = self.persistent_sessions.get(server_name)
        was_live = bool(
            session and session.is_connected and server_name in self.tools_cache
        )
        ok = await self._connect_to_server(server_name, persistent, skip_enabled_check)
        if ok and was_live:
            return ok  # nothing was attempted
        missing = self.last_missing_credentials.get(server_name)
        error = self.last_errors.get(server_name)
        if missing:
            # Name the field the file declares, beside the key that holds it.
            fields = {
                credential_key(server_name, f): f
                for f in TEMPLATE.findall(" ".join(server.headers.values()))
            }
            error = "missing credential: " + ", ".join(
                f"{fields.get(k, k)} ({k})" for k in missing
            )
        if ok or error:  # else switched off: no attempt
            await asyncio.to_thread(note_source_health, server_name, ok, error)
        return ok

    async def _connect_to_server(
        self,
        server_name: str,
        persistent: bool = True,
        skip_enabled_check: bool = False,
    ) -> bool:
        """
        Connect to an MCP server, cache its tools, and optionally maintain persistent connection.

        Only connects if the server is enabled in the MCP service, unless
        ``skip_enabled_check`` is set for a temporary pre-enable probe. On failure, the
        exception message is recorded on ``self.last_errors[server_name]`` so the
        Settings → MCP UI can surface *why* a connection failed (missing binary,
        credentials, package not installed) instead of a generic "Failed to connect".

        A server that is already connected returns here without calling ``list_tools``.
        Callers that need a fresh handshake have to list tools on that session themselves.

        Args:
            server_name: Name of the server to connect to
            persistent: If True, maintain persistent connection for reuse
            skip_enabled_check: Probe a disabled server anyway. The disabled
                return below records no error, so a test would look like a
                silent failure that never contacted the process.

        Returns:
            True if successful, False otherwise
        """
        # Clear any stale state from a prior attempt so the UI always
        # reflects the most recent connect.
        self.last_errors.pop(server_name, None)
        self.last_missing_credentials.pop(server_name, None)
        self.last_setup_required.pop(server_name, None)

        if not MCP_AVAILABLE:
            logger.error("MCP SDK not available")
            self.last_errors[server_name] = "MCP SDK not installed in the backend venv"
            return False

        if server_name not in self.mcp_service.servers:
            logger.error(f"Unknown server: {server_name}")
            self.last_errors[server_name] = "Server not present in the MCP catalog"
            return False

        # Skip disabled servers. A pre-enable probe sets skip_enabled_check
        # so this return — False with no last_error — is not the test result.
        if not skip_enabled_check and not self.mcp_service.is_server_enabled(
            server_name
        ):
            logger.debug(f"Server {server_name} is disabled, skipping connection")
            return False

        # Check if already connected with cached tools
        if server_name in self.persistent_sessions and server_name in self.tools_cache:
            if self.persistent_sessions[server_name].is_connected:
                logger.debug(f"Already connected to {server_name}")
                return True

        # Setup gate: a server with nothing to serve until the install fetches
        # it (security-detections' rules) is not spawned. Like the credential
        # gate below, this is a state to show, not an error to record.
        needs = self.setup_required(server_name)
        if needs:
            self.last_setup_required[server_name] = needs
            if (
                getattr(self.mcp_service.servers[server_name], "oauth", None)
                is not None
            ):
                # A read that was not made, with its reason (source health too).
                self.last_errors[server_name] = needs
            logger.info("MCP server %s not set up: %s", server_name, needs)
            return False

        server = self.mcp_service.servers[server_name]

        # Credential gate: if the server declared ${VAR} placeholders in
        # its catalog entry and those env vars resolve empty,
        # short-circuit without spawning a child. This is dormancy by
        # design — per #124's conclusion, pre-configuration is not a
        # failure. The UI's existing "Not Configured" treatment takes
        # over once it sees connected=false + a missing_credentials list.
        missing = self._missing_credentials_for(server)
        if missing:
            msg = f"missing credentials: {', '.join(missing)}"
            self.last_errors[server_name] = msg
            self.last_missing_credentials[server_name] = missing
            logger.info(
                "MCP server %s dormant — waiting on env vars: %s",
                server_name,
                ", ".join(missing),
            )
            return False

        try:
            # In the runner when MCP_RUNNER_URL is set; server_params then unused.
            runner = self._runner_for(server_name)

            # Create stdio server parameters. stdio_client merges this env over
            # a six-name allowlist (HOME, PATH, ...), so the child gets exactly
            # what stdio_env builds and nothing else from the backend. Built here
            # so a setting changed since the catalog loaded is picked up.
            server_params = None
            # Read before the start, so a save racing it is caught next call.
            settings = await asyncio.to_thread(self._settings_digest, server_name)
            if server.url:
                url, headers = await asyncio.to_thread(
                    self.mcp_service.remote_target, server
                )
                server_params = RemoteParams(
                    server_name, url, headers, server.oauth, server.plain_http
                )
            elif runner is None:
                env = await asyncio.to_thread(
                    stdio_env, server, str(self.mcp_service.project_root)
                )
                server_params = StdioServerParameters(
                    command=server.command, args=server.args, env=env
                )

            if persistent:
                # Create persistent session
                if server_name not in self.persistent_sessions:
                    self.persistent_sessions[server_name] = PersistentServerSession(
                        server_name, server_params, runner
                    )
                elif runner is None:
                    # A reconnect spawns with the env as resolved now.
                    self.persistent_sessions[server_name].server_params = server_params

                # Connect. The session logs and swallows the spawn error;
                # keep it on last_errors so a probe can report it.
                if not await self.persistent_sessions[server_name].connect():
                    err = self.persistent_sessions[server_name].last_error
                    if err:
                        self.last_errors[server_name] = err
                    return False
                self.persistent_sessions[server_name].settings = settings

                # Get tools from the persistent session
                session = self.persistent_sessions[server_name].session
                tools_result = await session.list_tools()

            else:
                # Temporary connection just to get tools
                try:
                    async with open_transport(server_params, runner) as (
                        read_stream,
                        write_stream,
                    ):
                        async with ClientSession(read_stream, write_stream) as session:
                            await session.initialize()
                            tools_result = await session.list_tools()
                finally:
                    # A probe of a disabled server, or a lazy learn of its tools
                    # with no session here, leaves nothing running it started.
                    if (
                        runner is not None
                        and runner.last_action in ("started", "restarted")
                        and (
                            not self.mcp_service.is_server_enabled(server_name)
                            or server_name not in self.persistent_sessions
                        )
                    ):
                        await runner.stop()

            # Cache tools
            self.tools_cache[server_name] = []
            for tool in tools_result.tools:
                # Annotations are hints: a destructiveHint only tightens a
                # stored class (core/response/ceiling.py), never loosens one.
                annotations = getattr(tool, "annotations", None)
                self.tools_cache[server_name].append(
                    {
                        "name": tool.name,
                        "description": tool.description or "",
                        "inputSchema": tool.input_schema,
                        "annotations": (
                            annotations.model_dump(by_alias=True, exclude_none=True)
                            if annotations is not None
                            else None
                        ),
                    }
                )

            logger.info(
                f"Connected to {server_name}, found {len(self.tools_cache[server_name])} tools"
            )
            self._warn_unmatched_bindings(server_name)
            return True

        except Exception as e:
            # Preserve the exception text so the UI can surface the real
            # reason (e.g. "FileNotFoundError: uvx", "ModuleNotFoundError:
            # mcp", "missing env var GITHUB_TOKEN") instead of a
            # generic "Failed to connect".
            self.last_errors[server_name] = _describe(e, server_name)
            logger.error(
                f"Failed to connect to {server_name}: {self.last_errors[server_name]}"
            )
            return False

    def _warn_unmatched_bindings(self, server_name: str) -> None:
        """Warn when this server has bindings and reports none of their tools
        (#6500); a server with no bindings stays quiet."""
        from core.integrations import bindings

        if server_name == bindings.VIGIL:
            return
        try:
            bound = [b for b in bindings.merged().values() if b.server == server_name]
        except Exception as exc:  # noqa: BLE001 - never fail a connect over this
            logger.debug("bindings not read for %s: %s", server_name, exc)
            return
        if not bound:
            return
        tools = self.tools_cache.get(server_name, [])
        reported = {bindings.catalogue_name(server_name, t["name"]) for t in tools}
        if not any(b.tool in reported for b in bound):
            logger.warning(
                "%s reported %d tools and none of its %d bindings matches one; "
                "bind its tools in Settings → Limits & autonomy",
                server_name,
                len(tools),
                len(bound),
            )

    def _runner_for(self, server_name: str) -> Optional[RunnerServer]:
        """The runner serving ``server_name``, or None for a stdio child or a
        remote entry, which this process reaches itself."""
        server = self.mcp_service.servers.get(server_name)
        if server is not None and server.url:
            return None
        url = runner_url(server_name)
        if url is None:
            return None
        service = self.mcp_service
        return RunnerServer(
            url,
            server_name,
            env=lambda: self._runner_env(server_name),
            enabled=lambda: service.is_server_enabled(server_name),
            # The runner launches the base's catalogue server, not its descriptor id.
            of=launched_server(getattr(server, "instance_of", None) or ""),
        )

    def _runner_env(self, server_name: str) -> Dict[str, str]:
        # Every process sharing the runner must send the same env, or each PUT
        # restarts the server the others use: rule paths come from the saved
        # sources (setup_required refreshes them), not this process's copy.
        self.setup_required(server_name)
        # Settings saved since the catalogue loaded, spliced into env and args.
        self.mcp_service.refresh_launch(server_name)
        # Looked up at each start: reload_server_configs replaces the entry.
        return runner_env(self.mcp_service.servers[server_name])

    def _settings_digest(self, server_name: str) -> Optional[str]:
        """Digest of the saved settings a spawned server starts with, or None for
        a remote entry, whose URL and headers are resolved at each connect."""
        server = self.mcp_service.servers.get(server_name)
        if server is None or server.url:
            return None
        env = json.dumps(self._runner_env(server_name), sort_keys=True)
        return hashlib.sha256(env.encode()).hexdigest()

    async def _restart_if_settings_changed(self, server_name: str) -> bool:
        """Reconnect a live session whose saved settings changed since it started.

        A spawned server reads them from its env, set only at a start: without
        this, a narrowed setting (Security Lake's Regions Returning Rows, a
        revoked credential) would not apply to an open session. In the runner
        the reconnect's PUT restarts the shared server with the new env. False
        when the session could not be brought to the saved settings.
        """
        lock = self._settings_locks.setdefault(server_name, asyncio.Lock())
        async with lock:
            session = self.persistent_sessions.get(server_name)
            if session is None:
                return True
            current = await asyncio.to_thread(self._settings_digest, server_name)
            if current == session.settings:
                return True
            logger.info("Settings of %s changed; reconnecting it", server_name)
            # Not disconnect_from_server: in the runner that stops the server for
            # every process, where the reconnect's PUT restarts it in place.
            del self.persistent_sessions[server_name]
            self.tools_cache.pop(server_name, None)
            await session.disconnect()
            return await self.connect_to_server(server_name, persistent=True)

    def _missing_credentials_for(self, server) -> List[str]:
        # Resolves through the owner's fields and get_secret, so a credential
        # saved via the integration wizard does not read as dormant.
        if getattr(server, "instance_of", None):
            return self._missing_instance_credentials(server)
        if getattr(server, "name", None) == CROWDSTRIKE.id:
            return _missing_crowdstrike()
        if getattr(server, "name", None) == CRIBL_STREAM.id:
            return _missing_cribl()
        if getattr(server, "name", None) == "splunk-selfhosted":
            return _missing_splunk()
        if getattr(server, "name", None) == "gcp-threat-intel":
            return _missing_gcp_threat_intel()
        if getattr(server, "name", None) == "github":
            return _missing_github()
        gated = _DESCRIPTOR_GATED.get(getattr(server, "name", None))
        if gated:
            descriptor, required = gated
            try:
                return list(missing_fields(resolve(descriptor), *required))
            except Exception as exc:  # noqa: BLE001
                # A DB or decrypt failure must not read as configured.
                logger.warning(
                    "Config lookup for %s failed: %s", server.name, type(exc).__name__
                )
                return list(required)
        required = getattr(server, "required_env_vars", None) or []
        # The owner's saved fields answer first, as at substitution, so a
        # non-secret saved on the card (Okta's domain, Splunk MCP's URL) counts.
        owned = owned_values(server.name) if required else {}
        return [var for var in required if not owned.get(var) and not get_secret(var)]

    def _missing_instance_credentials(self, server) -> List[str]:
        """An instance's gate (#5353): its base's, read under the instance's id."""
        from core.integrations._base.descriptor import get_descriptor
        from core.integrations.integration_bridge_service import instance_keys

        base, name = server.instance_of, server.name
        if launched_server(base) == "github":
            return _missing_github(name)
        descriptor = get_descriptor(base)
        own = instance_keys(name)
        try:
            fields = resolve(descriptor, name) if descriptor else {}
        except Exception as exc:  # noqa: BLE001 - a lookup failure is not configured
            logger.warning("Config lookup for %s failed: %s", name, type(exc).__name__)
            fields = {}
        if base == CRIBL_STREAM.id:
            return [own.get(f, f) for f in cribl_missing(fields)]
        if base == SPLUNK.id:
            return [own.get(f, f) for f in splunk_missing(fields)]
        gated = _DESCRIPTOR_GATED.get(launched_server(base) or "")
        if gated:
            return [own.get(f, f) for f in missing_fields(fields, *gated[1])]
        by_key = {key: field for field, key in own.items()}
        return [
            var
            for var in server.required_env_vars
            if not fields.get(by_key.get(var, "")) and not get_secret(var)
        ]

    def setup_required(self, server_name: str) -> Optional[str]:
        """Why ``server_name`` is not set up yet, or None (see ``MCPService``)."""
        return self.mcp_service.setup_required(server_name)

    def was_dialled(self, server_name: str) -> bool:
        """Whether this process has tried to connect ``server_name`` at all.

        With eager connect off a server is only dialled on first use, so one
        nothing has used yet is waiting, not down.
        """
        return (
            server_name in self.persistent_sessions
            or server_name in self.last_errors
            or server_name in self.last_missing_credentials
        )

    def held_for_setup(self, server_name: str) -> bool:
        """Whether the last connect of ``server_name`` stopped at the setup gate."""
        return server_name in self.last_setup_required

    def get_missing_credentials(self, server_name: str) -> Optional[List[str]]:
        """Return the list of unset required env vars from the last connect."""
        return self.last_missing_credentials.get(server_name)

    def get_last_error(self, server_name: str) -> Optional[str]:
        """Return the most recent connect-failure reason for a server, if any."""
        return self.last_errors.get(server_name)

    async def list_tools(
        self, server_name: Optional[str] = None
    ) -> Dict[str, List[Dict]]:
        """
        List available tools from MCP servers.

        Args:
            server_name: Optional server name to list tools from. If None, lists from all servers.

        Returns:
            Dictionary mapping server names to lists of tool definitions
        """
        if not MCP_AVAILABLE:
            return {}

        tools = {}

        if server_name:
            if server_name in self.tools_cache:
                tools[server_name] = self.tools_cache[server_name]
            else:
                # Try to connect and get tools
                if await self.connect_to_server(server_name):
                    tools[server_name] = self.tools_cache.get(server_name, [])
        else:
            # List tools from all servers
            for name in self.mcp_service.list_servers():
                if name in self.tools_cache:
                    tools[name] = self.tools_cache[name]
                else:
                    # Try to connect
                    if await self.connect_to_server(name):
                        tools[name] = self.tools_cache.get(name, [])

        return tools

    async def call_tool(
        self,
        server_name: str,
        tool_name: str,
        arguments: Dict[str, Any],
        timeout: float = 30.0,
        skip_enabled_check: bool = False,
    ) -> Dict[str, Any]:
        """
        Call a tool on an MCP server using persistent connection with timeout.

        Args:
            server_name: Name of the server
            tool_name: Name of the tool to call
            arguments: Tool arguments
            timeout: Timeout in seconds (default: 30)
            skip_enabled_check: For a probe of a disabled server, as in
                ``connect_to_server``

        Returns:
            Tool result dictionary
        """
        import json as _json
        import time as _time

        if not MCP_AVAILABLE:
            return {
                "error": "MCP SDK not available",
                "content": [{"type": "text", "text": "MCP SDK not available"}],
            }

        if server_name not in self.mcp_service.servers:
            return {
                "error": f"Unknown server: {server_name}",
                "content": [{"type": "text", "text": f"Unknown server: {server_name}"}],
                "observed": "unavailable",
            }

        # Read from the shared file on every call: a switch-off saved by another
        # worker must stop this worker's open session too, not only new connects.
        if not skip_enabled_check and not self.mcp_service.is_server_enabled(
            server_name
        ):
            return {
                "error": True,
                "content": [{"type": "text", "text": f"{server_name} is disabled"}],
                "observed": "unavailable",
            }

        # A grant that is gone or refused: no request goes out, and an open
        # session is dropped so its reconnect does not try one either.
        if getattr(self.mcp_service.servers[server_name], "oauth", None) is not None:
            held = await asyncio.to_thread(self.setup_required, server_name)
            if held:
                self.last_setup_required[server_name] = held
                self.last_errors[server_name] = held
                if getattr(self.mcp_service.servers[server_name], "source", False):
                    await asyncio.to_thread(
                        note_source_health, server_name, False, held
                    )
                session = self.persistent_sessions.pop(server_name, None)
                self.tools_cache.pop(server_name, None)
                if session is not None:
                    await session.disconnect()
                return {
                    "error": True,
                    "content": [{"type": "text", "text": f"{server_name}: {held}"}],
                    "observed": "unavailable",
                }

        # OTEL span for transport-level MCP call
        _mcp_span = None
        _mcp_t0 = _time.monotonic()
        try:
            from opentelemetry.trace import SpanKind
            from opentelemetry.trace import StatusCode as _SC

            from core.telemetry import get_tracer

            _mcp_tracer = get_tracer("vigil.core.integrations.mcp.client")
            _mcp_span = _mcp_tracer.start_span(
                "mcp.call_tool",
                kind=SpanKind.CLIENT,
                attributes={
                    "mcp.server.name": server_name,
                    "mcp.transport": (
                        "streamable-http"
                        if self.mcp_service.servers[server_name].url
                        or runner_url(server_name)
                        else "stdio"
                    ),
                    "vigil.tool.name": tool_name,
                    "mcp.method.name": "tools/call",
                    "gen_ai.tool.name": tool_name,
                    "vigil.tool.input_size": len(_json.dumps(arguments, default=str)),
                },
            )
        except Exception:
            _SC = None

        # Ensure we have a persistent session
        if server_name not in self.persistent_sessions:
            logger.info(f"Creating persistent connection to {server_name}...")
            if not await self.connect_to_server(server_name, persistent=True):
                needs = self.last_setup_required.get(server_name)
                _err = {
                    "error": True,
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"{server_name}: {needs}"
                                if needs
                                and getattr(
                                    self.mcp_service.servers[server_name], "oauth", None
                                )
                                is not None
                                else (
                                    f"{server_name} is not set up: {needs}"
                                    if needs
                                    else f"Failed to connect to server: {server_name}"
                                )
                            ),
                        }
                    ],
                    "observed": "unavailable",
                }
                try:
                    if _mcp_span is not None:
                        _mcp_span.set_attribute("vigil.tool.success", False)
                        _mcp_span.end()
                except Exception:
                    pass
                return _err

        try:
            current = await self._restart_if_settings_changed(server_name)
        except Exception as e:  # noqa: BLE001 - fail closed, never the stale session
            logger.error("Could not check the settings of %s: %s", server_name, e)
            current = False
        if not current:
            if _mcp_span is not None:
                _mcp_span.end()
            return {
                "error": True,
                "content": [
                    {
                        "type": "text",
                        "text": f"{server_name} could not restart with its saved settings: "
                        + (self.last_errors.get(server_name) or "connect failed"),
                    }
                ],
                "observed": "unavailable",
            }

        persistent_session = self.persistent_sessions[server_name]

        async def _call_tool_persistent():
            try:
                return await persistent_session.call_tool(
                    tool_name, arguments, span=_mcp_span
                )
            except Exception as e:
                logger.error(f"Error in tool call {tool_name} on {server_name}: {e}")
                raise

        try:
            # Apply timeout
            result = await asyncio.wait_for(_call_tool_persistent(), timeout=timeout)
            is_err = bool(result.get("error")) if isinstance(result, dict) else False
            if is_err:
                _detail = next(
                    (c["text"] for c in result.get("content") or [] if c.get("text")),
                    "",
                )[:200]
                logger.warning(
                    "Tool call %s.%s returned an error: %s",
                    server_name,
                    tool_name,
                    _detail,
                )
            try:
                if _mcp_span is not None:
                    _mcp_span.set_attribute("vigil.tool.success", not is_err)
                    if is_err and _SC is not None:
                        _mcp_span.set_status(_SC.ERROR, _detail)
                    _mcp_span.set_attribute(
                        "vigil.tool.output_size", len(_json.dumps(result, default=str))
                    )
                    _mcp_span.set_attribute(
                        "vigil.tool.duration_ms",
                        round((_time.monotonic() - _mcp_t0) * 1000, 1),
                    )
                    _mcp_span.end()
            except Exception:
                pass
            return result
        except asyncio.TimeoutError:
            logger.error(
                f"Tool call {tool_name} on {server_name} timed out after {timeout}s"
            )
            try:
                if _mcp_span is not None and _SC is not None:
                    _mcp_span.set_attribute("vigil.tool.success", False)
                    _mcp_span.set_status(_SC.ERROR, f"Timeout after {timeout}s")
                    _mcp_span.end()
            except Exception:
                pass
            return {
                "error": True,
                "content": [
                    {
                        "type": "text",
                        "text": f"Tool call timed out after {timeout} seconds. The MCP server may not be responding.",
                    }
                ],
                "observed": "timeout",
            }
        except Exception as e:
            logger.error(f"Error calling tool {tool_name} on {server_name}: {e}")
            try:
                if _mcp_span is not None:
                    _mcp_span.set_attribute("vigil.tool.success", False)
                    _mcp_span.end()
            except Exception:
                pass
            # Only a session that could not be (re)connected is observed; any
            # other raise says nothing of whose it is (#6340).
            return {
                "error": True,
                "content": [{"type": "text", "text": f"Error: {str(e)}"}],
                **(
                    {"observed": "unavailable"}
                    if isinstance(e, ConnectionError)
                    else {}
                ),
            }

    async def disconnect_from_server(self, server_name: str) -> bool:
        """
        Disconnect from a specific MCP server.

        In runner mode this also stops it there, for every process using it:
        only disable and restart call this, never a client's own shutdown.

        Args:
            server_name: Name of the server to disconnect from

        Returns:
            True if successful, False otherwise
        """
        ok = True
        if server_name in self.persistent_sessions:
            try:
                await self.persistent_sessions[server_name].disconnect()
                del self.persistent_sessions[server_name]
                logger.info(f"Disconnected from {server_name}")
            except Exception as e:
                logger.error(f"Error disconnecting from {server_name}: {e}")
                ok = False
        runner = (
            self._runner_for(server_name)
            if server_name in self.mcp_service.servers
            else None
        )
        if runner is not None:
            try:
                await runner.stop()
            except Exception as e:
                logger.error("Could not stop %s in the MCP runner: %s", server_name, e)
                ok = False
        return ok

    def get_connection_status(self) -> Dict[str, bool]:
        """
        Get connection status for all servers.

        Returns:
            Dictionary mapping server names to connection status
        """
        status = {}
        for server_name in self.mcp_service.list_servers():
            if server_name in self.persistent_sessions:
                status[server_name] = self.persistent_sessions[server_name].is_connected
            else:
                status[server_name] = False
        return status

    async def close_all(self):
        """Close all persistent MCP server connections and clear cache."""
        logger.info("Closing all MCP server connections...")

        # Disconnect all persistent sessions sequentially to avoid context issues
        for server_name in list(self.persistent_sessions.keys()):
            try:
                await self.persistent_sessions[server_name].disconnect()
                logger.info(f"Disconnected from {server_name}")
            except Exception as e:
                logger.error(f"Error disconnecting from {server_name}: {e}")

        # Clear all state
        self.persistent_sessions.clear()
        self.tools_cache.clear()

        logger.info("All MCP connections closed")


# An MCPClient owns persistent sessions (stdio children) that only its creator closes, so
# exactly one may exist per process. The owner builds it and installs it here.
_process_client: Optional[MCPClient] = None


def build_mcp_client() -> Optional[MCPClient]:
    """Build a client, or None when the MCP SDK is not installed."""
    if not MCP_AVAILABLE:
        logger.error("MCP SDK not available. Install with: pip install mcp")
        return None
    return MCPClient(MCPService())


def set_process_mcp_client(client: Optional[MCPClient]) -> None:
    global _process_client
    _process_client = client


# None until an owner (the API lifespan, daemon startup) has installed a client.
def process_mcp_client() -> Optional[MCPClient]:
    return _process_client
