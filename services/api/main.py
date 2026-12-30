"""
FastAPI Backend for Vigil SOC Web Application

Main application entry point for the REST API server.
"""

import asyncio
import base64
import hashlib
import json
import logging
import os
import stat
import sys
from contextlib import asynccontextmanager
from html.parser import HTMLParser
from pathlib import Path

# Add the repo root to sys.path so `core.*` and `services.*` resolve whether
# the app is launched as `services.api.main:app` or imported directly. This
# file lives at services/api/main.py, so the repo root is three parents up.
_repo_root = Path(__file__).resolve().parents[2]
project_root = str(_repo_root)
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from core.config import get_settings, validate_settings_or_exit

validate_settings_or_exit()

import fastapi_offline
from fastapi import Depends, FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from starlette.exceptions import HTTPException as StarletteHTTPException

from core.auth import (
    break_glass,
    key_age,
    mfa_coverage,
    password_validator,
    token_expiry,
    token_policy,
    token_unused,
)
from core.auth.auth_cookies import warn_if_cookie_insecure_in_production
from core.auth.bootstrap_code import announce_setup_code
from core.auth.key_ring import adopt_when_ready
from core.auth.medic_notices import register as register_medic_notices
from core.auth.permissions import hidden_identity_gate
from core.cases.indicator_notices import register as register_indicator_notices
from core.cases.run_retry import register as register_budget_notice
from core.cases.slack_thread import register as register_chat_delivery
from core.kev import register as register_kev_notice
from core.platform.monitoring import (
    get_metrics_response,
    init_sentry,
    require_metrics_token,
)
from core.response.containment import register as register_ceiling_cap
from core.storage.connection import MissingPostgresPasswordError
from core.telemetry import configure_logging, init_telemetry
from core.version import __version__
from services.api.discovery import mount_routers
from services.api.errors import register_exception_handlers
from services.api.middleware.auth import get_current_active_user
from services.api.middleware.csrf import (
    CSRFMiddleware,
    refuse_unsafe_csrf_in_production,
)
from services.api.middleware.rate_limit import limiter
from services.api.middleware.security_headers import (
    DEFAULT_CSP,
    SecurityHeadersMiddleware,
    _augment_csp_with_origins,
)

# Single source of truth for the "require an authenticated active user"
# dependency. Applied to every non-public /api/* router below so that any
# new endpoint added under a protected router inherits auth by default.
# Endpoints that must stay public (auth, inbound webhooks, health) are left
# off the dependency.
AUTH_DEPENDENCY = [Depends(get_current_active_user)]
# After it, the hidden-identity gate on the same caller (#6993).
GATE_DEPENDENCY = [Depends(hidden_identity_gate(get_current_active_user))]


# Initialize telemetry before creating the FastAPI app so instrumentation
# is registered before the first request handler is defined.
configure_logging("INFO")
try:
    init_telemetry("vigil-backend")
except Exception as _tel_err:
    logging.getLogger(__name__).warning(
        "Telemetry init failed (non-fatal): %s", _tel_err
    )

logger = logging.getLogger(__name__)

# Initialize Sentry as early as possible (no-op if SENTRY_DSN is unset)
init_sentry()


def _stop_inheriting_sockets() -> None:
    """Keep sockets handed down by uvicorn's parent out of every child we spawn.

    Under --workers/--reload uvicorn marks the listening socket inheritable, and
    uvloop (libuv) spawns without close_fds, so MCP stdio servers and other
    children would come up holding it. The worker never execs, so this is safe.
    """
    try:
        fds = [int(fd) for fd in os.listdir("/proc/self/fd")]
    except OSError:
        return  # no procfs: nothing to do
    for fd in fds:
        if fd < 3:
            continue
        try:
            if stat.S_ISSOCK(os.fstat(fd).st_mode) and os.get_inheritable(fd):
                os.set_inheritable(fd, False)
        except OSError:
            pass  # the listdir fd itself, already closed


# Delegates to _startup/_shutdown, defined further down alongside the rest of the
# startup logic; they resolve at call time so the ordering here is fine.
@asynccontextmanager
async def lifespan(app: FastAPI):
    _stop_inheriting_sockets()
    await _startup(app)
    from mcp.server.transport_security import TransportSecuritySettings

    from services.api import skill_sweep
    from services.api.routers.orchestrator import capacity_status
    from services.daemon.gaps import start_gaps_run
    from tools.mcp.vigil import mcp as vigil_mcp
    from tools.mcp.vigil import (
        serve_agent_builder,
        serve_capacity,
        serve_day1_runs,
        serve_gaps_runs,
    )

    # start_gaps_run on /mcp queues through the daemon's intake, which tools/ can't import.
    serve_gaps_runs(start_gaps_run)
    # get_run_capacity reads the orchestrator status route's own figures.
    serve_capacity(capacity_status)
    # start_day1_report builds the report from this process's health.
    serve_day1_runs(app.state.process_health)
    # Building an agent on /mcp checks against this registry and wakes the skill sweep.
    serve_agent_builder(app.state.mcp_registry, skill_sweep.request)

    # Stateless: no MCP session lives in a process's memory, so a client's
    # requests may land on any worker or replica. Nothing needs a session --
    # McpSurfaceGate authenticates and binds the caller on every request.
    #
    # The manager still runs, open surface or not: each request's server task
    # starts in its task group, and the toggle is a runtime one, so turning the
    # surface on must not need a restart.
    #
    # Built here, not at import: each app carries its own manager and a manager
    # runs once, so a process that starts the app twice -- a test, a reloader --
    # needs a new one rather than the same one again.
    #
    # The app serves at ``/mcp`` of its own accord; mounted at ``/mcp`` that
    # would put the real endpoint at /mcp/mcp. It is the mount that decides
    # where this is served, so the app itself serves at its root.
    #
    # Transport security is stated rather than left to the SDK. Its default
    # host is 127.0.0.1, and on that default it turns on DNS-rebinding
    # protection with an allow-list of localhost Host headers -- so a request
    # arriving as vigil.example.com, or as a container or service name, is
    # refused 421 before any of Vigil's own gates see it. That protection is
    # for the usual local MCP server, which has no authentication and could
    # otherwise be driven by a web page that rebound DNS to it. This surface
    # is the opposite case: it exists to be reached by a caller that is not
    # Vigil, and McpSurfaceGate already refuses anything without a credential.
    # Naming hosts here instead would mean keeping a list in step with every
    # deployment's DNS name, and getting a 421 whenever it drifted.
    _mcp_gate.app = vigil_mcp.streamable_http_app(
        streamable_http_path="/",
        stateless_http=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=False,
        ),
    )

    async with vigil_mcp.session_manager.run():
        try:
            yield
        finally:
            await _shutdown(app)


# Optional context path (sub-path) the whole app is served under, e.g. when
# Vigil sits behind a reverse proxy at https://host/vigil. Empty by default
# (served at root). All API routers, the health endpoint, the static/assets
# mounts and the SPA catch-all are prefixed with this; the frontend learns it
# at runtime via the <meta name="vigil-base-path"> injected into index.html below.
_CONTEXT_PATH = get_settings().vigil_context_path.rstrip("/")

# `version` is the version of the API this document describes, not the version
# of the build serving it. Those are different things: the build moves every
# release, and a document whose version renumbers itself every release is the
# opposite of what a version in the path is for. The frozen surface is
# `/api/v1/**`, so this says 1 and stays at 1 until there is a v2. The build
# version is still reported, by the health and root endpoints below.
app = FastAPI(
    title="Vigil SOC API",
    description=(
        "REST API for Vigil SOC Application. The frozen contract is "
        "`/api/v1/**` (excluding operations marked `x-vigil-beta`); paths "
        "under a bare `/api` are console wiring and carry no stability "
        "promise."
    ),
    version="1",
    lifespan=lifespan,
    # /docs and /redoc are registered below on assets this process serves, so
    # they render with no route to a CDN.
    docs_url=None,
    redoc_url=None,
    openapi_url=f"{_CONTEXT_PATH}/openapi.json",
)

# Wire the shared slowapi Limiter used by auth endpoints. The decorator-based
# limits (@limiter.limit) read state from app.state.limiter, so both must be set.
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Domain errors and anything unhandled become JSON here rather than in each
# route. Registered before the routers so every mounted route inherits it.
register_exception_handlers(app)

# Instrument FastAPI with OTEL tracing and http.server.* metrics (health +
# metrics endpoints excluded). This is the HTTP signal on /metrics; there is
# no prometheus_client middleware alongside it.
try:
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    FastAPIInstrumentor().instrument_app(
        app,
        excluded_urls="api/health,metrics",
    )
except Exception as _inst_err:
    logger.debug("FastAPI OTEL instrumentation skipped: %s", _inst_err)

# Configure CORS — origins come from VIGIL_CORS_ORIGINS (comma-separated).
# Default keeps the existing dev hosts; production deployments must override.
_DEFAULT_CORS_ORIGINS = [
    "http://localhost:6988",
    "http://127.0.0.1:6988",
    "http://localhost:3000",
    "http://localhost:5173",
]
_cors_origins_raw = get_settings().vigil_cors_origins
if _cors_origins_raw:
    _cors_origins = [o.strip() for o in _cors_origins_raw.split(",") if o.strip()]
else:
    _cors_origins = _DEFAULT_CORS_ORIGINS

# A hidden-identity person's reply, hidden at the edge (#6994). Added first, so
# it is the innermost: every other middleware sees the hidden body.
from services.api.middleware.hidden_identities import (  # noqa: E402
    HiddenIdentitiesMiddleware,
)

app.add_middleware(HiddenIdentitiesMiddleware)

# Caps every request body before the app reads it. Added before CORS so CORS
# and the security headers wrap its 413; nothing outside it reads a body.
from services.api.middleware.body_limit import BodyLimitMiddleware  # noqa: E402

app.add_middleware(BodyLimitMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-CSRF-Token",
        "X-Vigil-User-Action",
        "X-MFA-Required",
        "X-Requested-With",
    ],
    expose_headers=[
        "X-MFA-Required",
        "X-Sign-In-End-Reason",
        "X-Vigil-Identities-Hidden",
    ],
)

# CSRF middleware. On and enforcing by default (VIGIL_CSRF_REPORT_ONLY=true
# logs instead of rejecting); the frontend echoes the csrf_token cookie back
# as X-CSRF-Token.
# Registered between CORS and SecurityHeaders so:
#   - SecurityHeaders (outermost) applies to any 403 CSRF rejection.
#   - CORS (innermost of these three) still short-circuits OPTIONS preflight.
# ENVIRONMENT=production refuses CSRF off, report-only, or a wider exempt list.
refuse_unsafe_csrf_in_production()
warn_if_cookie_insecure_in_production()
mfa_coverage.register()
password_validator.register()
token_expiry.register()
token_policy.register()
token_unused.register()
key_age.register()
break_glass.register()
register_kev_notice()
register_budget_notice()
register_medic_notices()
register_indicator_notices()
register_ceiling_cap()
register_chat_delivery()

# The OAuth authorization server at the host root (#4787). Inside CSRF, which
# exempts its unprefixed /token, /register and /revoke, and outside the app's
# CORS, so the SDK's own CORS answers a connector's preflight.
from services.api.oauth_surface import OAuthSurface  # noqa: E402

app.add_middleware(OAuthSurface)
app.add_middleware(CSRFMiddleware)

# A 401 on /scim/ never reaches the handler. The note counts it and does not
# read the body or the Authorization header (#4423).
from services.api.middleware.scim_auth import ScimAuthNoteMiddleware  # noqa: E402

app.add_middleware(ScimAuthNoteMiddleware)

# Security headers added AFTER CORS so it is the outermost middleware on the
# response path. That way HSTS/CSP/X-Frame-Options apply to CORS preflight
# responses too (CORSMiddleware short-circuits OPTIONS without calling inner
# middleware, so anything added before CORS would be skipped on preflight).
app.add_middleware(SecurityHeadersMiddleware)

# Mount every discovered router — colocated in core/<domain>/ or parked in
# services/api/routers/ (issues #478, #488). Each module declares its
# own prefix, tags, auth posture and optional feature gate in ROUTER_META, so
# adding a router needs no edit to this file. See core/routing.py.
mount_routers(
    app,
    context_path=_CONTEXT_PATH,
    auth_dependency=AUTH_DEPENDENCY,
    gate_dependency=GATE_DEPENDENCY,
)


def _mcp_auto_connect_enabled() -> bool:
    # One definition site: the registry reads the same rule to decide whether it may
    # trust its warm-start cache.
    from core.integrations.mcp.registry import eager_connect_enabled

    return eager_connect_enabled()


async def _connect_enabled_mcp_servers(mcp_client) -> int:
    """Connect enabled MCP servers concurrently. Returns how many succeeded."""
    import asyncio

    mcp_service = mcp_client.mcp_service
    servers = mcp_service.list_servers()

    async def _connect_one(server_name: str) -> bool:
        try:
            success = await mcp_client.connect_to_server(server_name, persistent=True)
            if success:
                logger.info(f"✓ Persistent connection established: {server_name}")
                return True
            missing = mcp_client.get_missing_credentials(server_name)
            if missing:
                logger.info(
                    "MCP server %s dormant — awaiting env vars: %s",
                    server_name,
                    ", ".join(missing),
                )
            else:
                logger.warning(f"Failed to connect to MCP server: {server_name}")
            return False
        except Exception as e:
            logger.error(f"Error connecting to {server_name}: {e}")
            return False

    to_connect = []
    for server_name in servers:
        # A disabled server is intentionally off, not a failure — don't
        # dial it or log it as one (the old code tried every server and
        # reported each disabled one as "Failed to connect", which read
        # as dozens of errors on a normal boot).
        if not mcp_service.is_server_enabled(server_name):
            logger.debug("MCP server %s disabled, skipping", server_name)
            continue
        to_connect.append(server_name)

    if not to_connect:
        return 0

    results = await asyncio.gather(
        *(_connect_one(name) for name in to_connect),
        return_exceptions=True,
    )
    return sum(1 for r in results if r is True)


async def _connect_external_services(mcp_client, registry):
    """Connect external startup integrations (skipped under TESTING)."""
    import asyncio

    try:
        from core.llm.bifrost.admin import (
            sync_all_provider_keys,
            sync_env_provider_keys,
        )

        # retries while Bifrost's store is busy after its own start
        await asyncio.to_thread(sync_env_provider_keys)
        sync_all_provider_keys()
    except Exception as e:
        logger.warning(f"Bifrost provider sync skipped: {e}")

    try:
        from core.llm.bifrost.admin import sync_all_provider_models

        refresh_interval_s = get_settings().model_catalog_refresh_interval_s

        async def _model_catalog_refresher():
            while True:
                try:
                    await sync_all_provider_models()
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "Model catalog refresh iteration failed: %s",
                        exc,
                    )
                if refresh_interval_s <= 0:
                    break
                await asyncio.sleep(refresh_interval_s)

        asyncio.create_task(_model_catalog_refresher())
    except Exception as e:
        logger.warning(f"Model catalog refresher skipped: {e}")

    logger.info("Initializing LLM Gateway (ARQ / Redis)...")
    try:
        from core.llm.gateway.gateway import get_llm_gateway

        await get_llm_gateway()
        logger.info("✓ LLM Gateway connected to Redis")
    except Exception as e:
        logger.error(
            "LLM Gateway not available, LLM calls will fail until Redis and the "
            "ARQ worker are up: %s",
            e,
        )

    # MCP tools connect lazily when an agent actually needs them. Starting
    # every configured stdio server during local development makes the entire
    # API unavailable if an optional integration has a stale executable or
    # missing runtime. Preserve eager connection outside DEV_MODE unless an
    # operator explicitly overrides it.
    if not _mcp_auto_connect_enabled():
        logger.info(
            "MCP auto-connect disabled; optional MCP servers will connect on demand"
        )
        # On demand still needs the registry: it is what makes a capability bindable,
        # and call_tool reconnects itself.
        from core.integrations.mcp.registry import populate_from_cache, start_learning

        populate_from_cache(registry)
        # And learn, in the background, what an enabled server nobody dialled
        # answers, so its capabilities bind before its first use (#6110).
        if mcp_client:
            start_learning(mcp_client)
        return

    logger.info("Initializing MCP client with persistent connections...")
    try:
        if mcp_client:
            mcp_service = mcp_client.mcp_service
            servers = mcp_service.list_servers()

            connected_count = await _connect_enabled_mcp_servers(mcp_client)

            logger.info(
                f"MCP initialization complete: {connected_count}/{len(servers)} persistent connections"
            )

            tools = await mcp_client.list_tools()
            total_tools = sum(len(t) for t in tools.values())
            logger.info(f"Loaded {total_tools} MCP tools from {len(tools)} servers")

            try:
                cache_dir = _repo_root / "data"
                cache_dir.mkdir(parents=True, exist_ok=True)
                cache_file = cache_dir / "mcp_tools_cache.json"

                cache_data = {}
                for server_name, server_tools in tools.items():
                    cache_data[server_name] = []
                    for tool in server_tools:
                        cache_data[server_name].append(
                            {
                                "name": tool.get("name"),
                                "description": tool.get("description", ""),
                                "inputSchema": tool.get("inputSchema", {}),
                                "annotations": tool.get("annotations"),
                            }
                        )

                with open(cache_file, "w") as f:
                    json.dump(cache_data, f, indent=2)

                logger.info(f"✓ Saved MCP tools cache to {cache_file}")
            except Exception as e:
                logger.warning(f"⚠ Could not save MCP tools cache: {e}")

            status = mcp_client.get_connection_status()
            logger.info(
                f"Persistent connections: {sum(1 for connected in status.values() if connected)}/{len(status)}"
            )

            # Explicitly, now the LLM client no longer does it on the way past
            # (#632): the AI generators discover tools through this registry.
            from core.integrations.mcp.registry import populate_from_cache

            populate_from_cache(registry)
        else:
            logger.warning("MCP client not available - MCP SDK may not be installed")
    except Exception as e:
        logger.error(f"Error during MCP initialization: {e}")


# Constructs the process-scoped services. This is the only place they are built for
# the API; handlers receive them through the Depends providers in core/deps.py.
def _build_services(app: FastAPI):
    import httpx

    from core.agents.agent_ai_generator import AgentAIGenerator
    from core.detections.detection_rules_service import DetectionRulesService
    from core.integrations.integration_bridge_service import IntegrationBridgeService
    from core.integrations.mcp.client import build_mcp_client, set_process_mcp_client
    from core.integrations.mcp.registry import MCPRegistry
    from core.platform.process_health import ProcessHealth
    from core.response.approval_service import ApprovalService, register_pending_gauge
    from core.storage.database_data_service import DatabaseDataService
    from core.workflows.custom_workflow_service import CustomWorkflowService
    from core.workflows.workflow_ai_generator import WorkflowAIGenerator
    from core.workflows.workflow_run_service import WorkflowRunService
    from core.workflows.workflows_service import WorkflowsService

    app.state.mcp_client = build_mcp_client()
    set_process_mcp_client(app.state.mcp_client)

    # Long-lived, so its reconnect throttle applies across health probes; a fresh
    # service per probe would re-run init_database() each time.
    app.state.health_storage = DatabaseDataService()
    # One HTTP client and one cached answer for every caller of GET /api/processes.
    app.state.process_health = ProcessHealth()
    # One client for every chat turn relayed to the agent layer. No pool cap: with
    # no timeout, a turn past the cap would wait forever. Idle connections expire
    # before the agent layer's own 5 s keep-alive closes them.
    app.state.agent_http = httpx.AsyncClient(
        timeout=None,
        limits=httpx.Limits(max_connections=None, keepalive_expiry=2.0),
    )

    app.state.approvals = ApprovalService()
    register_pending_gauge(app.state.approvals)
    app.state.custom_workflows = CustomWorkflowService()
    app.state.detection_rules = DetectionRulesService()
    app.state.integration_bridge = IntegrationBridgeService()
    app.state.mcp_registry = MCPRegistry()
    app.state.workflow_runs = WorkflowRunService()

    # No approvals or registry: the phase loop that used them belongs to the agent
    # layer now, and this service only discovers definitions and enqueues runs.
    app.state.workflows = WorkflowsService(
        custom_workflows=app.state.custom_workflows,
        workflow_runs=app.state.workflow_runs,
    )
    app.state.workflow_ai = WorkflowAIGenerator(workflows=app.state.workflows)
    app.state.agent_ai = AgentAIGenerator(mcp_registry=app.state.mcp_registry)
    # Resume's "start the interrupted runs again" (#7021) goes through the orchestrator.
    from services.api.routers.orchestrator import restart_interrupted

    app.state.restart_interrupted = restart_interrupted


def _announce_mcp_surface() -> None:
    """Say what this install is serving as its MCP surface, and whether anyone can open it."""
    from core.integrations.mcp.surface import is_enabled
    from services.api.mcp_surface import announce, surface_address

    try:
        enabled = is_enabled()
        count = 0
        if enabled:
            from core.storage.models import McpCredential
            from core.storage.unit_of_work import unit_of_work

            with unit_of_work() as session:
                count = (
                    session.query(McpCredential)
                    .filter(McpCredential.revoked_at.is_(None))
                    .count()
                )
        announce(enabled, count, surface_address())
    except Exception:  # noqa: BLE001 - an announcement must never fail a boot
        logger.exception("Could not report the state of the MCP surface")


async def _startup(app: FastAPI):
    """Initialize database and MCP tools on startup."""
    logger.info("=" * 60)
    logger.info("Starting Vigil SOC Backend")
    logger.info("=" * 60)

    _build_services(app)
    _announce_mcp_surface()

    from core.auth.auth_service import warn_retired_settings
    from core.workflows.playbook_resolver import warn_default_wall, warn_hunt_defaults

    warn_retired_settings()
    warn_default_wall()
    warn_hunt_defaults()

    _testing = get_settings().testing

    # Initialize Sentry error tracking (was never called before — bug fix)
    try:
        from core.platform.monitoring import init_sentry

        init_sentry()
    except Exception as e:
        logger.warning("Sentry initialization failed (non-fatal): %s", e)

    # Probe the secrets manager singleton at a known time, after all
    # third-party imports have settled. The singleton picks its write
    # backend on first init and never re-evaluates, so if `cryptography`
    # was unavailable at the moment of an earlier import-time call the
    # whole process would fall through to the dotenv backend silently.
    # Logging here gives us an explicit signal whenever that happens.
    try:
        from core.secrets_manager import get_secrets_manager

        _mgr = get_secrets_manager()
        _status = _mgr.get_backend_status()
        if _status["write_backend"] != _status["expected_write_backend"]:
            logger.error(
                "SecretsManager init: write_backend=%s but expected=%s "
                "(cryptography_available=%s, master_key_present=%s). "
                "Install `cryptography` or fix SECRETS_BACKEND / the master key, "
                "then restart the API, daemon and worker.",
                _status["write_backend"],
                _status["expected_write_backend"],
                _status["cryptography_available"],
                _status["encrypted"]["master_key_present"],
            )
        else:
            logger.info(
                "SecretsManager ready: write_backend=%s, " "cryptography_available=%s",
                _status["write_backend"],
                _status["cryptography_available"],
            )
    except Exception as e:  # pragma: no cover - probe is best-effort
        logger.warning("SecretsManager startup probe failed: %s", e)

    # The retired LogLM connector's two secrets (#6898); deleting a missing key is a no-op
    try:
        from core.secrets import delete_secret

        for _key in ("LOGLM_MINT_SECRET", "LOGLM_MCP_TOKEN"):
            delete_secret(_key)
    except Exception as e:
        logger.warning("Could not delete the retired LogLM secrets: %s", e)

    # Load secrets into environment for MCP servers
    try:
        from core.secrets_manager import get_secret

        # Load PostgreSQL connection string for database backend
        postgres_conn = get_secret("POSTGRESQL_CONNECTION_STRING")
        if postgres_conn:
            os.environ["POSTGRESQL_CONNECTION_STRING"] = postgres_conn  # noqa: ENV001
            logger.debug("Loaded PostgreSQL connection string from secrets")

        # Rehydrate integration credentials into os.environ so MCP servers gated
        # on ${<ID>_<FIELD>} survive a restart — set_secret only writes os.environ
        # in the saving process, so without this they'd go dormant.
        from core.integrations.integration_secrets import INTEGRATION_SECRET_FIELDS

        rehydrated = 0
        for field_map in INTEGRATION_SECRET_FIELDS.values():
            for env_key in field_map.values():
                value = get_secret(env_key)
                if value:
                    os.environ[env_key] = value  # noqa: ENV001 - MCP child env
                    rehydrated += 1
        logger.debug("Rehydrated %d integration secret(s) into env", rehydrated)

    except Exception as e:
        logger.warning(f"Error loading secrets for MCP servers: {e}")

    # A configured connector with no allowlisted origin will be blocked by the
    # default CSP — warn rather than fail silently. Best-effort.
    try:
        from core.integrations.extension.trust import connector_allowlist_origins

        if not connector_allowlist_origins():
            cfg = app.state.integration_bridge.load_integration_config()
            connectors = [
                iid
                for iid, c in (cfg.get("integrations") or {}).items()
                if (c or {}).get("connectorUrl")
            ]
            if connectors:
                logger.warning(
                    "Page-extension connector(s) %s are configured but "
                    "EXTENSION_CONNECTOR_ALLOWLIST is empty; their UI bundle "
                    "import and BFF calls will be blocked by the "
                    "Content-Security-Policy. Add each connector's origin to "
                    "EXTENSION_CONNECTOR_ALLOWLIST.",
                    connectors,
                )
    except Exception as e:  # pragma: no cover - defensive
        logger.debug("Connector allowlist check skipped: %s", e)

    # Initialize data storage backend
    logger.info("Initializing data storage...")
    try:
        from core.config import is_demo_mode
        from core.storage.connection import SchemaRevisionError
        from core.storage.database_data_service import DatabaseDataService

        # The upgrade one-shot is what creates the schema. This only checks
        # that alembic_version is this image's head, so a process started
        # without that one-shot does not serve a database it cannot use.
        if not is_demo_mode():
            try:
                from core.storage.connection import init_database

                init_database(echo=False)
                logger.info("✓ Database schema revision matches this image")
            except SchemaRevisionError:
                raise
            except Exception as schema_err:
                logger.error(
                    "Fatal: could not initialize database schema: %s",
                    schema_err,
                )
                raise

        if is_demo_mode():
            logger.info("=" * 40)
            logger.info("  DEMO MODE ENABLED")
            logger.info("  Using generated sample data")
            logger.info("  Set DEMO_MODE=false to disable")
            logger.info("=" * 40)
            test_service = DatabaseDataService()
            backend_info = test_service.get_backend_info()
            logger.info(f"  Backend: {backend_info['backend']}")
        else:
            logger.info("Attempting to connect to PostgreSQL database...")
            test_service = DatabaseDataService()
            if test_service.is_using_database():
                logger.info("✓ PostgreSQL database connected and ready")
                backend_info = test_service.get_backend_info()
                logger.info(f"  Backend: {backend_info['backend']}")
            else:
                logger.warning("⚠ PostgreSQL not available")
                logger.warning("  To enable PostgreSQL:")
                logger.warning(
                    "    1. Start database: "
                    "cd docker && docker compose up -d postgres"
                )
                logger.warning("    2. Restart application: ./start.sh")

    except MissingPostgresPasswordError:
        raise  # fail closed: no database credentials, nothing to serve
    except SchemaRevisionError:
        raise  # the schema cannot serve this image
    except ImportError as e:
        logger.warning(f"Database modules not available: {e}")
    except Exception as e:
        logger.error(f"Error during storage initialization: {e}")

    # Once after 0177: keep on the bundled servers this install already set up.
    # A failure leaves the marker, so the next start tries again.
    try:
        from core.integrations.mcp.carryover import carry_over

        carry_over()
    except Exception as e:
        logger.error("Could not keep set-up bundled MCP servers on: %s", e)

    # Background, both: a failed query retries until the schema exists (Helm
    # applies it after the pods start); startup does not wait. The first start
    # adopts the key ring (one replica does, under a lock); the setup code is
    # read from it. POST /api/auth/bootstrap requires the code either way.
    app.state.key_ring_task = asyncio.create_task(adopt_when_ready())
    app.state.setup_code_task = asyncio.create_task(announce_setup_code())
    if not _testing:
        app.state.key_age_task = asyncio.create_task(key_age.run())
        from services.api.dormancy import run as dormancy_sweeper

        app.state.dormancy_task = asyncio.create_task(dormancy_sweeper())

        from services.api.readiness import run as readiness_sweeper

        app.state.readiness_task = asyncio.create_task(readiness_sweeper())

        from services.api.capped_recheck import run as capped_recheck_driver

        app.state.capped_recheck_task = asyncio.create_task(capped_recheck_driver())

        from services.api.requested_reread import run as requested_reread

        app.state.requested_reread_task = asyncio.create_task(requested_reread(app))

        from services.api.opencti_facts import run as opencti_facts

        app.state.opencti_facts_task = asyncio.create_task(opencti_facts())

        from services.api.kev import run as kev_pass

        app.state.kev_task = asyncio.create_task(kev_pass())

        from services.api.metrics_facts import run as metrics_facts

        app.state.metrics_facts_task = asyncio.create_task(metrics_facts())

        from services.api.rss_facts import run as rss_facts

        app.state.rss_facts_task = asyncio.create_task(rss_facts())

        from services.api.skill_sweep import run as skill_sweeper

        app.state.skill_sweep_task = asyncio.create_task(skill_sweeper())

        from services.api.token_sweep import run as token_sweeper

        app.state.token_sweep_task = asyncio.create_task(token_sweeper())

    if _testing:
        logger.info(
            "TESTING=true — skipping external startup connections "
            "(Bifrost sync, model catalog, LLM gateway, MCP)"
        )
    else:
        await _connect_external_services(app.state.mcp_client, app.state.mcp_registry)
        if app.state.mcp_client is not None:
            # Accepted declared sources connect, change and leave with no restart.
            from core.integrations.mcp.reload import run_declared_sources

            app.state.sources_task = asyncio.create_task(
                run_declared_sources(app.state.mcp_client, app.state.mcp_registry)
            )
        _start_medic_poller(app)
        _start_audit_feed(app)

    # Load custom agents from DB into the AgentManager so built-in + custom
    # agents are visible in one merged list. Lookup misses for "custom-*" IDs
    # also trigger a refresh at request time, so this is a convenience preload.
    try:
        from services.api.routers.agents import agent_manager

        loaded = agent_manager.refresh_custom_agents()
        logger.info(f"Loaded {loaded} custom agent(s) from database")
    except Exception as e:
        logger.warning(f"Could not preload custom agents: {e}")


def _start_audit_feed(app) -> None:
    """The syslog leader (decision 7). One replica holds the lock; the task
    exits on shutdown. It does nothing until the trail revision is present."""
    from core.audit.feed import start_leader

    app.state.audit_feed = start_leader()


async def _stop_setup_code(app) -> None:
    # Cancelling the task cannot stop the thread a sweep runs in; this does, at
    # the next skill, so shutdown is not held for the rest of a long sweep.
    from core.skills import skill_hold

    skill_hold.cancel.set()
    for name in (
        "key_ring_task",
        "key_age_task",
        "setup_code_task",
        "dormancy_task",
        "readiness_task",
        "capped_recheck_task",
        "requested_reread_task",
        "opencti_facts_task",
        "kev_task",
        "metrics_facts_task",
        "rss_facts_task",
        "skill_sweep_task",
        "token_sweep_task",
        "sources_task",
    ):
        task = getattr(app.state, name, None)
        if task is None:
            continue
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


async def _stop_audit_feed(app) -> None:
    task = getattr(app.state, "audit_feed", None)
    if task is None:
        return
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


def _start_medic_poller(app) -> None:
    """Medic's last-seen poller (C5 §5.3): a task in every backend process, of
    which one polls per minute (an advisory lock). None with Medic off."""
    from core.platform.medic_last_seen import start_poller

    app.state.medic_poller = start_poller(get_settings())


async def _stop_medic_poller(app) -> None:
    task = getattr(app.state, "medic_poller", None)
    if task is None:
        return
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


async def _shutdown(app: FastAPI):
    """Clean up LLM gateway and MCP connections on shutdown."""
    await _stop_setup_code(app)
    await _stop_audit_feed(app)
    await _stop_medic_poller(app)
    logger.info("Shutting down LLM Gateway...")
    try:
        from core.llm.gateway.gateway import close_llm_gateway

        await close_llm_gateway()
        logger.info("LLM Gateway closed")
    except Exception as e:
        logger.error(f"Error closing LLM Gateway: {e}")

    logger.info("Shutting down MCP connections...")
    try:
        from core.integrations.mcp.client import set_process_mcp_client

        mcp_client = getattr(app.state, "mcp_client", None)
        if mcp_client:
            # Close all MCP sessions — stdio child processes are owned by
            # the MCP SDK's stdio_client contexts, which shut down as the
            # persistent sessions close. No separate Popen pool to tear
            # down since the legacy start_server path was removed (#125).
            await mcp_client.close_all()
            logger.info("All MCP connections closed")
        set_process_mcp_client(None)
    except Exception as e:
        logger.error(f"Error during shutdown cleanup: {e}")

    try:
        process_health = getattr(app.state, "process_health", None)
        if process_health is not None:
            await process_health.aclose()
    except Exception as e:
        logger.warning("Error closing the process health client: %s", e)

    try:
        agent_http = getattr(app.state, "agent_http", None)
        if agent_http is not None:
            await agent_http.aclose()
    except Exception as e:
        logger.warning("Error closing the chat relay client: %s", e)

    # Flush and shut down OTEL providers
    try:
        from core.telemetry import shutdown_telemetry

        shutdown_telemetry()
    except Exception as e:
        logger.warning("Telemetry shutdown error (non-fatal): %s", e)


# Prometheus text. A static bearer (see require_metrics_token), not a user
# session: those expire, and DEV_MODE would skip them.
@app.get(
    "/metrics",
    include_in_schema=False,
    dependencies=[Depends(require_metrics_token)],
)
async def metrics():
    """Expose Prometheus metrics for scraping."""
    return get_metrics_response()


def _check_storage(service) -> tuple[dict, dict]:
    """Blocking storage probe; run it off the event loop.

    With Postgres down, a reconnect attempt waits out the connect timeout.
    """
    from core.config import state_dir_status

    service.probe_connection()
    return service.get_backend_info(), state_dir_status()


async def _health_payload(request: Request) -> dict:
    """The health body, shared by /api/health and /api/health/ready so the
    two cannot drift. ``status`` is "degraded" exactly when storage is
    unavailable outside demo mode (or the storage check itself fails).

    Redis and the LLM gateway are deliberately not part of this status: Redis
    is shared, so failing readiness on it would eject every pod at once, and a
    gateway outage does not stop findings or cases being served.
    """
    # Read first, and in both branches: schema drift severe enough to raise
    # UndefinedColumn is exactly what sends this handler down the except path,
    # and that is the case the verdict exists to explain (#562). A plain dict
    # read of the verdict recorded at startup — inspecting here would walk every
    # mapped table on the event loop.
    from core.storage.connection import get_schema_drift_report

    drift = get_schema_drift_report()
    # State only. This route is public; the missing table and column names are
    # schema internals and stay on GET /api/storage/status, which is not.
    schema_block = {"state": drift["state"]} if drift is not None else None

    # Read before the storage check. A failure there must still report the real
    # flags, and the liveness route has to answer 200 — a 500 restarts the pod.
    demo_mode = False
    auth_bypassed = False
    try:
        from core.config import is_demo_mode

        demo_mode = is_demo_mode()
        auth_bypassed = get_settings().dev_mode
    except Exception:
        logger.exception("Health check could not read process flags")

    try:
        backend_info, state_dir = await asyncio.to_thread(
            _check_storage, request.app.state.health_storage
        )
        database_available = bool(backend_info.get("database_available", False))
        # Demo mode runs without Postgres. Schema drift stays healthy; the
        # schema block already reports it.
        status = "healthy" if demo_mode or database_available else "degraded"

        payload = {
            "status": status,
            "version": __version__,
            "demo_mode": demo_mode,
            # The SPA's bypass indicator reads this. It cannot use its own build
            # flag: DEV_MODE is set at runtime, and a prebuilt bundle served by a
            # bypassed backend would otherwise show nothing. Public on purpose --
            # an unauthenticated caller can already tell by being served.
            "auth_bypassed": auth_bypassed,
            # Booleans only — this route is public, and the resolved path
            # names where credentials live.
            "state_directory": {
                "exists": state_dir["exists"],
                "writable": state_dir["writable"],
            },
            "storage": {
                "backend": backend_info["backend"],
                "database_available": database_available,
                "demo_mode": backend_info.get("demo_mode", False),
            },
        }
    except Exception:
        # The message can name missing tables. It stays in the log.
        logger.exception("Health check error")
        payload = {
            "status": "degraded",
            "version": __version__,
            "demo_mode": demo_mode,
            "auth_bypassed": auth_bypassed,
            "storage": {"backend": "unknown", "error": "storage_check_failed"},
        }
    if schema_block is not None:
        payload["schema"] = schema_block
    return payload


# Liveness: 200 means the process is up; ``status`` carries the health. Probes
# that decide restarts use this, so Postgres being down must not fail it.
@app.get(f"{_CONTEXT_PATH}/api/health")
async def health_check(request: Request):
    """Liveness: always HTTP 200 while the process is up; ``status`` in the
    body reports "healthy" or "degraded" (storage backend info included)."""
    return await _health_payload(request)


# Readiness: same body, 503 when degraded so load balancers and kubelet take
# the pod out of rotation without restarting it.
@app.get(f"{_CONTEXT_PATH}/api/health/ready")
async def health_ready(request: Request):
    """Readiness: HTTP 503 exactly when ``/api/health`` reports "degraded"."""
    payload = await _health_payload(request)
    degraded = payload["status"] == "degraded"
    return JSONResponse(payload, status_code=503 if degraded else 200)


# Swagger UI and ReDoc from the pinned fastapi-offline wheel, not a CDN, so the
# API docs work on an air-gapped install.
_DOCS_ASSETS = Path(fastapi_offline.__file__).parent / "static"
app.mount(
    f"{_CONTEXT_PATH}/docs/static",
    StaticFiles(directory=_DOCS_ASSETS),
    name="docs-static",
)


class _InlineScripts(HTMLParser):
    """The text of each ``<script>`` with no ``src``, exactly as the page carries it."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: list[str] = []
        self._open = False

    def handle_starttag(self, tag, attrs) -> None:
        if tag == "script" and not dict(attrs).get("src"):
            self._open = True
            self.scripts.append("")

    def handle_endtag(self, tag) -> None:
        if tag == "script":
            self._open = False

    def handle_data(self, data) -> None:
        if self._open:
            self.scripts[-1] += data


def _docs_page(page: HTMLResponse) -> HTMLResponse:
    """Admit the page's own inline scripts by hash.

    The CSP is ``script-src 'self'``, which refuses Swagger UI's inline init
    script. Setting the header here wins: the middleware only fills it in.
    """
    if not get_settings().vigil_csp_enabled:
        return page
    parser = _InlineScripts()
    parser.feed(page.body.decode())
    hashes = [
        "'sha256-%s'" % base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
        for js in parser.scripts
    ]
    policy = get_settings().vigil_csp_policy or DEFAULT_CSP
    policy, missing = _augment_csp_with_origins(policy, ("script-src",), hashes)
    if missing and hashes:  # a custom policy with no script-src of its own
        policy = f"{policy}; script-src 'self' {' '.join(hashes)}"
    # ReDoc runs its search in a worker it starts from a blob.
    page.headers["Content-Security-Policy"] = f"{policy}; worker-src 'self' blob:"
    return page


@app.get(f"{_CONTEXT_PATH}/docs", include_in_schema=False)
async def swagger_ui() -> HTMLResponse:
    return _docs_page(
        get_swagger_ui_html(
            openapi_url=app.openapi_url,
            title=f"{app.title} - Swagger UI",
            swagger_js_url=f"{_CONTEXT_PATH}/docs/static/swagger-ui-bundle.js",
            swagger_css_url=f"{_CONTEXT_PATH}/docs/static/swagger-ui.css",
            swagger_favicon_url=f"{_CONTEXT_PATH}/docs/static/favicon.png",
        )
    )


@app.get(f"{_CONTEXT_PATH}/redoc", include_in_schema=False)
async def redoc() -> HTMLResponse:
    return _docs_page(
        get_redoc_html(
            openapi_url=app.openapi_url,
            title=f"{app.title} - ReDoc",
            redoc_js_url=f"{_CONTEXT_PATH}/docs/static/redoc.standalone.js",
            redoc_favicon_url=f"{_CONTEXT_PATH}/docs/static/favicon.png",
            with_google_fonts=False,
        )
    )


# Everything this process serves itself. A 404 under one of these is a miss,
# not a client-side route: the SPA's router knows nothing about them, so
# answering with the app shell hands a caller HTML where it asked for an API
# result -- or, for a bundle under /assets, HTML the browser then refuses to
# execute as a module.
_SERVED_BY_THE_BACKEND = (
    "/api",
    "/internal",
    "/mcp",
    "/scim",
    "/assets",
    "/metrics",
    "/docs",
    "/redoc",
    "/openapi.json",
)
# The OAuth server's addresses sit at the host root, whatever the context path.
from services.api.oauth_surface import ROOT_PREFIXES as _OAUTH_AT_ROOT  # noqa: E402


def inject_index_head(raw: str, context_path: str, tags: list[str]) -> str:
    """Inject a ``<base>`` plus ``tags`` at the very top of ``<head>``.

    The build references assets relatively (``./assets/...``), so at a deep URL
    like ``/cases/abc`` they would resolve to ``/cases/assets/...`` and get the
    app shell back. ``<base>`` pins them to the context root. It goes first
    because a browser applies it only to URLs that follow it.
    """
    injected = "\n    ".join([f'<base href="{context_path}/">', *tags])
    return raw.replace("<head>", f"<head>\n    {injected}", 1)


def serves_the_app_shell(path: str, method: str, context_path: str = "") -> bool:
    """Whether a 404 at ``path`` is a client-side route rather than a miss.

    The SPA owns every address the API does not. Reading that as a route --
    ``@app.get("/{full_path:path}")`` -- reads it as *every* address, including
    the API's own, and the route then stands in front of the routing it was
    meant to sit behind: a path that differs from a real route only by a
    trailing slash matched this instead, so Starlette never got to redirect it,
    and a POST matched it by path and not by method, so the answer was 405.
    Asking the question after routing has failed leaves all of that intact.

    A path this process serves itself is never the app shell. It reached a 404
    because nothing claims it, and that is the answer it gets.
    """
    if method not in ("GET", "HEAD"):
        return False
    prefixed = [f"{context_path}{prefix}" for prefix in _SERVED_BY_THE_BACKEND]
    return not any(
        path == prefix or path.startswith(f"{prefix}/")
        for prefix in prefixed + list(_OAUTH_AT_ROOT)
    )


# Vigil's own MCP server, given an address. Mounted before the SPA catch-all so
# /mcp reaches the server rather than index.html, and behind a gate that decides
# whether the surface is open at all and, if it is, whose request this is.
#
# serve_at, rather than a mount here, because the address has two spellings and
# only one of them is a mount: see mcp_surface.BareMountPath for why the bare
# one -- the advertised one -- otherwise answers 405 wherever a frontend build
# exists, and 307 wherever one does not.
from services.api.mcp_surface import McpSurfaceGate, serve_at  # noqa: E402

_mcp_gate = McpSurfaceGate()
serve_at(app, _mcp_gate)


frontend_build_dir = _repo_root / "clients" / "web" / "build"

# Vite emits hashed JS/CSS bundles under build/assets and references them as
# /assets/* from index.html. Mount that directory explicitly; otherwise the
# catch-all below returns index.html (text/html) for every bundle request and
# the browser refuses to execute the module ("disallowed MIME type").
assets_dir = frontend_build_dir / "assets"
if frontend_build_dir.exists() and assets_dir.exists():
    try:
        app.mount(
            f"{_CONTEXT_PATH}/assets", StaticFiles(directory=assets_dir), name="assets"
        )
        logger.info(f"Serving frontend assets from: {assets_dir}")
    except Exception as e:
        logger.warning(f"Failed to mount frontend assets: {e}")


def _serve_file(path: Path):
    async def serve(request: Request) -> FileResponse:
        return FileResponse(path)

    return serve


# Vite copies public/ (favicon.ico) to the build root, beside index.html.
if frontend_build_dir.exists():
    for root_file in frontend_build_dir.iterdir():
        if root_file.is_file() and root_file.name != "index.html":
            app.add_route(
                f"{_CONTEXT_PATH}/{root_file.name}",
                _serve_file(root_file),
                include_in_schema=False,
            )

if frontend_build_dir.exists() and (frontend_build_dir / "index.html").exists():
    # index.html is served with the active context path injected as a
    # <meta name="vigil-base-path"> tag so the SPA (see frontend
    # src/config/basePath.ts) can prefix its router basename and API calls at
    # runtime — no rebuild needed per deployment path. A meta tag (not an inline
    # <script>) is used because the CSP is script-src 'self', which blocks inline
    # scripts. Cached after first read.
    _index_html_cache: "str | None" = None

    def _get_index_html() -> str:
        global _index_html_cache
        if _index_html_cache is None:
            raw = (frontend_build_dir / "index.html").read_text()
            tags = [f'<meta name="vigil-base-path" content="{_CONTEXT_PATH}">']
            # Expose the connector allowlist to the SPA (same source as the CSP +
            # SSRF guard). A <meta>, not an inline <script>, because CSP is
            # script-src 'self'.
            try:
                from core.integrations.extension.trust import (
                    connector_allowlist_origins,
                )

                origins = connector_allowlist_origins()
                if origins:
                    allow = ",".join(origins)
                    tags.append(
                        f'<meta name="vigil-extension-allowlist" content="{allow}">'
                    )
            except Exception as e:  # pragma: no cover - defensive
                logger.debug("extension allowlist meta injection skipped: %s", e)
            _index_html_cache = inject_index_head(raw, _CONTEXT_PATH, tags)
        return _index_html_cache

    # When served under a context path, redirect the bare path (no trailing
    # slash) to the slash form so relative asset URLs resolve correctly.
    if _CONTEXT_PATH:
        from fastapi.responses import RedirectResponse

        @app.get(_CONTEXT_PATH, include_in_schema=False)
        async def redirect_to_trailing_slash():
            return RedirectResponse(url=f"{_CONTEXT_PATH}/", status_code=301)

    # Out of the OpenAPI spec: it is the SPA fallback, not an API route, and it
    # is only registered when a frontend build happens to be present. Leaving it
    # in makes the generated types (scripts/generate_frontend_types.py) depend on
    # whether the developer regenerating them had run `npm run build`.
    # A handler, not a route. See ``serves_the_app_shell``: a catch-all route
    # matches before the router can redirect a trailing slash or report a wrong
    # method, so the SPA fallback silently became the answer to questions about
    # the API. This runs only once routing has already failed.
    @app.exception_handler(StarletteHTTPException)
    async def app_shell_or_error(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 404 and serves_the_app_shell(
            request.url.path, request.method, _CONTEXT_PATH
        ):
            # no-cache: a reload must revalidate, or it can reuse an old build's
            # index.html whose hashed /assets chunks a redeploy has removed
            return HTMLResponse(
                _get_index_html(), headers={"Cache-Control": "no-cache"}
            )
        return await http_exception_handler(request, exc)


if __name__ == "__main__":
    import uvicorn

    logger.info("Starting Vigil SOC API server...")
    uvicorn.run(
        "services.api.main:app",
        host="0.0.0.0",  # nosec B104 - containers must bind all interfaces
        port=6987,
        reload=True,
        log_level="info",
    )
