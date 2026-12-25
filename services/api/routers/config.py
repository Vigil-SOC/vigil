"""Configuration API endpoints."""

import asyncio
import hmac
import json
import logging
import os
import re
import time
from contextlib import contextmanager
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Literal,
    NamedTuple,
    Optional,
    Tuple,
    Union,
)
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, create_model
from sqlalchemy import exists, func, select, text
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from core import site_proposal
from core.api.v1.findings_router import data_service as findings_data_service
from core.audit.feed import INTEGRATION_ID as AUDIT_FEED_INTEGRATION_ID
from core.auth import tool_principal
from core.auth.current_user import is_machine_request
from core.auth.permissions import deny_unless, missing_permission, permission_gate
from core.config import (
    _load_json_config,
    get_settings,
    in_container,
    is_demo_mode,
    load_integrations_config,
    vigil_path,
)
from core.deps import (
    provide_demo_data,
    provide_detection_rules,
    provide_integration_bridge,
    provide_mcp_client,
    provide_mcp_registry,
    provide_process_health,
)
from core.detections.detection_rules_service import DetectionRulesService
from core.integrations import health as source_health
from core.integrations import loglm_status
from core.integrations._base import aws
from core.integrations._base.definitions import LOGO_NAME, definitions
from core.integrations._base.descriptor import (
    descriptor_folder,
    get_descriptor,
    iter_descriptors,
)
from core.integrations.amazon_security_lake.descriptor import AMAZON_SECURITY_LAKE
from core.integrations.aws_mcp.descriptor import AWS_MCP
from core.integrations.aws_security_hub.descriptor import AWS_SECURITY_HUB
from core.integrations.credential_check import NotChecked, check_credentials, has_check
from core.integrations.darktrace.darktrace_webhook_router import darktrace_enabled
from core.integrations.declared import (
    IntegrationsRefused,
    accept_integrations,
    applied_integrations,
    console_refusal,
    integrations_view,
)
from core.integrations.extension import session_service as extension_sessions
from core.integrations.http_push.descriptor import HTTP_PUSH
from core.integrations.http_push.fields import field_refusal
from core.integrations.integration_bridge_service import (
    INSTANCE_OF,
    MAX_TOOL_NAME,
    IntegrationBridgeService,
    base_of,
    instance_refusal,
    instances,
    instances_allowed,
    launched_server,
    serverless,
)
from core.integrations.integration_secrets import (
    credentials_to_resupply,
    redact_secrets,
    secret_fields_for,
    split_secrets,
    unstorable_secret_fields,
)
from core.integrations.jira.descriptor import JIRA
from core.integrations.jira.resolution_map import FIELD as RESOLUTION_MAP
from core.integrations.jira.resolution_map import (
    field_refusal as resolution_map_refusal,
)
from core.integrations.metrics_endpoint import client as metrics_client
from core.integrations.metrics_endpoint.descriptor import METRICS_ENDPOINT
from core.integrations.opensearch.descriptor import OPENSEARCH
from core.integrations.opensearch.descriptor import field_refusal as opensearch_refusal
from core.integrations.opensearch.descriptor import unread_secrets
from core.integrations.pagerduty.page import paging_ready
from core.integrations.readiness import evaluate, sources_settled
from core.integrations.rss import client as rss_client
from core.integrations.rss.descriptor import RSS
from core.integrations.splunk.descriptor import SPLUNK, splunk_unread_secrets
from core.integrations.sqs_relay.descriptor import SQS_RELAY
from core.integrations.sqs_relay.fields import field_refusal as relay_refusal
from core.intent import declared_dir
from core.intent_report import intent_body
from core.llm.security import MAX_SYSTEM_PROMPT_BYTES
from core.llm.system_prompt import OPERATOR_INSTRUCTIONS_KEY, validate_system_prompt
from core.orchestrator_settings import OrchestratorSettingsConfig
from core.platform.process_health import ProcessHealth
from core.platform.url_safety import destination_refusal
from core.reporting import deployment_score, deployment_survey
from core.reporting.enablement import disabled_module_ids
from core.response.ceiling import (
    CeilingRefusal,
    CeilingWriteError,
    delete_tool_classes,
    read_ceiling,
)
from core.response.config import applied_intent, managed_widening, settle_pending
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.secrets import (
    SECRET_WRITE_REFUSED_DETAIL,
    delete_secret,
    get_secret,
    secret_write_failure_detail,
    secret_writes_refused,
    set_secret,
)
from core.secrets_manager import get_secrets_manager
from core.site import applied_site, site_view
from core.skills.skill_library import (
    is_bundled,
    load_skills,
    operator_skills_root,
    skill_roots,
)
from core.sources import (
    SourceInvalid,
    SourcesRefused,
    accept_sources,
    applied_sources,
    credential_key,
    put_console_source,
    remove_console_source,
    reserved_names,
    sources_view,
)
from core.storage.config_service import get_config_service, write_config_audit
from core.storage.models import (
    AIModelConfig,
    HistoryImport,
    SystemConfig,
    User,
)
from core.storage.schemas.base import _iso_utc
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow
from core.version import __version__
from services.api.errors import INTERNAL_ERROR_DETAIL
from services.api.middleware.auth import get_current_active_user
from services.daemon.intent_apply import StoreWriteFailed, accept_pending

router = APIRouter()

# Writes change what the platform connects to and trusts, so Auth.REQUIRED alone
# (any active account) is not enough.
_PLATFORM_WRITE = [permission_gate("platform.write")]
_PLATFORM_READ = [permission_gate("platform.read")]
_INTEGRATIONS_WRITE = [permission_gate("integrations.write")]
_INTEGRATIONS_READ = [permission_gate("integrations.read")]
_AUTONOMY_WRITE = [permission_gate("ai_autonomy.write")]
_AUTONOMY_READ = [permission_gate("ai_autonomy.read")]

ROUTER_META = RouterMeta(
    prefix="/api/config",
    tags=["config"],
    auth=Auth.REQUIRED,
)
logger = logging.getLogger(__name__)


_LATEST_RELEASE = "https://api.github.com/repos/Vigil-SOC/vigil/releases/latest"
_STABLE_VERSION = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"


class ReleaseCheck(BaseModel):
    latest_version: str
    upgrade_available: bool | None


@router.post("/release-check", dependencies=_PLATFORM_WRITE)
async def check_for_updates() -> ReleaseCheck:
    """Check GitHub for the latest stable Vigil release."""
    try:
        async with (
            asyncio.timeout(8),
            httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client,
        ):
            response = await client.get(_LATEST_RELEASE)
        if response.status_code != 200:
            raise ValueError
        release = response.json()
        if (
            not isinstance(release, dict)
            or release.get("draft") is not False
            or release.get("prerelease") is not False
        ):
            raise ValueError
        tag = release.get("tag_name")
        latest = (
            re.fullmatch("v" + _STABLE_VERSION, tag) if isinstance(tag, str) else None
        )
        if not latest:
            raise ValueError
        installed = re.fullmatch("v?" + _STABLE_VERSION, __version__)
        available = None
        if installed:
            available = tuple(map(int, latest.groups())) > tuple(
                map(int, installed.groups())
            )
        return ReleaseCheck(latest_version=tag, upgrade_available=available)
    except (httpx.HTTPError, TimeoutError, ValueError, RecursionError):
        raise HTTPException(
            status_code=503, detail="Release check unavailable"
        ) from None


def _for_user(user: User):
    """Config service stamped with the signed-in user for the audit row."""
    return get_config_service(user_id=str(user.user_id))


@contextmanager
def _audited(
    user: User,
    config_type: str,
    config_key: str,
    old_value: Optional[Dict[str, Any]],
    new_value: Optional[Dict[str, Any]],
):
    """Record a change whose state lives outside the settings service (the
    secrets store, a State Directory file), then let the caller make it. The
    entry is written first, so a refused one stops the change; an exception
    in the block rolls the entry back."""
    with unit_of_work() as session:
        write_config_audit(
            session,
            config_type=config_type,
            config_key=config_key,
            action="update",
            old_value=old_value,
            new_value=new_value,
            changed_by=str(user.user_id),
        )
        yield


def _mirror_to_file(filename: str, config_data: Dict[str, Any]) -> None:
    """Copy config the database already owns, for backward compatibility.

    Best-effort: the database write has committed, so an unwritable State
    Directory must not fail a request that succeeded.
    """
    try:
        with open(vigil_path(filename, write=True), "w") as f:
            json.dump(config_data, f, indent=2)
    except OSError as e:
        logger.warning(f"Could not mirror {filename} to the State Directory: {e}")


class S3Config(BaseModel):
    """S3 configuration."""

    bucket_name: str
    region: str = "us-east-1"
    auth_method: str = "credentials"  # "credentials" or "profile"
    aws_profile: str = ""
    access_key_id: str = ""
    secret_access_key: str = ""
    session_token: str = ""
    parquet_prefix: str = ""


class ThemeConfig(BaseModel):
    """Theme configuration."""

    theme: str = "dark"  # dark or light


class IntegrationsConfig(BaseModel):
    """Integrations configuration."""

    enabled_integrations: list[str] = []
    integrations: dict = {}


class GeneralConfig(BaseModel):
    """General application settings."""

    show_notifications: bool = True
    enable_keyring: bool = False  # Whether to use OS keyring for secrets


class PostgreSQLConfig(BaseModel):
    """PostgreSQL database backend configuration."""

    connection_string: str
    # Not stored: proves the saver holds the current database login when the
    # save moves it somewhere new or weakens TLS (mirrors
    # PlatformDatabaseProxyConfig.database_password).
    database_password: str = ""


class DemoModeConfig(BaseModel):
    """Demo mode configuration."""

    enabled: bool = False


class PlatformDatabaseProxyConfig(BaseModel):
    """Proxy configuration in front of the platform metadata Postgres.

    Persisted in the encrypted secrets store (DB-independent — read at
    boot before the engine exists). All fields optional; ``proxy_type``
    of ``"none"`` (the default) disables the feature.

    Empty-string secrets on POST mean "leave existing value untouched".
    """

    proxy_type: str = "none"  # none | pgbouncer | ssh_tunnel
    proxy_host: str = ""
    proxy_port: int = 0
    proxy_username: str = ""
    proxy_password: str = ""
    ssh_private_key_path: str = ""
    ssh_key_passphrase: str = ""
    # Required for ssh_tunnel: the bastion's public host key.
    ssh_host_key: str = ""
    verify_proxy_tls: bool = True
    # Not stored: proves the saver already holds the database login that a
    # moved proxy would receive (see set_platform_database_config).
    database_password: str = ""


@router.get("/demo-mode", dependencies=_PLATFORM_READ)
def get_demo_mode():
    """
    Get demo mode configuration.

    Returns:
        Demo mode status
    """
    try:
        demo_enabled = is_demo_mode()
        env_set = get_settings().demo_mode is not None  # supplied at all, true or false

        return {
            "enabled": demo_enabled,
            "source": "environment" if env_set else "database",
            "description": "Demo mode uses generated sample data instead of database",
        }
    except Exception as e:
        logger.error(f"Error getting demo mode: {e}")
        return {"enabled": False, "error": INTERNAL_ERROR_DETAIL}


@router.post("/demo-mode", dependencies=_PLATFORM_WRITE)
def set_demo_mode(
    config: DemoModeConfig,
    current_user: User = Depends(get_current_active_user),
):
    """
    Set demo mode configuration.

    Saved to the database, so every replica and a replacement pod see it, and
    takes effect at once. DEMO_MODE in the environment takes precedence; the
    response reports the effective mode.
    """
    from core.config import DEMO_MODE_KEY
    from core.storage.config_service import get_config_service

    # set_system_config writes the audit entry with the row, and returns False
    # rather than raising when either fails.
    if not get_config_service(user_id=str(current_user.user_id)).set_system_config(
        DEMO_MODE_KEY,
        {"enabled": config.enabled},
        description="Serve generated sample data",
        config_type="general",
        change_reason="demo mode toggled",
    ):
        raise HTTPException(status_code=500, detail="Demo mode was not saved")

    # Takes effect at once; DEMO_MODE in the environment still wins, so report the
    # effective mode rather than the one asked for.
    enabled = is_demo_mode()
    return {
        "success": True,
        "enabled": enabled,
        "message": f"Demo mode {'enabled' if enabled else 'disabled'}.",
    }


@router.post("/demo-mode/reset", dependencies=_PLATFORM_WRITE)
def reset_demo_data(demo_service=Depends(provide_demo_data)):
    """
    Reset demo data to regenerate sample findings and cases.

    Returns:
        Success status
    """
    if demo_service is None:
        raise HTTPException(status_code=400, detail="Demo mode is not enabled")

    demo_service.reset()

    return {
        "success": True,
        "message": "Demo data regenerated",
        "findings_count": len(demo_service.get_findings()),
        "cases_count": len(demo_service.get_cases()),
    }


@router.get("/claude", dependencies=_PLATFORM_READ)
def get_claude_config():
    """
    Get Claude API configuration status.

    Returns:
        Configuration status (without exposing the key)
    """
    try:
        # Try new key names first, then legacy names
        api_key = (
            get_secret("CLAUDE_API_KEY")
            or get_secret("ANTHROPIC_API_KEY")
            or get_secret("claude_api_key")
            or get_secret("anthropic_api_key")
        )

        has_key = bool(api_key)

        return {
            "configured": has_key,
            "key_preview": f"{api_key[:8]}..." if has_key else None,
        }
    except Exception as e:
        logger.error(f"Error getting Claude config: {e}")
        return {"configured": False, "error": INTERNAL_ERROR_DETAIL}


@router.get("/s3", dependencies=_PLATFORM_READ)
def get_s3_config():
    """
    Get S3 configuration status.

    Returns:
        Configuration status
    """
    try:
        # Try database first
        config_service = get_config_service()
        s3_integration = config_service.get_integration_config("s3")

        if s3_integration and s3_integration.get("config"):
            config = s3_integration["config"]
            return {
                "configured": True,
                "bucket_name": config.get("bucket_name"),
                "region": config.get("region"),
                "parquet_prefix": config.get("parquet_prefix", ""),
                "auth_method": config.get("auth_method", "credentials"),
                "aws_profile": config.get("aws_profile", ""),
            }

        # Fallback to file-based config
        config_file = vigil_path("s3_config.json")
        if config_file.exists():
            with open(config_file, "r") as f:
                config = json.load(f)
                return {
                    "configured": True,
                    "bucket_name": config.get("bucket_name"),
                    "region": config.get("region"),
                    "parquet_prefix": config.get("parquet_prefix", ""),
                    "auth_method": config.get("auth_method", "credentials"),
                    "aws_profile": config.get("aws_profile", ""),
                }

        return {"configured": False}
    except Exception as e:
        logger.error(f"Error getting S3 config: {e}")
        return {"configured": False, "error": INTERNAL_ERROR_DETAIL}


@router.post("/s3", dependencies=_PLATFORM_WRITE)
def set_s3_config(
    config: S3Config,
    current_user: User = Depends(get_current_active_user),
):
    """
    Set S3 configuration.

    Args:
        config: S3 configuration

    Returns:
        Success status
    """
    bucket_name = config.bucket_name
    parquet_prefix = config.parquet_prefix

    # Parse s3:// URIs: extract bucket name and use the path as prefix
    if bucket_name.startswith("s3://"):
        stripped = bucket_name[5:]
        parts = stripped.split("/", 1)
        bucket_name = parts[0]
        if len(parts) > 1 and parts[1]:
            path = parts[1].rstrip("/")
            # If the path ends with a file extension, trim to the parent directory
            last_segment = path.rsplit("/", 1)[-1] if "/" in path else path
            if "." in last_segment:
                path = path.rsplit("/", 1)[0] if "/" in path else ""
            parquet_prefix = (path + "/") if path else ""

    config_data = {
        "bucket_name": bucket_name,
        "region": config.region,
        "parquet_prefix": parquet_prefix,
        "auth_method": config.auth_method,
        "aws_profile": config.aws_profile,
    }

    # Only overwrite credentials if new values were provided. Written before the
    # config so a refused write does not leave S3 half-configured.
    creds = {}
    if config.access_key_id:
        creds["AWS_ACCESS_KEY_ID"] = config.access_key_id
    if config.secret_access_key:
        creds["AWS_SECRET_ACCESS_KEY"] = config.secret_access_key
    if config.session_token:
        creds["AWS_SESSION_TOKEN"] = config.session_token
    elif config.access_key_id:
        # Clear session token when new non-STS credentials are provided
        creds["AWS_SESSION_TOKEN"] = ""
    _set_secrets_or_raise(creds, "S3 credentials")

    # Save to database
    config_service = _for_user(current_user)
    success = config_service.set_integration_config(
        integration_id="s3",
        config=config_data,
        enabled=True,
        integration_name="AWS S3",
        integration_type="storage",
        description="AWS S3 storage configuration",
        change_reason="Updated via Settings UI",
    )

    if not success:
        raise HTTPException(
            status_code=500, detail="Failed to save S3 config to database"
        )

    _mirror_to_file("s3_config.json", config_data)

    return {"success": True, "message": "S3 configuration saved"}


def _set_secrets_or_raise(values: dict[str, str], what: str) -> None:
    """Write each secret, failing the request on the first that is not stored."""
    for key, value in values.items():
        if not set_secret(key, value):
            raise HTTPException(
                status_code=500,
                detail=secret_write_failure_detail(f"Failed to save {what} ({key})"),
            )


# Maps the form field names exposed in the UI to the secrets-store keys
# read by ``core.storage.connection._load_platform_db_proxy`` at boot. These
# live in the encrypted secrets store rather than ``SystemConfig`` so
# they're readable before the metadata DB connection exists.
_PLATFORM_DB_PROXY_KEYS = {
    "proxy_type": "PLATFORM_DB_PROXY_TYPE",
    "proxy_host": "PLATFORM_DB_PROXY_HOST",
    "proxy_port": "PLATFORM_DB_PROXY_PORT",
    "proxy_username": "PLATFORM_DB_PROXY_USERNAME",
    "proxy_password": "PLATFORM_DB_PROXY_PASSWORD",
    "ssh_private_key_path": "PLATFORM_DB_SSH_PRIVATE_KEY_PATH",
    "ssh_key_passphrase": "PLATFORM_DB_SSH_KEY_PASSPHRASE",
    "ssh_host_key": "PLATFORM_DB_SSH_HOST_KEY",
    "verify_proxy_tls": "PLATFORM_DB_VERIFY_PROXY_TLS",
}
_PLATFORM_DB_SECRET_FIELDS = {"proxy_password", "ssh_key_passphrase"}


@router.get("/platform-database", dependencies=_PLATFORM_READ)
def get_platform_database_config():
    """Return the current proxy config in front of the platform DB.

    Secret fields (proxy password, SSH key passphrase) are redacted.
    A boolean ``has_*`` flag indicates whether a value is currently
    stored, so the UI can show "set"/"not set" without exposing the
    plaintext.
    """
    result: Dict[str, Any] = {}
    for field, key in _PLATFORM_DB_PROXY_KEYS.items():
        value = get_secret(key)
        if field in _PLATFORM_DB_SECRET_FIELDS:
            result[f"has_{field}"] = bool(value)
            continue
        if field == "proxy_port":
            try:
                result[field] = int(value) if value else 0
            except (TypeError, ValueError):
                result[field] = 0
            continue
        if field == "verify_proxy_tls":
            if value is None or value == "":
                result[field] = True
            else:
                result[field] = str(value).lower() not in (
                    "false",
                    "0",
                    "no",
                    "off",
                )
            continue
        result[field] = value or ""
    result.setdefault("proxy_type", "none")
    return result


def _require_proxy_credentials(
    config: PlatformDatabaseProxyConfig, proxy_type: str
) -> None:
    """Refuse a save that sends stored credentials somewhere new, unless re-entered.

    Through a proxy, Vigil logs in to its database with its own login (and, for
    a password SSH tunnel, the stored SSH password). So a save that changes
    where the proxy points, or turns its TLS verification off, must carry those
    values again: a saved credential never goes to a destination its owner did
    not choose, as on the integrations route.
    """
    if proxy_type == "none":
        return
    stored = {f: get_secret(k) or "" for f, k in _PLATFORM_DB_PROXY_KEYS.items()}
    stored_type = (stored["proxy_type"] or "none").strip().lower()
    stored_verify = stored["verify_proxy_tls"].lower() not in (
        "false",
        "0",
        "no",
        "off",
    )
    moved = (
        proxy_type != stored_type
        or (config.proxy_host or "") != stored["proxy_host"]
        or (str(config.proxy_port) if config.proxy_port else "") != stored["proxy_port"]
        or (proxy_type == "pgbouncer" and stored_verify and not config.verify_proxy_tls)
        # The host key is part of the destination: a new key is a new server.
        or (
            proxy_type == "ssh_tunnel"
            and (config.ssh_host_key or "").strip() != stored["ssh_host_key"]
        )
    )
    if not moved:
        return

    from core.storage.connection import DatabaseConfig

    # A login without a stored password comes from libpq's own sources
    # (PGPASSWORD, .pgpass); an empty entry never matches, so such a move is refused.
    expected = DatabaseConfig().password or os.environ.get(
        "PGPASSWORD", ""
    )  # noqa: ENV001 - libpq var
    missing = []
    if not config.database_password or not hmac.compare_digest(
        config.database_password.encode(), expected.encode()
    ):
        missing.append("database password")
    if (
        proxy_type == "ssh_tunnel"
        and not config.ssh_private_key_path
        and stored["proxy_password"]
        and not config.proxy_password
    ):
        missing.append("proxy password")
    if missing:
        raise HTTPException(
            status_code=400,
            detail=(
                "The proxy now points somewhere new or no longer verifies TLS; "
                f"enter its credential again ({', '.join(missing)})"
            ),
        )


@router.post("/platform-database", dependencies=_PLATFORM_WRITE)
def set_platform_database_config(
    config: PlatformDatabaseProxyConfig,
    current_user: User = Depends(get_current_active_user),
):
    """Persist the platform-DB proxy config to the encrypted secrets
    store. Takes effect on the next backend restart — the live engine
    can't be hot-swapped safely.

    Empty-string secrets mean "leave existing value untouched".
    """
    proxy_type = (config.proxy_type or "none").strip().lower()
    if proxy_type not in ("none", "pgbouncer", "ssh_tunnel"):
        raise HTTPException(
            status_code=400,
            detail=(
                "proxy_type must be one of: none, pgbouncer, ssh_tunnel "
                "(http/socks5 are not supported for the platform DB)"
            ),
        )

    if proxy_type == "ssh_tunnel":
        from core.storage.db_proxy import parse_ssh_host_key

        if not (config.ssh_host_key or "").strip():
            raise HTTPException(
                status_code=400,
                detail="SSH tunnel needs the bastion's SSH host key",
            )
        try:
            parse_ssh_host_key(config.ssh_host_key)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    _require_proxy_credentials(config, proxy_type)

    # Non-secret fields — always overwrite so disabling a setting
    # actually clears the stored value.
    values = {
        "proxy_type": proxy_type,
        "proxy_host": config.proxy_host or "",
        "proxy_port": str(config.proxy_port) if config.proxy_port else "",
        "proxy_username": config.proxy_username or "",
        "ssh_private_key_path": config.ssh_private_key_path or "",
        "ssh_host_key": (
            (config.ssh_host_key or "").strip() if proxy_type == "ssh_tunnel" else ""
        ),
        "verify_proxy_tls": "true" if config.verify_proxy_tls else "false",
    }
    # Secret fields — only overwrite when caller supplied a non-empty
    # value, matching the integrations-config convention.
    if config.proxy_password:
        values["proxy_password"] = config.proxy_password
    if config.ssh_key_passphrase:
        values["ssh_key_passphrase"] = config.ssh_key_passphrase
    # Settings only; a re-entered secret is named, never copied.
    old = {
        f: get_secret(k) or ""
        for f, k in _PLATFORM_DB_PROXY_KEYS.items()
        if f not in _PLATFORM_DB_SECRET_FIELDS
    }
    new = {f: v for f, v in values.items() if f not in _PLATFORM_DB_SECRET_FIELDS}
    new["rotated"] = sorted(_PLATFORM_DB_SECRET_FIELDS & values.keys())
    with _audited(current_user, "database", "PLATFORM_DB_PROXY", old, new):
        _set_secrets_or_raise(
            {_PLATFORM_DB_PROXY_KEYS[k]: v for k, v in values.items()},
            "platform DB proxy configuration",
        )

    return {
        "success": True,
        "message": (
            "Platform DB proxy configuration saved. "
            "Restart the backend for changes to take effect."
        ),
        "restart_required": True,
    }


@router.get("/theme", dependencies=_PLATFORM_READ)
def get_theme_config():
    """Get theme configuration; 503 when the database read fails."""
    try:
        value = get_config_service().read_system_config("theme.current")
    except Exception as e:
        logger.error("Error getting theme config: %s", e)
        raise HTTPException(
            status_code=503, detail="Could not read the theme setting"
        ) from e
    return value or ThemeConfig().model_dump()


@router.post("/theme", dependencies=_PLATFORM_WRITE)
def set_theme_config(
    config: ThemeConfig,
    current_user: User = Depends(get_current_active_user),
):
    """
    Set theme configuration.

    Args:
        config: Theme configuration

    Returns:
        Success status
    """
    config_data = {"theme": config.theme}

    # Save to database
    config_service = _for_user(current_user)
    success = config_service.set_system_config(
        key="theme.current",
        value=config_data,
        description="Current UI theme",
        config_type="theme",
        change_reason="Updated via Settings UI",
    )

    if not success:
        raise HTTPException(status_code=500, detail="Failed to save theme to database")

    return {"success": True, "message": "Theme saved"}


def assigned_model_ids(session) -> set[str]:
    """Distinct models actually assigned. ``fallback_model`` is not one of them."""
    found: set[str] = set()
    for (value,) in session.query(AIModelConfig.model_id).all():
        text = value.strip() if isinstance(value, str) else ""
        if text:
            found.add(text)
    return found


class SetupStep(BaseModel):
    id: str
    title: str
    state_line: str
    done: bool
    href: str
    # The milestone this step moves toward, or None.
    milestone: Optional[str] = None


class SetupMilestone(BaseModel):
    id: str
    title: str
    gives: str
    state: Literal["met", "not_yet", "not_checked", "sample_only"]
    reason: Optional[str] = None
    # When a read first saw it met; kept when it stops being met.
    reached_at: Optional[str] = None
    next: bool


class SurveyCommand(BaseModel):
    shape: Literal["compose", "helm", "native"]
    label: str
    command: str


class SurveyHelp(BaseModel):
    """The survey command for the shape this Vigil runs as, first, then the others'."""

    shape: Literal["compose", "helm", "native"]
    commands: List[SurveyCommand]


class SetupStepsResponse(BaseModel):
    # Served steps an admin marked Not needed are left out here and named in not_needed.
    steps: List[SetupStep]
    not_needed: List[str] = Field(default_factory=list)
    # Set only when the "Run the Deployment Survey" step is served.
    deployment_survey: Optional[SurveyHelp] = None
    alerts_exist: int
    demo_enabled: bool
    milestones: List[SetupMilestone] = Field(default_factory=list)
    line: str = ""


_SURVEY_LABELS = {
    "compose": "Docker Compose",
    "helm": "Kubernetes (Helm)",
    "native": "start.sh or systemd",
}


def _survey_shape(session: Session, user: User) -> Optional[str]:
    """The shape to show the survey step for, or None to leave it out: only for
    someone who can upload it, not on the desktop app, and not while its module
    is off. On the host (``start.sh``, or the systemd server on it) it is native."""
    if get_settings().vigil_desktop_app or "deployment" in disabled_module_ids():
        return None
    if missing_permission(str(user.user_id), "platform.write", session):
        return None
    if deployment_survey.in_kubernetes():
        return "helm"
    return "compose" if in_container() else "native"


def _step(step_id: str, title: str, state_line: str, done: bool, href: str) -> dict:
    return {
        "id": step_id,
        "title": title,
        "state_line": state_line,
        "done": done,
        "href": href,
    }


# Every id build_setup_steps can serve; Not needed accepts only these.
SETUP_STEP_IDS = (
    "connect_tools",
    "notify",
    "rules",
    "history",
    "per_agent",
    "custom_skill",
    "deployment_survey",
)
# Steps an admin decided this install does not need, kept for the install so
# they stay gone in every browser and after sign-out (#6946).
SETUP_NOT_NEEDED_KEY = "setup.not_needed"
SETUP_NOT_NEEDED_LOCK = 48752


def _not_needed_ids(raw: Any) -> List[str]:
    """The stored ids, minus anything a hand edit left that is not a step."""
    ids = raw.get("ids") if isinstance(raw, dict) else None
    return [i for i in SETUP_STEP_IDS if isinstance(ids, list) and i in ids]


def build_setup_steps(
    *,
    loaded: dict,
    secrets_set: dict,
    sources: list,
    model_ids: set[str],
    descriptor_count: int,
    alerts_exist: int,
    demo_enabled: bool,
    skills_root_set: bool = False,
    custom_skills: int = 0,
    history_imported: bool = False,
    tools_done: Optional[bool] = None,
    survey_shape: Optional[str] = None,
    survey_kept: bool = False,
    route_out: bool = True,
) -> dict:
    """Five to seven setup steps from config that already exists. No ranking, no dismissal.

    ``route_out`` False (the site has no route to the internet) leaves out notify: Slack and PagerDuty can't be reached.

    ``survey_shape`` (compose, helm or native) serves the Run the Deployment Survey step: the caller decides who sees it. It is optional work, never counted as readiness.

    The custom skill step is served unless operator skills are off (``VIGIL_SKILLS_PATH`` set empty), so it can always be finished.
    """
    integrations = loaded.get("integrations") or {}
    connected = len(integrations)
    slack = (secrets_set.get("slack") or {}).get("bot_token") is True
    pagerduty = (secrets_set.get("pagerduty") or {}).get("api_token") is True
    notify_done = slack or pagerduty
    rules_done = any(
        source.get("status") == "ready" and (source.get("rule_count") or 0) > 0
        for source in sources
    )
    distinct = len(model_ids)
    if distinct == 0:
        model_line = "No model assigned"
    elif distinct == 1:
        model_line = "All agents use one model"
    else:
        model_line = "Agents use more than one model"
    integrations_href = "/settings?section=integrations"
    # The tick is sources_settled on the web stack, so the detail says what it measured.
    if tools_done is None:
        # Desktop app: it does not judge sources, so done is "a row exists".
        tools_done = connected >= 1
        # saved configs, not Settings' Connected (which also counts tool servers and LogLM): say so
        tools_line = (
            f"{connected} of {descriptor_count} integrations "
            f"{'has' if connected == 1 else 'have'} saved settings"
        )
    elif tools_done:
        tools_line = (
            "An alert source is on, and every switched-on source healthy and collecting"
        )
    else:
        tools_line = "Needs an alert source on, and every switched-on source healthy and collecting"
    steps = [
        _step(
            "connect_tools",
            "Connect your sources",
            tools_line,
            tools_done,
            integrations_href,
        ),
        _step(
            "notify",
            "Where Vigil pings you",
            (
                "Slack or PagerDuty route is set"
                if notify_done
                else "No Slack or PagerDuty route yet"
            ),
            notify_done,
            integrations_href,
        ),
        _step(
            "rules",
            "Link detection rules",
            (
                "Detection rules are on disk"
                if rules_done
                else "No detection rules on disk"
            ),
            rules_done,
            "/settings?section=data&tab=detection",
        ),
        _step(
            "history",
            "Bring your alert and ticket history",
            (
                "History is in agent memory"
                if history_imported
                else "No alert or ticket history imported"
            ),
            history_imported,
            "/settings?section=data&tab=history",
        ),
        _step(
            "per_agent",
            "Pick a model per agent",
            model_line,
            distinct >= 1,
            "/settings?section=ai-config&tab=assignment",
        ),
    ]
    if not route_out:
        steps = [s for s in steps if s["id"] != "notify"]
    if skills_root_set:
        steps.append(
            _step(
                "custom_skill",
                "Add a custom skill",
                (
                    "Teach Vigil your team’s playbooks"
                    if custom_skills == 0
                    else f"{custom_skills} custom skill{'s' if custom_skills != 1 else ''}"
                ),
                custom_skills >= 1,
                "/workflows?tab=skills",
            )
        )
    help_ = None
    if survey_shape in _SURVEY_LABELS:
        steps.append(
            _step(
                "deployment_survey",
                "Run the Deployment Survey",
                (
                    "A survey is kept; re-run it after an upgrade"
                    if survey_kept
                    else "Not run yet: Vigil can't see its own host or cluster"
                ),
                survey_kept,
                "/report",
            )
        )
        order = [survey_shape, *(k for k in _SURVEY_LABELS if k != survey_shape)]
        help_ = {
            "shape": survey_shape,
            "commands": [
                {
                    "shape": k,
                    "label": _SURVEY_LABELS[k],
                    "command": deployment_score.SURVEY_COMMANDS[k],
                }
                for k in order
            ],
        }
    return {
        "steps": steps,
        "deployment_survey": help_,
        "alerts_exist": alerts_exist,
        "demo_enabled": demo_enabled,
    }


# Setup milestones (#7212): what Vigil can do now, checked from records. Order
# matters: the first one not met is next.
SETUP_MILESTONES_KEY = "setup.milestones"
SETUP_MILESTONES_LOCK = 48754
# id -> (title, what it gives, present clause for the line, missing clause)
MILESTONES = {
    "connected": (
        "Connected",
        "Vigil collects alerts from your sources.",
        "collects alerts from your sources",
        "collect alerts from your sources",
    ),
    "seeing": (
        "Seeing",
        "Vigil triages your alerts and gives each a verdict.",
        "triages your alerts",
        "triage alerts of your own",
    ),
    "placed": (
        "Placed",
        "Vigil knows your zones and crown jewels, and weighs alerts by what they touch.",
        "knows your crown jewels",
        "know your crown jewels",
    ),
    "checked": (
        "Checked",
        "Vigil has rechecked its verdicts against your own past tickets.",
        "has checked itself against your history",
        "check itself against your history",
    ),
    "acting": (
        "Acting",
        "Your team decides the actions Vigil proposes on real cases.",
        "acts on your team's decisions",
        "act on a decision from your team",
    ),
}
# Each step moves at most one milestone; the rest have none.
STEP_MILESTONE = {
    "connect_tools": "connected",
    "rules": "seeing",
    "history": "checked",
    "notify": "acting",
}


def build_setup_milestones(
    checks: Dict[str, Tuple[str, Optional[str]]],
    reached: Dict[str, str],
    steps: Optional[List[dict]] = None,
) -> dict:
    """Milestones, in order, and one line from ``checks`` (id -> (state, reason))
    and the stored ``reached`` dates. Tags each of ``steps`` with its milestone."""
    out: List[dict] = []
    next_id = next((m for m in MILESTONES if checks[m][0] != "met"), None)
    for mid, (title, gives, _, _) in MILESTONES.items():
        state, reason = checks[mid]
        out.append(
            {
                "id": mid,
                "title": title,
                "gives": gives,
                "state": state,
                "reason": reason,
                "reached_at": reached.get(mid),
                "next": mid == next_id,
            }
        )
    can = [MILESTONES[m][2] for m in MILESTONES if checks[m][0] == "met"]
    if not can:
        line = "Vigil is not doing anything with your own data yet."
    elif len(can) == 1:
        line = f"Vigil {can[0]}."
    else:
        line = f"Vigil {', '.join(can[:-1])} and {can[-1]}."
    # Not checked is no lack Vigil can name, so the line skips it.
    lack = next(
        (m for m in MILESTONES if checks[m][0] in ("not_yet", "sample_only")), None
    )
    if lack:
        line += f" It does not yet {MILESTONES[lack][3]}."
    for step in steps or []:
        step["milestone"] = STEP_MILESTONE.get(step["id"])
    return {"milestones": out, "line": line}


def _practice():
    """Practice findings: the sample alerts and the probe. One place, as
    ``step_confidence._title_counts`` reads them."""
    from core.ingestion.sample_alerts import SAMPLE_DATA_SOURCE
    from core.reporting.production_tuning import PROBE
    from core.storage.models import Finding

    return Finding.data_source.in_((SAMPLE_DATA_SOURCE, PROBE))


def _seeing(session: Session) -> Tuple[str, Optional[str]]:
    from core.storage.models import Finding

    triaged = Finding.first_verdict_at.isnot(None)
    if session.scalar(select(exists().where(triaged, ~_practice()))):
        return "met", None
    if session.scalar(select(exists().where(triaged, _practice()))):
        return "sample_only", None
    return "not_yet", None


def _placed() -> Tuple[str, Optional[str]]:
    from core.site import SITE_APPLIED_KEY
    from core.site_example import is_example

    row = get_config_service().read_system_config(SITE_APPLIED_KEY) or {}
    items = row.get("items") if isinstance(row.get("items"), dict) else {}
    if (
        not row.get("revision")
        or not items.get("zones")
        or not items.get("crown_jewels")
    ):
        return "not_yet", None
    return ("sample_only", None) if is_example(row) else ("met", None)


def _checked(session: Session) -> Tuple[str, Optional[str]]:
    from core.storage.models import CappedRecheckBatch

    if not session.scalar(select(exists().where(HistoryImport.status == "done"))):
        return (
            "not_checked",
            "No alert or ticket history imported, so Vigil has no past verdicts to check itself against.",
        )
    if session.scalar(select(exists().where(CappedRecheckBatch.status == "complete"))):
        return "met", None
    return "not_yet", None


# Rows the newest of which Acting reads; a site past this many decisions has
# long since reached it.
_ACTING_ROWS = 500


def _acting(session: Session) -> Tuple[str, Optional[str]]:
    """A person accepted or rejected an action on a case that is not practice."""
    from core.auth.principals import PERSON
    from core.response import approval_service as aps
    from core.response.containment import CEILING_APPROVER
    from core.storage.models import (
        ApprovalAction,
        Case,
        Finding,
        Principal,
        case_findings,
    )

    rows = (
        session.query(ApprovalAction)
        .join(
            Principal, Principal.principal_id == ApprovalAction.approved_by_principal_id
        )
        .filter(
            Principal.kind == PERSON,
            ApprovalAction.status.notin_(
                (aps.ActionStatus.PENDING.value, aps.ActionStatus.NOT_TAKEN.value)
            ),
            ApprovalAction.approved_by.notin_(
                ("system", "agent", aps.SETTLED_BY, CEILING_APPROVER)
            ),
            # a run's direct call (containment._direct_by)
            ~ApprovalAction.approved_by.startswith("run "),
        )
        .order_by(ApprovalAction.approved_at.desc().nullslast())
        .limit(_ACTING_ROWS)
        .all()
    )
    rows = [r for r in rows if aps.disposition_of(r) in (aps.ACCEPTED, aps.REJECTED)]
    if not rows:
        return "not_yet", None
    lookups = aps._case_lookups(rows, session)
    cases = {c for r in rows for c in aps._case_ids_for_action(r, *lookups[:3])}
    if not cases:
        return "not_yet", None
    # A case is practice when it has findings and every one is practice.
    counts = (
        session.query(
            case_findings.c.case_id,
            func.count(),
            func.count().filter(_practice()),
        )
        .join(Finding, Finding.finding_id == case_findings.c.finding_id)
        .filter(case_findings.c.case_id.in_(cases))
        .group_by(case_findings.c.case_id)
    )
    practice = {case_id for case_id, total, fake in counts if total and total == fake}
    # only cases that exist; a row can name one since deleted
    cases = {c for (c,) in session.query(Case.case_id).filter(Case.case_id.in_(cases))}
    if cases - practice:
        return "met", None
    return ("sample_only", None) if cases else ("not_yet", None)


def milestone_checks(
    session: Session, tools_done: Optional[bool]
) -> Dict[str, Tuple[str, Optional[str]]]:
    """Each milestone's (state, reason) from records. ``tools_done`` is
    ``sources_settled``: None on the desktop app, which does not judge sources."""
    if tools_done is None:
        connected = ("not_checked", "The desktop app does not check its sources.")
    else:
        connected = ("met", None) if tools_done else ("not_yet", None)
    return {
        "connected": connected,
        "seeing": _seeing(session),
        "placed": _placed(),
        "checked": _checked(session),
        "acting": _acting(session),
    }


def _reached(raw: Any) -> Dict[str, str]:
    reached = raw.get("reached_at") if isinstance(raw, dict) else None
    return {
        k: v
        for k, v in (reached or {}).items()
        if k in MILESTONES and isinstance(v, str)
    }


def record_milestones(checks: Dict[str, Tuple[str, Optional[str]]]) -> Dict[str, str]:
    """The stored reached dates, adding today's for any milestone met for the
    first time, with one notice per such milestone to each active
    ``platform.write`` holder. A read that finds nothing new writes nothing."""
    from core.auth.principals import holders
    from core.platform.notices import notify, send_notices

    met = {m for m, (state, _) in checks.items() if state == "met"}
    reached = _reached(get_config_service().get_system_config(SETUP_MILESTONES_KEY))
    if met <= reached.keys():
        return reached
    sent: List[int] = []
    with unit_of_work() as session:
        # Re-read under the lock, so two reads cannot both record and notify.
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"), {"key": SETUP_MILESTONES_LOCK}
        )
        row = (
            session.query(SystemConfig)
            .filter_by(key=SETUP_MILESTONES_KEY)
            .one_or_none()
        )
        reached = _reached(row.value if row is not None else None)
        new = [m for m in MILESTONES if m in met and m not in reached]
        if not new:
            return reached
        now = utcnow().isoformat()
        reached.update({m: now for m in new})
        payload = {"reached_at": reached}
        if row is None:
            session.add(
                SystemConfig(
                    key=SETUP_MILESTONES_KEY,
                    value=payload,
                    description="When each Home setup milestone was first met",
                    config_type="setup",
                    updated_by="system",
                )
            )
        else:
            row.value = payload
            row.updated_by = "system"
        people = sorted(holders(session, "platform.write"))
        for m in new:
            title, gives, _, _ = MILESTONES[m]
            for principal_id in people:
                notice = notify(
                    principal_id,
                    "setup_milestone",
                    f"Vigil reached {title}",
                    gives,
                    link="/",
                    metadata={"milestone": m},
                    session=session,
                )
                if notice is not None:
                    sent.append(notice)
    send_notices(sent)  # the row and its notices have committed
    return reached


@router.get(
    "/setup-steps",
    response_model=SetupStepsResponse,
    dependencies=_PLATFORM_READ,
)
async def get_setup_steps(
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
    detection_rules: DetectionRulesService = Depends(provide_detection_rules),
    processes: ProcessHealth = Depends(provide_process_health),
):
    """Home's setup list: tools, a notify route, rules on disk, imported history, model variety, a custom skill."""
    loaded = load_integrations_config(get_config_service())
    skills_root_set = operator_skills_root() is not None
    try:
        custom_skills = sum(1 for s in load_skills(skill_roots()) if not is_bundled(s))
    except Exception:  # a bad skills folder must not fail the setup read
        logger.warning("Could not count custom skills", exc_info=True)
        custom_skills = 0
    survey_shape = _survey_shape(session, current_user)
    tools_done = sources_settled(await evaluate(processes))
    result = build_setup_steps(
        loaded=loaded,
        secrets_set=_secrets_set_map(loaded.get("integrations") or {}),
        sources=detection_rules.list_sources(),
        model_ids=assigned_model_ids(session),
        descriptor_count=len(iter_descriptors()),
        alerts_exist=findings_data_service.count_findings(),
        demo_enabled=is_demo_mode(),
        skills_root_set=skills_root_set,
        custom_skills=custom_skills,
        # Only a finished import counts; a running or failed one does not.
        history_imported=bool(
            session.scalar(select(exists().where(HistoryImport.status == "done")))
        ),
        tools_done=tools_done,
        survey_shape=survey_shape,
        # Any kept survey counts, an old one too: an upgrade does not reopen the step.
        survey_kept=survey_shape is not None
        and deployment_survey.stored(session) is not None,
        route_out=_route_out(get_config_service().get_system_config(ROUTE_OUT_KEY)),
    )
    not_needed = set(
        _not_needed_ids(get_config_service().get_system_config(SETUP_NOT_NEEDED_KEY))
    )
    result["not_needed"] = [s["id"] for s in result["steps"] if s["id"] in not_needed]
    result["steps"] = [s for s in result["steps"] if s["id"] not in not_needed]
    checks = milestone_checks(session, tools_done)
    try:
        # notices may mail on this thread: keep it off the event loop
        reached = await run_in_threadpool(record_milestones, checks)
    except Exception:  # a failed record must not fail the setup read
        logger.exception("setup milestones were not recorded")
        reached = _reached(get_config_service().get_system_config(SETUP_MILESTONES_KEY))
    result.update(build_setup_milestones(checks, reached, result["steps"]))
    return result


class SetupNotNeededUpdate(BaseModel):
    ids: List[str]
    not_needed: bool


class SetupNotNeeded(BaseModel):
    not_needed: List[str]


@router.put(
    "/setup-steps/not-needed",
    response_model=SetupNotNeeded,
    dependencies=_PLATFORM_WRITE,
)
def put_setup_not_needed(
    update: SetupNotNeededUpdate,
    current_user: User = Depends(get_current_active_user),
):
    """Mark setup steps Not needed for the install, or bring them back. Adds or
    removes only the ids sent, so two admins do not undo each other."""
    unknown = sorted(set(update.ids) - set(SETUP_STEP_IDS))
    if unknown:
        raise HTTPException(
            status_code=422, detail=f"Not a setup step: {', '.join(unknown)}"
        )
    try:
        with unit_of_work() as session:
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"),
                {"key": SETUP_NOT_NEEDED_LOCK},
            )
            row = (
                session.query(SystemConfig)
                .filter_by(key=SETUP_NOT_NEEDED_KEY)
                .one_or_none()
            )
            raw = row.value if row is not None else None
            old = set(_not_needed_ids(raw))
            new = old | set(update.ids) if update.not_needed else old - set(update.ids)
            ids = [i for i in SETUP_STEP_IDS if i in new]
            if new == old:
                return SetupNotNeeded(not_needed=ids)
            payload = {"ids": ids}
            if row is None:
                session.add(
                    SystemConfig(
                        key=SETUP_NOT_NEEDED_KEY,
                        value=payload,
                        description="Home setup steps this install does not need",
                        config_type="setup",
                        updated_by=str(current_user.user_id),
                    )
                )
            else:
                row.value = payload
                row.updated_by = str(current_user.user_id)
            _for_user(current_user)._create_audit_log(
                session,
                config_type="setup",
                config_key=SETUP_NOT_NEEDED_KEY,
                action="update" if row is not None else "create",
                old_value=raw if isinstance(raw, dict) else None,
                new_value=payload,
                change_reason=(
                    "setup steps marked not needed"
                    if update.not_needed
                    else "setup steps brought back"
                ),
            )
    except HTTPException:
        raise
    except Exception:
        logger.exception("setup not-needed steps were not saved")
        raise HTTPException(status_code=500, detail=INTERNAL_ERROR_DETAIL) from None
    return SetupNotNeeded(not_needed=ids)


# Whether the site reaches the internet: a statement an admin makes, not a
# probe. No row means it does, so an upgrade changes nothing.
ROUTE_OUT_KEY = "site.route_out"
ROUTE_OUT_LOCK = 48753


def _route_out(raw: Any) -> bool:
    return not (isinstance(raw, dict) and raw.get("route_out") is False)


class RouteOut(BaseModel):
    route_out: bool
    # Who stated it and when; None while nobody has.
    updated_by_name: Optional[str] = None
    updated_at: Optional[str] = None


class RouteOutUpdate(BaseModel):
    route_out: bool


def _route_out_view(session: Session, row: Optional[SystemConfig]) -> RouteOut:
    if row is None:
        return RouteOut(route_out=True)
    editor = row.updated_by and session.get(User, row.updated_by)
    return RouteOut(
        route_out=_route_out(row.value),
        updated_by_name=(editor.full_name or editor.username) if editor else None,
        updated_at=_iso_utc(row.updated_at),
    )


@router.get("/route-out", response_model=RouteOut, dependencies=_PLATFORM_READ)
def get_route_out(session: UnitOfWorkSession):
    """Whether the site has a route to the internet, and who said so when."""
    return _route_out_view(
        session,
        session.query(SystemConfig).filter_by(key=ROUTE_OUT_KEY).one_or_none(),
    )


@router.put("/route-out", response_model=RouteOut, dependencies=_PLATFORM_WRITE)
def put_route_out(
    update: RouteOutUpdate,
    current_user: User = Depends(get_current_active_user),
):
    """State whether the site has a route out. Same permission both ways: it
    describes the site, it is not a security control."""
    try:
        with unit_of_work() as session:
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": ROUTE_OUT_LOCK}
            )
            row = session.query(SystemConfig).filter_by(key=ROUTE_OUT_KEY).one_or_none()
            raw = row.value if row is not None else None
            if _route_out(raw) == update.route_out:
                return _route_out_view(session, row)
            payload = {"route_out": update.route_out}
            if row is None:
                row = SystemConfig(
                    key=ROUTE_OUT_KEY,
                    value=payload,
                    description="Whether this site has a route to the internet",
                    config_type="site",
                    updated_by=str(current_user.user_id),
                )
                session.add(row)
                action = "create"
            else:
                row.value = payload
                row.updated_by = str(current_user.user_id)
                action = "update"
            _for_user(current_user)._create_audit_log(
                session,
                config_type="site",
                config_key=ROUTE_OUT_KEY,
                action=action,
                old_value={"route_out": _route_out(raw)},
                new_value=payload,
                change_reason=(
                    "site has a route out"
                    if update.route_out
                    else "site has no route out"
                ),
            )
            session.flush()
            session.refresh(row)  # the stored updated_at, not the in-memory one
            return _route_out_view(session, row)
    except HTTPException:
        raise
    except Exception:
        logger.exception("route out was not saved")
        raise HTTPException(status_code=500, detail=INTERNAL_ERROR_DETAIL) from None


# The setup wizard's place, kept for the install rather than one browser, so a
# second admin or a new browser picks up where the first left off.
SETUP_STATE_KEY = "setup.wizard"
SETUP_STEP_COUNT = 5


class SetupState(BaseModel):
    furthest: int = Field(1, ge=1, le=SETUP_STEP_COUNT)
    passed: List[int] = Field(default_factory=list)
    finished: bool = False
    finished_by: Optional[str] = None
    finished_at: Optional[str] = None


class SetupStateUpdate(BaseModel):
    furthest: Optional[int] = Field(None, ge=1, le=SETUP_STEP_COUNT)
    passed: Optional[List[int]] = None
    finished: Optional[bool] = None


def _read_setup_state() -> SetupState:
    raw = get_config_service().get_system_config(SETUP_STATE_KEY) or {}
    try:
        return SetupState.model_validate(raw)
    except Exception:  # a hand-edited row must not keep everyone in the wizard
        logger.warning("Unreadable %s; reading as not started", SETUP_STATE_KEY)
        return SetupState()


@router.get("/setup-state", response_model=SetupState, dependencies=_PLATFORM_READ)
def get_setup_state():
    """Where the install is in the setup wizard, and whether someone finished it."""
    return _read_setup_state()


# Serialises two wizard saves. A progress write that read the row before
# "Go to console" must not land afterwards and clear finished.
SETUP_LOCK = 48751


@router.put("/setup-state", response_model=SetupState, dependencies=_PLATFORM_WRITE)
def put_setup_state(
    update: SetupStateUpdate,
    current_user: User = Depends(get_current_active_user),
):
    """Move the wizard on. Progress only grows: a step once passed stays passed,
    and the furthest step never moves back, so two admins cannot undo each other.
    A finish, once recorded, stays recorded."""
    if update.passed and any(not 1 <= n <= SETUP_STEP_COUNT for n in update.passed):
        raise HTTPException(status_code=422, detail="passed holds steps 1 to 5")
    try:
        with unit_of_work() as session:
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": SETUP_LOCK}
            )
            row = (
                session.query(SystemConfig).filter_by(key=SETUP_STATE_KEY).one_or_none()
            )
            raw = row.value if row is not None else None
            try:
                state = SetupState.model_validate(raw) if raw else SetupState()
            except Exception:  # a hand-edited row must not block the wizard
                logger.warning("Unreadable %s; reading as not started", SETUP_STATE_KEY)
                state = SetupState()
            if update.furthest is not None:
                state.furthest = max(state.furthest, update.furthest)
            if update.passed:
                state.passed = sorted(set(state.passed) | set(update.passed))
            if update.finished and not state.finished:
                state.finished = True
                state.finished_by = current_user.username
                state.finished_at = utcnow().isoformat()
            payload = state.model_dump()
            action = "update" if row is not None else "create"
            if row is None:
                session.add(
                    SystemConfig(
                        key=SETUP_STATE_KEY,
                        value=payload,
                        description="Setup wizard progress for this install",
                        config_type="setup",
                        updated_by=str(current_user.user_id),
                    )
                )
            else:
                row.value = payload
                row.updated_by = str(current_user.user_id)
            _for_user(current_user)._create_audit_log(
                session,
                config_type="setup",
                config_key=SETUP_STATE_KEY,
                action=action,
                old_value=raw if isinstance(raw, dict) else None,
                new_value=payload,
                change_reason="setup wizard",
            )
    except HTTPException:
        raise
    except Exception:
        logger.exception("setup state was not saved")
        raise HTTPException(status_code=500, detail=INTERNAL_ERROR_DETAIL) from None
    return state


def _secrets_set_map(integrations: dict) -> dict:
    """Per-integration ``{secret_field: bool}`` — booleans only, never the
    values, so the wizard can show "saved" without the browser seeing a secret."""
    result: dict = {}
    for iid in integrations:
        fields = secret_fields_for(iid)
        if fields:
            result[iid] = {
                field: bool(get_secret(env)) for field, env in fields.items()
            }
    return result


def _last_tests(integrations: dict) -> dict:
    """Each configured integration's last Test, from its Integration Health record."""
    try:
        records = source_health.read_all()
    except Exception as e:  # noqa: BLE001 - the settings still load without it
        logger.warning("Integration health read failed: %s", type(e).__name__)
        return {}
    out = {}
    for iid in integrations:
        test = source_health.last_test(records.get(iid), has_check(iid))
        if test:
            out[iid] = {**test, "at": _iso_utc(test["at"])}
    return out


def _copy_classes(
    session, instance_id: str, base: str, tools: Iterable[str], actor: str
) -> Dict[str, int]:
    """Copy each base tool's class row and binding to the instance's tool, in
    the caller's transaction, each with a trail entry naming ``actor``.

    ``base`` is the base's launched server, whose ``<server>_`` rows these are.

    Once, when a person creates the instance; afterwards the rows are its own.
    A withdrawn base row is not copied, and a binding needs its class row.
    """
    from core.integrations import bindings
    from core.response.ceiling import (
        store_tool_binding,
        store_tool_class,
        stored_classes,
    )
    from core.storage.models import ToolEffectClass

    base_bound = {n: b for n, b in bindings.merged().items() if b.server == base}
    names = {f"{base}_{t}" for t in tools} | set(base_bound)
    copied = bound = 0
    for name, effect in sorted(stored_classes(session, sorted(names)).items()):
        target = f"{instance_id}_{name[len(base) + 1 :]}"
        if len(target) > MAX_TOOL_NAME:
            continue
        source = session.get(ToolEffectClass, name)
        existing = session.get(ToolEffectClass, target)
        store_tool_class(
            session,
            target,
            existing.effect_class if existing is not None else None,
            effect,
            actor,
            pin=source.pinned_definition if source is not None else None,
        )
        copied += 1
        binding = base_bound.get(name)
        if binding is None:
            continue
        after = (
            {**bindings.stored_carrier(binding.carrier), "server": instance_id}
            if binding.carrier
            else bindings.stored_form(
                binding.capability or "", instance_id, binding.facts
            )
        )
        before = existing.binding if existing is not None else None
        store_tool_binding(session, target, before, after, actor)
        bound += 1
    return {"classes": copied, "bindings": bound}


def _remove_instance(
    session, instance_id: str, actor: str, user_id: str, reason: str, classes: bool
) -> List[str]:
    """Delete an integration's config row (and, for an instance, its class
    rows), and record its stored credentials' deletes, in the caller's
    transaction; each with a trail entry. A built-in's class rows describe its
    server's tools, shipped by migration, so they stay for the next connect.

    Returns the credential keys for the caller to delete (``core.sources.
    delete_stored``) once every entry is in, then its enabled state.
    """
    from core.sources import record_credential_deletes
    from core.storage.models import IntegrationConfig, SourceHealth

    row = session.get(IntegrationConfig, instance_id)
    if row is not None:
        write_config_audit(
            session,
            config_type="integration",
            config_key=instance_id,
            action="delete",
            old_value={**(row.config or {}), "enabled": bool(row.enabled)},
            new_value=None,
            changed_by=user_id,
            change_reason=reason,
        )
        session.delete(row)
    session.query(SourceHealth).filter_by(source_id=instance_id).delete()
    if classes:
        delete_tool_classes(session, f"{instance_id}_", actor)
    # Only what the store holds: a value from the environment is not the instance's.
    store = get_secrets_manager().write_backend
    keys = [k for k in secret_fields_for(instance_id).values() if store.get(k)]
    return record_credential_deletes(session, instance_id, actor, reason, keys=keys)


def _instances_allowed() -> Dict[str, Dict[str, Any]]:
    """Each integration's ``{allowed, reason}``: whether it offers a second
    instance, and why not when it doesn't."""
    out: Dict[str, Dict[str, Any]] = {}
    for descriptor in iter_descriptors():
        allowed, reason = instances_allowed(descriptor.id)
        out[descriptor.id] = {"allowed": allowed, "reason": reason}
    return out


def _base_tools(registry: Any, base: str) -> Optional[List[str]]:
    """The base server's tool names as connected in this process, or None."""
    if registry is None or base not in registry.get_active_servers():
        return None
    tools = getattr(registry, "_tools_cache", {}).get(base) or []
    return [t["name"] for t in tools if t.get("name")]


def _new_instances(
    config: "IntegrationsConfig", stored: Dict[str, Any], registry: Any
) -> Dict[str, str]:
    """The instances this save creates, id -> base; 400 naming why when one
    cannot be. A saved instance keeps its ``instance_of``."""
    saved = instances(stored)
    try:
        taken = list((applied_sources().get("sources") or {}))
    except Exception:  # noqa: BLE001 - the catalog merge refuses a clash too
        taken = []
    created: Dict[str, str] = {}
    for integration_id, raw in list(config.integrations.items()):
        raw = dict(raw or {})
        asked = raw.get(INSTANCE_OF)
        if integration_id in saved:
            if asked not in (None, saved[integration_id]):
                raise HTTPException(
                    status_code=400,
                    detail=f"Integration '{integration_id}' is an instance of "
                    f"{saved[integration_id]}; that cannot change",
                )
            raw[INSTANCE_OF] = saved[integration_id]
            config.integrations[integration_id] = raw
            continue
        if asked is None and base_of(integration_id) is None:
            continue
        refused = (
            f"{integration_id} is taken: an integration has this id"
            if integration_id in stored
            else instance_refusal(
                integration_id,
                asked,
                base_tools=(
                    # The connected tools are the launched server's.
                    _base_tools(registry, launched_server(asked) or "")
                    if isinstance(asked, str)
                    else None
                ),
                taken=taken,
                other_instances=[*saved, *created],
            )
        )
        if refused:
            raise HTTPException(
                status_code=400,
                detail=f"Integration '{integration_id}' cannot be added as an "
                f"instance: {refused}",
            )
        created[integration_id] = str(asked)
    return created


def _no_copy_reason(current_user: User) -> Optional[str]:
    """Why a new instance's classes and bindings would not be copied: the rule
    for loosening a tool's class (PUT /api/v1/autonomy/tools/{name})."""
    if is_machine_request(current_user):
        return "a service account or API token created it"
    if missing_permission(str(current_user.user_id), "ai_autonomy.write"):
        return "its creator does not hold ai_autonomy.write"
    try:
        return "autonomy is stopped" if read_ceiling().stopped else None
    except Exception:  # noqa: BLE001
        return "the autonomy ceiling could not be read"


def _refuse_uncopied_emulators(created: Dict[str, str], why: Optional[str]) -> None:
    """400 when an instance whose base runs emulations would start unbound:
    only an emulator binding holds its tools to the Emulators host list."""
    from core.integrations import bindings

    if not created or not why:
        return
    emulating = {
        b.server
        for b in bindings.merged().values()
        if b.capability == bindings.EMULATION
    }
    for instance_id, base in created.items():
        if launched_server(base) in emulating:
            raise HTTPException(
                status_code=400,
                detail=f"Integration '{instance_id}' cannot be added as an instance: "
                f"{base} runs emulations, and its tools would not be bound as "
                f"emulators because {why}",
            )


def _copy_instance_classes(
    created: Dict[str, str], registry: Any, current_user: User, why: Optional[str]
) -> Dict[str, Any]:
    """Copy each new instance's base classes and bindings, unless ``why``
    says they are not copied; then its tools ask first."""
    out: Dict[str, Any] = {}
    for instance_id, base in created.items():
        if serverless(base):
            continue  # launches nothing: no tools to copy
        if why:
            out[instance_id] = {"classes": 0, "bindings": 0, "not_copied": why}
            continue
        try:
            # Rows and bindings are keyed by the launched server, not the id.
            server = launched_server(base) or base
            with unit_of_work() as session:
                out[instance_id] = _copy_classes(
                    session,
                    instance_id,
                    server,
                    _base_tools(registry, server) or [],
                    current_user.principal_id,
                )
        except Exception as exc:
            logger.exception("Classes of %s not copied", instance_id)
            raise HTTPException(
                status_code=500,
                detail=f"Instance '{instance_id}' was saved, but its tool classes "
                f"were not copied ({type(exc).__name__})",
            ) from exc
    return out


@router.get("/integrations", dependencies=_INTEGRATIONS_READ)
def get_integrations_config():
    """
    Get integrations configuration.

    Returns:
        Configuration status and enabled integrations
    """
    try:
        # Same reader the daemon uses: database rows when the table has any,
        # JSON file only when it is empty or unreachable.
        loaded = load_integrations_config(get_config_service())
        if not loaded["configured"]:
            return {
                "configured": False,
                "enabled_integrations": [],
                "integrations": {},
                "last_test": {},
            }

        # Redact registered secret fields so the frontend never receives
        # plaintext credentials. Pre-secret-store rows may still contain
        # them — strip on read so any legacy plaintext is sanitized.
        redacted = {
            iid: redact_secrets(iid, cfg or {})
            for iid, cfg in loaded["integrations"].items()
            if iid != AUDIT_FEED_INTEGRATION_ID
        }
        return {
            "configured": True,
            "enabled_integrations": [
                iid
                for iid in loaded["enabled_integrations"]
                if iid != AUDIT_FEED_INTEGRATION_ID
            ],
            "integrations": redacted,
            # Each saved instance -> the integration it is an instance of (#5353).
            "instances": instances(redacted),
            "instances_allowed": _instances_allowed(),
            "secrets_set": _secrets_set_map(redacted),
            # {id: {at, success, error}} from POST .../test; untested ids absent
            "last_test": _last_tests(redacted),
        }
    except Exception as e:
        logger.error(f"Error getting integrations config: {e}")
        return {
            "configured": False,
            "enabled_integrations": [],
            "integrations": {},
            "last_test": {},
            "error": INTERNAL_ERROR_DETAIL,
        }


class Refusal(NamedTuple):
    """Why a save is refused: the field it names (None for the whole form),
    the reason as that field shows it, and the save's 400 detail."""

    field: Optional[str]
    reason: str
    detail: str


def integration_refusal(
    integration_id: str, asked: Dict[str, Any], saved: Dict[str, Any]
) -> Optional[Refusal]:
    """The per-integration rules a save applies, for the save and the draft check.

    ``asked`` is the config to be saved, ``saved`` the stored one: some rules
    check only a changed value, since a toggle re-saves every row.
    """
    base = base_of(integration_id)

    def on(card: Any) -> bool:
        return card.id in (integration_id, base)

    def per_field(
        label: str,
        rule: Callable[..., Optional[str]],
        fields: Dict[str, Any],
        *args: Any,
    ) -> Optional[Refusal]:
        for field, value in fields.items():
            if why := rule(field, value, *args):
                return Refusal(field, why, f"{label}: {field} {why}.")
        return None

    if on(METRICS_ENDPOINT):
        token = secret_fields_for(integration_id)["token"]
        if asked.get("token") or any(
            asked.get(f) != saved.get(f)
            for f in ("url", "interval_seconds", "metric_names")
        ):
            if r := metrics_client.refusal(asked, stored_token=bool(get_secret(token))):
                return Refusal(r[0], r[1], r[1])
    if on(RSS):
        # Public https only.
        if any(asked.get(f) != saved.get(f) for f in ("url", "interval_seconds")):
            if r := rss_client.refusal(asked):
                return Refusal(r[0], r[1], r[1])
    if on(HTTP_PUSH):
        if r := per_field("HTTP Push", field_refusal, asked):
            return r
    if on(SQS_RELAY):
        if r := per_field("SQS Webhook Relay", relay_refusal, asked):
            return r
        if why := aws.role_refusal(asked):
            return Refusal(None, why, f"SQS Webhook Relay: {why}.")
    for card, label in ((AWS_SECURITY_HUB, "AWS Security Hub"), (AWS_MCP, "AWS MCP")):
        if on(card):
            if r := per_field(label, aws.field_refusal, asked):
                return r
            if why := aws.role_refusal(asked):
                return Refusal(None, why, f"{label}: {why}.")
    # Only a change is checked for these: a row saved before their rules
    # existed must not block a toggle. basic is OpenSearch's own mode, beside
    # the shared AWS ones.
    changed = {f: v for f, v in asked.items() if v != saved.get(f)}
    if on(AMAZON_SECURITY_LAKE):
        label = "Amazon Security Lake"
        if r := per_field(label, aws.field_refusal, changed, aws.ROLE_MODES):
            return r
        if changed and (why := aws.role_refusal(asked)):
            return Refusal(None, why, f"{label}: {why}.")
    if on(OPENSEARCH):
        if r := per_field("OpenSearch", opensearch_refusal, changed):
            return r
        if changed and (why := aws.role_refusal(asked)):
            return Refusal(None, why, f"OpenSearch: {why}.")
    if on(JIRA):
        if why := resolution_map_refusal(RESOLUTION_MAP, asked.get(RESOLUTION_MAP)):
            return Refusal(RESOLUTION_MAP, why, f"Jira: {RESOLUTION_MAP} {why}.")
    return None


@router.post("/integrations", dependencies=_INTEGRATIONS_WRITE)
def set_integrations_config(
    config: IntegrationsConfig,
    current_user: User = Depends(get_current_active_user),
    registry: Any = Depends(provide_mcp_registry),
):
    """
    Set integrations configuration.

    A new id ``<integration-id>-<label>`` with ``instance_of`` adds an instance
    of a launched integration (#5353), checked before anything is written; a
    person's creation copies its base's tool classes and bindings.

    Secret-typed fields (registered in ``core.integrations.integration_secrets``) are
    routed to the encrypted secrets store via ``set_secret`` and stripped
    from the dict that lands in the DB / JSON file. Empty strings are
    treated as "keep existing secret" (matches the S3 endpoint convention)
    so editing non-secret fields without re-typing the password doesn't
    clobber stored credentials, unless a destination field (URL, host, ...) also
    changed or TLS trust was loosened (verify_ssl off, ca_cert_path or proxy_type
    changed): then every stored secret must be re-entered (HTTP 400 otherwise),
    so a saved credential is never carried to a destination its owner did not
    choose. A failed secret write or integration-config
    row is HTTP 500; the detail names the integration and field, never the value.

    Args:
        config: Integrations configuration

    Returns:
        Success status
    """
    config_service = _for_user(current_user)

    # A declared source keeps only its declared credentials (#5302): anything
    # else would land in plaintext, and a source not accepted stores nothing.
    for integration_id in list(config.integrations):
        if integration_id.startswith("source-"):
            declared = secret_fields_for(integration_id)
            kept = {
                f: v
                for f, v in (config.integrations[integration_id] or {}).items()
                if f in declared
            }
            if kept:
                config.integrations[integration_id] = kept
            else:
                del config.integrations[integration_id]

    created = _new_instances(
        config, load_integrations_config(config_service)["integrations"], registry
    )
    no_copy = _no_copy_reason(current_user) if created else None
    _refuse_uncopied_emulators(created, no_copy)

    # A stored credential is sent to whatever destination is saved, so moving
    # one requires the caller to supply the credential again. Checked for every
    # integration before anything is written.
    declared_row = applied_integrations(fresh=True)
    unread: list[str] = []  # secret store keys to drop once every check passed
    for integration_id, raw_config in config.integrations.items():
        # The syslog feed has its own route and audit.forward. A settings save
        # must not retarget it, and must not write a second trail entry for it.
        if integration_id == AUDIT_FEED_INTEGRATION_ID:
            continue
        refused = [
            field
            for field in unstorable_secret_fields(integration_id)
            if (raw_config or {}).get(field)
        ]
        if refused:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Integration '{integration_id}' cannot store a secret in "
                    f"{', '.join(refused)}: a Custom Integration's id must start "
                    "with 'custom-' and its field names use only a-z, 0-9 and _."
                ),
            )
        # The official Splunk MCP server is reached over https only; say so at
        # save rather than as a connect failure on its row.
        mcp_url = str((raw_config or {}).get("url") or "").strip()
        if integration_id == "splunk-mcp" and mcp_url:
            raw_config["url"] = mcp_url  # stored as checked, not with stray spaces
            parts = urlsplit(mcp_url)
            if parts.scheme != "https" or not parts.hostname:
                raise HTTPException(
                    status_code=400,
                    detail="Splunk (Official MCP): the URL must be https with a host.",
                )
        stored = config_service.get_integration_config(integration_id) or {}
        # Any integration may point at a self-hosted service, never at the
        # cloud-metadata address; each client checks again when it connects.
        # Only a changed URL is checked: a toggle re-saves every row.
        for field, value in (raw_config or {}).items():
            if (
                isinstance(value, str)
                and value.strip().lower().startswith(("http://", "https://"))
                and value != (stored.get("config") or {}).get(field)
                and (why := destination_refusal(value))
            ):
                raise HTTPException(
                    status_code=400,
                    detail=f"Integration '{integration_id}': {field} is refused ({why}).",
                )
        # Declared mode (#5812): what integrations/<id>.md sets is changed there.
        if refused := console_refusal(
            integration_id,
            raw_config or {},
            integration_id in config.enabled_integrations,
            stored,
            declared_row,
        ):
            raise HTTPException(status_code=409, detail=refused)
        if refusal := integration_refusal(
            integration_id, raw_config or {}, stored.get("config") or {}
        ):
            raise HTTPException(status_code=400, detail=refusal.detail)
        missing = credentials_to_resupply(
            integration_id, stored.get("config") or {}, raw_config or {}
        )
        # A secret an OpenSearch card's mode never reads (its form hides it), or
        # a Splunk password a saved token outranks, is not asked for, but
        # dropped so it cannot follow the card to where it now connects.
        unread_of = {OPENSEARCH.id: unread_secrets, SPLUNK.id: splunk_unread_secrets}
        reads = unread_of.get(base_of(integration_id) or integration_id)
        if reads:
            drop = [f for f in missing if f in reads(raw_config or {})]
            unread += [secret_fields_for(integration_id)[f] for f in drop]
            missing = [f for f in missing if f not in drop]
        if missing:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Integration '{integration_id}' connects somewhere new; "
                    f"enter its credential again ({', '.join(missing)}) to save."
                ),
            )

    # A per-pod state directory would keep the credential on one pod until it
    # restarts; refuse before anything is written.
    if secret_writes_refused() and any(
        value
        for integration_id, raw_config in config.integrations.items()
        for value in split_secrets(integration_id, raw_config)[0].values()
    ):
        raise HTTPException(status_code=500, detail=SECRET_WRITE_REFUSED_DETAIL)
    for env_key in unread:
        delete_secret(env_key)

    # Build a sanitized integrations dict (no secrets) for DB/JSON
    # persistence. Apply secret writes to the encrypted store.
    sanitized_integrations: dict = {}
    not_stored: list[str] = []
    kev_changed: list[str] = []
    identity_changed: list[str] = []
    from core.reporting import identity_counts, kev_hosts

    for integration_id, raw_config in config.integrations.items():
        if integration_id == AUDIT_FEED_INTEGRATION_ID:
            continue
        secrets, non_secrets = split_secrets(integration_id, raw_config)
        field_by_env = {
            env: field for field, env in secret_fields_for(integration_id).items()
        }

        # Empty string ⇒ user didn't re-type the secret on edit; leave
        # the existing encrypted value untouched. Non-empty ⇒ overwrite.
        credential_changed = False
        for env_key, value in secrets.items():
            if value == "":
                continue
            credential_changed = credential_changed or get_secret(env_key) != value
            if not set_secret(env_key, value):
                field = field_by_env.get(env_key, env_key)
                logger.error(
                    f"Failed to write secret '{env_key}' for "
                    f"integration '{integration_id}'"
                )
                not_stored.append(
                    f"integration '{integration_id}' field '{field}' ({env_key})"
                )

        sanitized_integrations[integration_id] = non_secrets

        enabled = integration_id in config.enabled_integrations
        if integration_id in kev_hosts.SOURCES and enabled:
            # A changed save of a KEV source starts a KEV results refresh
            # (#5915, #5918); a toggle re-saves every row, so an unchanged one does not.
            before = config_service.get_integration_config(integration_id) or {}
            if (
                credential_changed
                or not before.get("enabled")
                or (before.get("config") or {}) != non_secrets
            ):
                kev_changed.append(integration_id)
        for provider, source in identity_counts.SOURCE.items():
            if integration_id == source and enabled:
                # Same rule as above: a changed save of an identity provider's integration starts that provider's identity refresh (#6168, #6169, #6578).
                before = config_service.get_integration_config(integration_id) or {}
                if (
                    credential_changed
                    or not before.get("enabled")
                    or (before.get("config") or {}) != non_secrets
                ):
                    identity_changed.append(provider)
        success = config_service.set_integration_config(
            integration_id=integration_id,
            config=non_secrets,
            enabled=enabled,
            change_reason="Updated via Settings UI",
            credential_changed=credential_changed,
        )
        if not success:
            logger.error(f"Failed to save integration '{integration_id}'")
            not_stored.append(f"integration '{integration_id}' config")

    if not_stored:
        raise HTTPException(
            status_code=500,
            detail=(
                "Failed to save integrations configuration: "
                + "; ".join(f"{item} was not stored" for item in not_stored)
            ),
        )

    _mirror_to_file(
        "integrations_config.json",
        {
            "enabled_integrations": config.enabled_integrations,
            "integrations": sanitized_integrations,
        },
    )

    if kev_changed:
        try:
            kev_hosts.request(kev_changed)  # starts the pass in its own thread
        except Exception:  # noqa: BLE001 - the daily pass reads it anyway
            logger.exception("KEV refresh could not be requested")
    if identity_changed:
        try:
            identity_counts.request(identity_changed)  # only with the module on
        except Exception:  # noqa: BLE001 - the daily pass reads it anyway
            logger.exception("Identity refresh could not be requested")

    result: Dict[str, Any] = {
        "success": True,
        "message": "Integrations configuration saved",
    }
    if created:
        # Every process merges it into its catalog on its next sources pass.
        result["instances_created"] = _copy_instance_classes(
            created, registry, current_user, no_copy
        )
    return result


@router.get("/integration-definitions", dependencies=_INTEGRATIONS_READ)
def get_integration_definitions() -> Dict[str, Any]:
    """Each descriptor's card and form (``core.integrations._base.definitions``).

    Definitions only: no saved value, so no config row or secret is read.
    """
    return {"definitions": definitions()}


@router.get(
    "/integration-definitions/{integration_id}/logo",
    dependencies=_INTEGRATIONS_READ,
)
def get_integration_logo(integration_id: str) -> Response:
    """The SVG a descriptor names, read from that descriptor's own folder."""
    descriptor = get_descriptor(integration_id)
    folder = descriptor_folder(integration_id)
    name = descriptor.logo if descriptor else None
    if not (name and folder and LOGO_NAME.fullmatch(name)):
        raise HTTPException(status_code=404, detail="No logo")
    path = (folder / name).resolve()
    if path.parent != folder or not path.is_file():
        raise HTTPException(status_code=404, detail="No logo")
    return Response(
        content=path.read_bytes(),
        media_type="image/svg+xml",
        headers={
            # An SVG can carry script: opened on its own it runs none of it.
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "public, max-age=86400",
        },
    )


class DraftConfig(BaseModel):
    config: Dict[str, Any] = Field(default_factory=dict)


@router.post("/integrations/{integration_id}/check", dependencies=_INTEGRATIONS_WRITE)
def check_integration_draft(integration_id: str, draft: DraftConfig) -> Dict[str, Any]:
    """The refusal a save of ``draft`` would answer, without saving it.

    Compared against the stored config as the save does, so a rule that checks
    only a changed value is held to the same here.
    """
    # integrations.write: a draft check only helps someone who can save, and
    # the metrics and RSS rules resolve addresses. Only an integration with a
    # field the form asks about.
    descriptor = get_descriptor(base_of(integration_id) or integration_id)
    if not (descriptor and any(f.server_checked for f in descriptor.fields)):
        raise HTTPException(status_code=404, detail="No draft check")
    stored = get_config_service().get_integration_config(integration_id) or {}
    refusal = integration_refusal(
        integration_id, draft.config, stored.get("config") or {}
    )
    return {"refusal": refusal._asdict() if refusal else None}


@router.get("/integrations/loglm/status", dependencies=_INTEGRATIONS_READ)
async def get_loglm_status() -> Dict[str, Any]:
    """LogLM's one status (#6089): intake on/off (the ``loglm`` row's
    ``enabled``), findings received, and pushes refused while off."""
    refused = await loglm_status.rejected_while_off()
    try:
        return await run_in_threadpool(loglm_status.read, refused)
    except Exception:
        logger.exception("LogLM status read failed")
        raise HTTPException(status_code=500, detail=INTERNAL_ERROR_DETAIL) from None


@router.get("/integrations/declared", dependencies=_INTEGRATIONS_READ)
def get_declared_integrations() -> Dict[str, Any]:
    """Shipped integrations declared in integrations/ (#5812): each file's
    switch and non-secret fields, applied, pending (what accepting changes and
    which stored credentials it deletes) or skipped and why, and the rejection
    if any. Never a credential value."""
    return integrations_view()


class IntegrationsAcceptBody(BaseModel):
    """The revision, hash and integrations the person reviewed; a mismatch is a 409."""

    revision: str
    hash: str
    integrations: List[str] = Field(min_length=1)


@router.post("/integrations/accept")
def accept_integrations_pending(
    body: IntegrationsAcceptBody,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Accept declared integrations that move where a set credential goes. A
    person's act: each one's stored credentials are deleted with a trail
    entry, then its file applies."""
    refuse_unreviewed(
        current_user,
        lambda: applied_integrations(fresh=True),
        body.revision,
        body.hash,
        machine="A service account or API token cannot accept a declared integration",
        then=lambda: deny_unless(current_user.user_id, "integrations.install"),
    )
    who = current_user.username or str(current_user.user_id)
    try:
        accept_integrations(
            body.integrations, body.revision, body.hash, str(current_user.user_id), who
        )
    except IntegrationsRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return integrations_view()


@router.delete("/integrations/{integration_id}", dependencies=_INTEGRATIONS_WRITE)
async def delete_integration_instance(
    integration_id: str,
    current_user: User = Depends(get_current_active_user),
    mcp_client=Depends(provide_mcp_client),
    registry: Any = Depends(provide_mcp_registry),
):
    """Remove a saved integration: its config row, stored credentials and
    enabled state, each with a trail entry, and stop its server. An instance
    (#5353) also loses its ``<id>_`` class rows; a built-in keeps them, and
    its catalogue servers are switched off rather than dropped."""
    from core.integrations._base.descriptor import get_descriptor
    from core.integrations.mcp.reload import apply_catalog
    from core.integrations.mcp.runner import RunnerServer, runner_url
    from core.integrations.mcp.service import MCPService
    from core.sources import delete_stored

    saved = await run_in_threadpool(instances)
    is_instance = integration_id in saved
    loaded = await run_in_threadpool(load_integrations_config)
    if not is_instance and (
        integration_id not in loaded["integrations"]
        or base_of(integration_id)
        or not get_descriptor(integration_id)
        # LogLM's row is its intake switch: removing it would switch intake on unseen
        or integration_id == loglm_status.LOGLM
    ):
        raise HTTPException(
            status_code=404,
            detail=f"'{integration_id}' has no saved settings to remove",
        )
    reason = "instance removed" if is_instance else "integration removed"
    # An instance is its own server; a built-in's are its descriptor's.
    servers = (
        [integration_id]
        if is_instance
        else list(get_descriptor(integration_id).mcp_server_names)
    )
    svc = getattr(mcp_client, "mcp_service", None)

    def remove() -> None:
        with unit_of_work() as session:
            keys = _remove_instance(
                session,
                integration_id,
                current_user.principal_id,
                str(current_user.user_id),
                reason,
                classes=is_instance,
            )
            # An instance's on/off state goes with it; a built-in's servers are
            # switched off, saved as an explicit False rather than dropped.
            state = MCPService.enabled_state()
            for server in servers:
                write_config_audit(
                    session,
                    config_type="mcp",
                    config_key=f"mcp.server:{server}",
                    action="delete" if is_instance else "update",
                    old_value={"enabled": MCPService.is_server_enabled(server, state)},
                    new_value=None if is_instance else {"enabled": False},
                    changed_by=str(current_user.user_id),
                    change_reason=reason,
                )
            try:
                delete_stored(keys)  # last, after every trail entry is in
            except SourcesRefused as exc:
                raise HTTPException(exc.status_code, exc.detail) from exc
            for server in servers:
                if is_instance:
                    state.pop(server, None)
                else:
                    state[server] = False
            MCPService._save_enabled_state(svc or MCPService, state, session)  # type: ignore[arg-type]
        # The file is only read when no row is left, so it must not bring this back.
        _mirror_to_file(
            "integrations_config.json",
            {
                "enabled_integrations": [
                    i for i in loaded["enabled_integrations"] if i != integration_id
                ],
                "integrations": {
                    i: cfg
                    for i, cfg in loaded["integrations"].items()
                    if i != integration_id
                },
            },
        )

    await run_in_threadpool(remove)

    # This process drops it now; the others on their next sources pass.
    if svc is not None and mcp_client is not None:
        try:
            catalog = await run_in_threadpool(svc.load_catalog)
            await apply_catalog(svc, mcp_client, registry, catalog)
        except Exception as exc:  # noqa: BLE001 - removed either way
            logger.warning(
                "Catalog not reapplied after removing %s: %s", integration_id, exc
            )
    for server in servers:
        if url := runner_url(server):
            try:
                await RunnerServer(url, server, dict, lambda: False).stop()
            except (
                Exception
            ) as exc:  # noqa: BLE001 - not running, or the runner is down
                logger.debug("Runner stop for %s: %s", server, exc)
    return {"success": True, "removed": integration_id}


def _connected_session(mcp_client: Any, server_name: str) -> Any:
    """Live session for a server that is already connected, if any.

    ``connect_to_server`` returns early in that case and does not call
    ``list_tools``. Anything else (including a MagicMock client) is not a session.
    """
    sessions = getattr(mcp_client, "persistent_sessions", None)
    if not isinstance(sessions, dict):
        return None
    holder = sessions.get(server_name)
    if holder is None or not getattr(holder, "is_connected", False):
        return None
    return getattr(holder, "session", None)


async def _probe_mcp_server(
    mcp_client: Any,
    server_name: str,
    *,
    persistent: bool,
    skip_enabled_check: bool,
) -> Dict[str, Any]:
    """Connect and, when a session was already up, list its tools."""
    already = _connected_session(mcp_client, server_name)
    error: Optional[str] = None
    missing: Optional[List[str]] = None
    try:
        ok = await mcp_client.connect_to_server(
            server_name,
            persistent=persistent,
            skip_enabled_check=skip_enabled_check,
        )
    except Exception as exc:  # noqa: BLE001
        ok = False
        error = f"{type(exc).__name__}: {exc}"
    else:
        if ok and already is not None:
            try:
                await already.list_tools()
            except Exception as exc:  # noqa: BLE001
                ok = False
                error = f"{type(exc).__name__}: {exc}"
        if not ok and error is None:
            error = mcp_client.get_last_error(server_name)
            missing = mcp_client.get_missing_credentials(server_name)

    result: Dict[str, Any] = {"name": server_name, "success": bool(ok)}
    if not ok:
        result["error"] = error or "connection failed"
    if missing:
        result["missing_credentials"] = missing
    return result


def _test_result(
    integration_id: str,
    *,
    success: bool,
    errors: List[Optional[str]],
    servers: List[Dict[str, Any]],
    outcome: Any,
) -> dict:
    """Record Test and shape its answer.

    A check that did not run is not a failure and is not stored as a pass:
    the record keeps whatever the last real check said. A real check's line
    is fixed text; nothing from the vendor is added to it.
    """
    credentials = None
    check = None
    unchecked = isinstance(outcome, NotChecked)
    if unchecked:
        # The read did not run. A probe that failed beside it is not a failed Test.
        credentials = {"success": None, "message": outcome.reason}
        success = True
        errors = []
    elif outcome is not None:
        credentials = {"success": outcome[0], "message": outcome[1]}
        check = outcome
        if not outcome[0]:
            success = False
            errors.append(outcome[1])
    error_summary = "; ".join(error for error in errors if error) or None
    # A probe that started and a check that did not run must not read as healthy.
    if not (unchecked and success):
        source_health.record_test(
            integration_id, success=success, error=error_summary, check=check
        )
    if unchecked and success:
        message, reason = outcome.reason, "not_checked"
    elif success:
        message, reason = f"Integration '{integration_id}' connected.", None
    else:
        message = error_summary or f"Integration '{integration_id}' failed to connect."
        reason = None
    result: Dict[str, Any] = {
        "success": success,
        "message": message,
        "servers": servers,
    }
    if reason is not None:
        result["reason"] = reason
    if credentials is not None:
        result["credentials"] = credentials
    return result


def _probe_error_summary(servers: List[Dict[str, Any]]) -> Optional[str]:
    parts = []
    for server in servers:
        if server["success"]:
            continue
        error = server.get("error")
        parts.append(f"{server['name']}: {error}" if error else server["name"])
    return "; ".join(parts) or None


async def _probe_connector_integration(integration_id: str, current_user: User) -> dict:
    username = getattr(current_user, "username", None) or "unknown"
    try:
        message = await extension_sessions.probe_connector(integration_id, username)
        success, error = True, None
    except extension_sessions.ExtensionSessionError as exc:
        success, message, error = False, str(exc), str(exc)

    source_health.record_test(integration_id, success=success, error=error)
    return {"success": success, "message": message}


@router.post("/integrations/{integration_id}/test", dependencies=_INTEGRATIONS_WRITE)
async def test_integration(
    integration_id: str,
    current_user: User = Depends(get_current_active_user),
    bridge: IntegrationBridgeService = Depends(provide_integration_bridge),
    mcp_client=Depends(provide_mcp_client),
):
    """Probe the MCP servers behind an integration, or its connector URL.

    A UI-extension connector (stored ``connectorUrl``, no MCP server) is probed
    over HTTP instead. A catalog entry with no server and no credential check
    is not testable. One with a check and no server (Cloudforce One) skips the
    probe and runs the check. A stored
    config of ``{}`` is still configured — secret-only rows keep the secret
    outside this dict. The integration's enabled flag does not block the
    probe: enabled MCP servers are contacted, and if none are enabled every
    declared server is probed with a temporary session. The alert sources
    (Splunk, Elastic, OpenSearch, Sentinel, Security Hub, Defender, CrowdStrike)
    and the other integrations with a fixed read are also read with their saved
    credentials (``credentials`` in the answer): a server starts whatever it
    is pointed at. A read that does not run (no read-only call, no credential
    saved, or the tool server is off) is ``not_checked``, not a failure, and
    nothing is stored for it.
    """
    server_names = list(bridge.server_names_for(integration_id))
    integrations = bridge.load_integration_config().get("integrations", {})
    # A UI-extension connector has no MCP server of its own: probe its URL.
    stored = integrations.get(integration_id) or {}
    if not server_names and stored.get("connectorUrl"):
        return await _probe_connector_integration(integration_id, current_user)
    if not server_names and not has_check(integration_id):
        return {
            "success": False,
            "reason": "not_testable",
            "message": f"Integration '{integration_id}' is not testable.",
        }

    # Membership, not a non-empty dict. A secret-only row (VirusTotal) is stored
    # as {} after split_secrets and is still configured.
    if integration_id not in integrations:
        raise HTTPException(status_code=400, detail="Integration not configured")

    # Cloudforce One has a check and no MCP server, so there is nothing to probe.
    if not server_names:
        return _test_result(
            integration_id,
            success=True,
            errors=[],
            servers=[],
            outcome=await check_credentials(integration_id),
        )

    if mcp_client is None:
        return {
            "success": False,
            "message": "MCP client is not available.",
            "servers": [],
        }

    mcp_service = getattr(mcp_client, "mcp_service", None)
    if mcp_service is not None:
        try:
            mcp_service.reload_server_configs()
        except Exception as exc:  # noqa: BLE001
            logger.debug("reload_server_configs before test failed: %s", exc)

    enabled = [
        name
        for name in server_names
        if mcp_service is not None and mcp_service.is_server_enabled(name)
    ]
    from core.integrations.mcp.reload import spawn_changed

    # A remote session keeps the URL and headers it was opened with: after a
    # save changes them (splunk-mcp's token), test what is saved, not that.
    for name in enabled:
        server = mcp_service.servers.get(name)
        session = mcp_client.persistent_sessions.get(name)
        try:
            stale = bool(
                server
                and server.url
                and session
                and await run_in_threadpool(
                    spawn_changed, mcp_service, server, server, session
                )
            )
            if stale and await mcp_client.disconnect_from_server(name):
                # Else connect_to_server short-circuits on the cached tools.
                mcp_client.tools_cache.pop(name, None)
            elif stale:
                logger.warning("Test of %s reuses a stale session", name)
        except Exception as exc:  # noqa: BLE001 - the probe still runs
            logger.warning("Stale-session check for %s failed: %s", name, exc)

    # None enabled: probe every declared server without turning it on.
    temporary = not enabled
    targets = server_names if temporary else enabled

    servers = []
    for name in targets:
        servers.append(
            await _probe_mcp_server(
                mcp_client,
                name,
                persistent=not temporary,
                skip_enabled_check=temporary,
            )
        )
    success = all(server["success"] for server in servers)
    errors: List[Optional[str]] = [] if success else [_probe_error_summary(servers)]

    # The servers starting says nothing about the URL or credentials, so read
    # the saved settings against the real service (read-only) before saying Good.
    # It runs whatever the probe said, as its own result: an alert source's
    # adapter reads with these settings directly, not through an MCP server
    # that may need other config or a browser sign-in. A read that did not
    # run comes back not checked, which is not a failure.
    return _test_result(
        integration_id,
        success=success,
        errors=errors,
        servers=servers,
        outcome=await check_credentials(integration_id),
    )


@router.get("/general", dependencies=_PLATFORM_READ)
def get_general_config():
    """Get general application settings; 503 when the database read fails."""
    try:
        value = get_config_service().read_system_config("general.settings")
    except Exception as e:
        logger.error("Error getting general config: %s", e)
        raise HTTPException(
            status_code=503, detail="Could not read the general settings"
        ) from e
    # Rows written before the removal still carry the dead keys
    return GeneralConfig.model_validate(value or {}).model_dump()


@router.post("/general", dependencies=_PLATFORM_WRITE)
def set_general_config(
    config: GeneralConfig,
    current_user: User = Depends(get_current_active_user),
):
    """
    Set general application settings.

    Args:
        config: General configuration

    Returns:
        Success status
    """
    config_data = {
        "show_notifications": config.show_notifications,
        "enable_keyring": config.enable_keyring,
    }

    # Save to database
    config_service = _for_user(current_user)
    success = config_service.set_system_config(
        key="general.settings",
        value=config_data,
        description="General application settings",
        config_type="general",
        change_reason="Updated via Settings UI",
    )

    if not success:
        raise HTTPException(
            status_code=500, detail="Failed to save configuration to database"
        )

    existing = _load_json_config(vigil_path("general_config.json"))
    _mirror_to_file("general_config.json", {**existing, **config_data})

    # Update the global secrets manager if keyring setting changed
    try:
        # Force reinitialize with new setting
        from core import secrets_manager as sm_module

        sm_module._secrets_manager = None  # Reset global instance
        get_secrets_manager(enable_keyring=config.enable_keyring)
        logger.info(f"Secrets manager updated: enable_keyring={config.enable_keyring}")
    except Exception as e:
        logger.warning(f"Could not update secrets manager: {e}")

    return {"success": True, "message": "General settings saved"}


class OperatorInstructions(BaseModel):
    """Deployment-wide text appended to every agent run's system prompt (#4918)."""

    text: str = ""


@router.get("/operator-instructions", dependencies=_PLATFORM_READ)
def get_operator_instructions():
    """The saved instructions; empty text when none are set."""
    try:
        value = get_config_service().read_system_config(OPERATOR_INSTRUCTIONS_KEY)
    except Exception as e:
        logger.error("Error getting operator instructions: %s", e)
        raise HTTPException(
            status_code=503, detail="Could not read the operator instructions"
        ) from e
    return {
        "text": (value or {}).get("text") or "",
        "max_bytes": MAX_SYSTEM_PROMPT_BYTES,
    }


@router.post("/operator-instructions", dependencies=_PLATFORM_WRITE)
def set_operator_instructions(
    config: OperatorInstructions,
    current_user: User = Depends(get_current_active_user),
):
    """Save the instructions. Runs started after this carry them; empty clears."""
    text = config.text.strip()
    try:
        validate_system_prompt(text, source="operator_instructions")
    except ValueError as e:
        # A string detail, so the console can say why rather than "422".
        raise HTTPException(
            status_code=422,
            detail=str(e)
            .replace("system_prompt exceeds", "The instructions exceed")
            .replace("system_prompt contains", "The instructions contain"),
        ) from None
    if not _for_user(current_user).set_system_config(
        key=OPERATOR_INSTRUCTIONS_KEY,
        value={"text": text},
        description="Operator instructions appended to every agent run's system prompt",
        config_type="agents",
        change_reason="Updated via Settings UI",
    ):
        raise HTTPException(
            status_code=500, detail="Failed to save configuration to database"
        )
    return {"text": text, "max_bytes": MAX_SYSTEM_PROMPT_BYTES}


def _connection_preview(conn_str: Optional[str]) -> Optional[str]:
    """The host part of a connection string, with its login and database masked."""
    if not conn_str:
        return None
    if "://" not in conn_str:
        return "***"
    # Format: postgresql://user:pass@host:port/db
    scheme, rest = conn_str.split("://", 1)
    host = re.split(r"[/?]", rest.split("@")[-1])[0]
    return f"{scheme}://***@{host}/***"


@router.get("/postgresql", dependencies=_PLATFORM_READ)
def get_postgresql_config():
    """
    Get PostgreSQL database backend configuration status.

    Returns:
        Configuration status
    """
    try:
        conn_str = get_secret("POSTGRESQL_CONNECTION_STRING")
        has_config = bool(conn_str)

        return {
            "configured": has_config,
            "connection_preview": _connection_preview(conn_str),
        }
    except Exception as e:
        logger.error(f"Error getting PostgreSQL config: {e}")
        return {"configured": False, "error": INTERNAL_ERROR_DETAIL}


# Weakest first: a save that steps down this order must re-enter the login.
_TLS_RANK = {
    "disable": 0,
    "allow": 1,
    "prefer": 2,
    "require": 3,
    "verify-ca": 4,
    "verify-full": 5,
}


def _require_postgresql_password(config: PostgreSQLConfig, new_dsn) -> None:
    """Refuse a save that moves the platform database without its login.

    A new host, port, database, or user sends the stored credential somewhere
    its owner did not choose, and a weaker sslmode exposes it in transit, so
    either must carry the current database password again, as on the
    platform-database route. A moved DSN must also carry its own password:
    without one the backend would fall back to libpq's own sources.
    """
    from core.storage.connection import DatabaseConfig

    current = DatabaseConfig()
    moved = (new_dsn.host, new_dsn.port, new_dsn.database, new_dsn.user) != (
        current.host,
        current.port,
        current.database,
        current.user,
    )
    want_tls = (
        new_dsn.query.get("sslmode") or get_settings().postgres_ssl_mode
    ).lower()
    have_tls = (current.ssl_mode or "prefer").lower()
    weakened = _TLS_RANK.get(want_tls, -1) < _TLS_RANK.get(have_tls, 2)
    if not (moved or weakened):
        return
    if moved and not new_dsn.password:
        raise HTTPException(
            status_code=400,
            detail=(
                "The connection string points somewhere new but carries no "
                "password; give one explicitly"
            ),
        )
    # A login without a stored password comes from libpq's own sources
    # (PGPASSWORD, .pgpass); an empty entry never matches, so such a move is refused.
    expected = current.password or os.environ.get("PGPASSWORD", "")  # noqa: ENV001
    if not config.database_password or not hmac.compare_digest(
        config.database_password.encode(), expected.encode()
    ):
        raise HTTPException(
            status_code=400,
            detail=(
                "The database now points somewhere new or no longer verifies "
                "TLS as before; enter its current password again"
            ),
        )


@router.post("/postgresql", dependencies=_PLATFORM_WRITE)
def set_postgresql_config(
    config: PostgreSQLConfig,
    current_user: User = Depends(get_current_active_user),
):
    """
    Set PostgreSQL database backend configuration.

    Args:
        config: PostgreSQL configuration

    Returns:
        Success status
    """
    from core.storage.connection import parse_connection_string

    try:
        new_dsn = parse_connection_string(config.connection_string)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _require_postgresql_password(config, new_dsn)
    with _audited(
        current_user,
        "database",
        "POSTGRESQL_CONNECTION_STRING",
        {"connection": _connection_preview(get_secret("POSTGRESQL_CONNECTION_STRING"))},
        {"connection": _connection_preview(config.connection_string)},
    ):
        if not set_secret("POSTGRESQL_CONNECTION_STRING", config.connection_string):
            raise HTTPException(
                status_code=500,
                detail=secret_write_failure_detail(
                    "Failed to save PostgreSQL connection string"
                ),
            )
    return {
        "success": True,
        "message": "PostgreSQL connection string saved securely",
    }


ORCHESTRATOR_DEFAULTS = OrchestratorSettingsConfig().model_dump()


class OrchestratorFieldBounds(BaseModel):
    """Inclusive range and scrub step of one numeric setting."""

    min: float
    max: float
    step: float


def _model_bounds(model: type[BaseModel]) -> Dict[str, Dict[str, float]]:
    """Bounds read back from a model's JSON schema, so there is no second dict."""
    props = model.model_json_schema()["properties"]
    return {
        name: {"min": p["minimum"], "max": p["maximum"], "step": p["step"]}
        for name, p in props.items()
        if "minimum" in p
    }


def _orchestrator_bounds() -> Dict[str, Dict[str, float]]:
    return _model_bounds(OrchestratorSettingsConfig)


class InvestigationProfileValues(BaseModel):
    """The five limits a profile sets in one click."""

    max_concurrent_agents: int
    max_iterations_per_agent: int
    max_runtime_per_investigation: int
    max_cost_per_investigation: float
    max_total_hourly_cost: float


class InvestigationProfile(BaseModel):
    """One Settings card. The name is not stored on the saved config."""

    label: str
    recommended: bool = False
    values: InvestigationProfileValues


class InvestigationProfiles(BaseModel):
    """Keys the Auto Investigate section renders. ``aggressive`` is labelled Broad."""

    conservative: InvestigationProfile
    balanced: InvestigationProfile
    aggressive: InvestigationProfile


# Same numbers the Settings cards used to hard-code. Balanced matches
# OrchestratorSettingsConfig's defaults.
INVESTIGATION_PROFILES = InvestigationProfiles.model_validate(
    {
        "conservative": {
            "label": "Conservative",
            "values": {
                "max_concurrent_agents": 2,
                "max_iterations_per_agent": 25,
                "max_runtime_per_investigation": 1800,
                "max_cost_per_investigation": 1.0,
                "max_total_hourly_cost": 5.0,
            },
        },
        "balanced": {
            "label": "Balanced",
            "recommended": True,
            "values": {
                "max_concurrent_agents": 3,
                "max_iterations_per_agent": 50,
                "max_runtime_per_investigation": 3600,
                "max_cost_per_investigation": 5.0,
                "max_total_hourly_cost": 20.0,
            },
        },
        "aggressive": {
            "label": "Broad",
            "values": {
                "max_concurrent_agents": 5,
                "max_iterations_per_agent": 100,
                "max_runtime_per_investigation": 7200,
                "max_cost_per_investigation": 15.0,
                "max_total_hourly_cost": 60.0,
            },
        },
    }
)


# The saved values with the bounds stripped. A config saved before the bounds
# existed (0 meant "unlimited" in the old form) must still load so it can be
# corrected, and a response model that enforced the bounds would 500 on it.
OrchestratorConfigResponse = create_model(
    "OrchestratorConfigResponse",
    __doc__="""Flat saved settings, the profiles the Settings cards render, and the
    model's ``defaults`` and ``bounds``. Only the flat keys are stored; POST takes
    ``OrchestratorSettingsConfig`` and ignores the rest.""",
    profiles=(InvestigationProfiles, ...),
    defaults=(Dict[str, Union[bool, int, float, str]], ...),
    bounds=(Dict[str, OrchestratorFieldBounds], ...),
    # Whether a confirmed attack nobody takes pages PagerDuty (#7020). Not stored.
    paging_on=(bool, False),
    **{
        name: (field.annotation, field.default)
        for name, field in OrchestratorSettingsConfig.model_fields.items()
    },
)


def _orchestrator_payload(stored: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    merged = {**ORCHESTRATOR_DEFAULTS, **(stored or {})}
    flat = {k: merged[k] for k in ORCHESTRATOR_DEFAULTS}
    flat["profiles"] = INVESTIGATION_PROFILES.model_dump()
    flat["defaults"] = dict(ORCHESTRATOR_DEFAULTS)
    flat["bounds"] = _orchestrator_bounds()
    flat["paging_on"] = paging_ready()
    return flat


class IntentDiffRow(BaseModel):
    """One manifest key beside the value the daemon is running with."""

    key: str
    declared: Any
    effective: Any
    source: str
    label: str
    # Set for a key a declared directory manages: the file, line and the
    # revision that last changed it. ``drift`` is a local or env narrowing;
    # ``pending`` a loosening waiting for a person; ``env_value`` the env
    # value the declared one overrides, when they differ.
    managed: bool = False
    file: Optional[str] = None
    line: Optional[int] = None
    revision: Optional[str] = None
    drift: bool = False
    # For a ``workflows.<id>`` row: "lowered by Vigil" or "narrowed locally".
    drift_reason: Optional[str] = None
    pending: bool = False
    env_ignored: bool = False
    env_value: Any = None


class IntentSkipped(BaseModel):
    """A declared ``workflows.<id>`` or ``tools.<server>.<tool>`` this install
    could not apply, and why."""

    id: str
    # The managed key; set for a tool entry, whose ``id`` is the key too.
    key: Optional[str] = None
    line: Optional[int] = None
    reason: str


class IntentReportResponse(BaseModel):
    """Declared INTENT.md beside effective daemon config. Read-only."""

    path: str
    readable: bool
    rows: list[IntentDiffRow] = Field(default_factory=list)
    # Set when VIGIL_INTENT_DIR is applied by the daemon: the applied
    # revision, ok | degraded | rejected and why, and loosenings not written.
    revision: Optional[str] = None
    state: Optional[str] = None
    reason: Optional[str] = None
    pending: list[str] = Field(default_factory=list)
    # Declared workflow ids missing here or not investigate-kind; the rest applied.
    skipped: list[IntentSkipped] = Field(default_factory=list)
    directory: Optional[str] = None
    # The newest revision the daemon read; "unknown" while degraded.
    revision_on_disk: Optional[str] = None
    in_sync: Optional[bool] = None
    hash: Optional[str] = None
    applied_at: Optional[str] = None
    rejected: Optional[Dict[str, Any]] = None
    verification: Optional[str] = None


@router.get("/intent", response_model=IntentReportResponse, dependencies=_AUTONOMY_READ)
def get_intent_report() -> Dict[str, Any]:
    """Declared intent beside effective config, and what a declared directory manages.

    A missing or unreadable manifest is 200 with ``readable`` false and no
    rows, so the Settings card can say so in one line.
    """
    return intent_body()


class SiteOwnerRef(BaseModel):
    """An owner as resolved now: a team, or why it is unassigned."""

    team: str
    team_id: Optional[str] = None
    resolved: Optional[str] = None
    unassigned: Optional[str] = None
    file: str
    line: int


class SiteZone(BaseModel):
    name: str
    selectors: list[str]
    description: Optional[str] = None
    # Purdue level (#7206): "0" ... "5", "3.5" the industrial DMZ; None when not declared.
    level: Optional[str] = None
    file: str
    line: int
    # The owners whose selectors overlap this zone's.
    owners: list[SiteOwnerRef] = Field(default_factory=list)


class SiteCrownJewel(BaseModel):
    name: str
    mission: str
    selectors: list[str]
    zone: Optional[str] = None
    why: Optional[str] = None
    # What it rests on and who administers it (#5839): ranking and context only.
    depends_on: list[str] = Field(default_factory=list)
    administered_by: list[str] = Field(default_factory=list)
    file: str
    line: int
    owners: list[SiteOwnerRef] = Field(default_factory=list)


class SiteRole(BaseModel):
    """What an entity is (#5839); every role an entity matches applies."""

    name: str
    selectors: list[str]
    # The names a system of record uses for the same role.
    also: list[str] = Field(default_factory=list)
    description: Optional[str] = None
    file: str
    line: int


class SiteRoleName(BaseModel):
    """A shipped preferred role name and its MITRE D3FEND class identifier."""

    name: str
    d3fend: str


class SiteOwner(SiteOwnerRef):
    selectors: list[str]


class SiteBlindSpot(BaseModel):
    selectors: list[str]
    what: str
    file: str
    line: int


class SiteSubject(BaseModel):
    """Keys naming one subject (#6581): its selectors link to each other as
    Entity Links; a not key is a split no stated link may join."""

    model_config = ConfigDict(populate_by_name=True)

    name: str
    selectors: list[str]
    not_: list[str] = Field(default_factory=list, alias="not")
    why: Optional[str] = None
    file: str
    line: int


class SiteDoNotShare(BaseModel):
    """Values that must never leave Vigil (#6958): left out of the case
    indicator exports; alerting, Jira, Slack/Teams and lookups are unaffected."""

    selectors: list[str]
    why: str
    file: str
    line: int


class SiteLink(BaseModel):
    """An expected link (#6517): two ends and a service; it forbids nothing."""

    model_config = ConfigDict(populate_by_name=True)

    # zone:<name> | crown_jewel:<name> | administrators:<crown jewel> | internet
    from_: str = Field(alias="from")
    to: str
    # A port, an admin-type service name, or "any".
    service: Union[int, str]
    # False when people say the link should not be there (#7206); absent means expected.
    expected: bool = True
    file: str
    line: int


class SiteRepository(BaseModel):
    """A repository holding resources' infrastructure as code (#6587)."""

    name: str
    git_url: str
    selectors: list[str]
    subdirectory: Optional[str] = None
    github_enterprise: Optional[bool] = None
    file: str
    line: int


class SiteTelemetry(BaseModel):
    name: str
    covers: str
    file: str
    line: int


class SiteAgentGrantHolders(BaseModel):
    field: str
    identities: list[str] = Field(default_factory=list)


class SiteAgentReach(BaseModel):
    """What a declared agent's identities hold on one grant source (#5807)."""

    source: str
    # The source's fact read label.
    label: str
    # Set when no unexpired read is held: the latest failure, or not read.
    unobserved: Optional[str] = None
    # The literal identities read, and the oldest of their reads.
    identities: list[str] = Field(default_factory=list)
    # Literal identities with no unexpired read on this source.
    identities_unread: list[str] = Field(default_factory=list)
    fetched_at: Optional[str] = None
    # The fields the source marks as grants, as it states them.
    grants: list[str] = Field(default_factory=list)
    # Per grant: the field it was read from and the identities holding it.
    held_by: dict[str, SiteAgentGrantHolders] = Field(default_factory=dict)
    # The parts the source names as not read.
    not_read: list[str] = Field(default_factory=list)
    # Per identity read: owners, last sign-in, last rotated, credential end
    # date, as the source states them; None is not read (#6579).
    identity_details: dict[str, dict[str, Optional[list[str]]]] = Field(
        default_factory=dict
    )
    # Only when the declaration lists grants. Declared, not granted is empty
    # while a part not read, or an identity unread, could hide one.
    granted_not_declared: Optional[list[str]] = None
    declared_not_granted: Optional[list[str]] = None


class SiteAgent(BaseModel):
    """One agent of the agents read (#5660): declared, sighted, or both."""

    name: str
    # seen | unobserved (declared, no Sighting) | undeclared (no declaration);
    # None when the agents read failed and only the declaration is shown.
    state: Optional[str] = None
    # Declared only: the agent's own selectors, what it may act as and call.
    selectors: list[str] = Field(default_factory=list)
    identities: list[str] = Field(default_factory=list)
    mcp_servers: list[str] = Field(default_factory=list)
    # The grant patterns the agent is sanctioned to hold; None compares nothing.
    grants: Optional[list[str]] = None
    # Declared only: held grants per grant source, or why none are shown.
    reach: list[SiteAgentReach] = Field(default_factory=list)
    grants_unobserved: Optional[str] = None
    # Declared only: literal identities other declared agents also list, and which.
    shared_identities: dict[str, list[str]] = Field(default_factory=dict)
    file: Optional[str] = None
    line: Optional[int] = None
    owners: list[SiteOwnerRef] = Field(default_factory=list)
    # The sighted agent: keys behind it, and when they were first and last seen.
    keys: list[str] = Field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    open_findings: int = 0
    finding_ids: list[str] = Field(default_factory=list)


class SiteFile(BaseModel):
    file: str
    text: str


class SiteProposalChange(BaseModel):
    kind: str
    item: str
    # added | changed | removed, against the revision applied now
    change: str


class SiteProposalProvenance(BaseModel):
    """A cited call on the saving run's ledger, or a person's answer, quoted."""

    # citation | answer
    source: str
    change: str
    run_id: Optional[str] = None
    at: Optional[str] = None
    ref: Optional[str] = None
    tool: Optional[str] = None
    server: Optional[str] = None
    arguments: Optional[Any] = None
    person_id: Optional[str] = None
    answer: Optional[str] = None
    # Resolved on read: the person's username, and the conversation the answer
    # was given in when the reader owns it.
    person: Optional[str] = None
    conversation_id: Optional[str] = None


class SiteNotEvaluated(BaseModel):
    """An outside tool the site agent holds that cannot run on this deployment."""

    tool: str
    reason: str
    # Where to set its class, for a tool that is not classed read.
    where: Optional[str] = None


class SiteProposalResponse(BaseModel):
    id: str
    # open | applied | outdated | discarded
    status: str
    saved_at: str
    saved_by: Dict[str, Optional[str]]
    base_revision: Optional[str] = None
    files: list[SiteFile] = Field(default_factory=list)
    # "<list>/<item>" -> what it rests on
    provenance: Dict[str, SiteProposalProvenance] = Field(default_factory=dict)
    questions: list[str] = Field(default_factory=list)
    refresh: Optional[Dict[str, Any]] = None
    not_evaluated: list[SiteNotEvaluated] = Field(default_factory=list)
    discarded: Optional[Dict[str, Any]] = None
    diff: list[SiteProposalChange] = Field(default_factory=list)


class SiteQuestionEvidence(BaseModel):
    """A field a source states on a held entity fact, as it states it."""

    entity_key: str
    # The server id; label is its fact read's, or the id when none is bound.
    source: str
    label: str
    # criticality | owner | role
    field: str
    value: str


class SiteQuestion(BaseModel):
    """Computed on read: unplaced, unowned or contradicted."""

    question: str
    # host | ip for an entity; zone | crown_jewel for an unowned item
    kind: str
    entity_key: Optional[str] = None
    investigations: Optional[int] = None
    latest: Optional[str] = None
    name: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None
    # Contradicted: the stated criticality or role; unowned: a stated owner it covers.
    evidence: list[SiteQuestionEvidence] = Field(default_factory=list)
    # Contradicted by a stated role (#5840): the declared role name(s) it differs from.
    declared_role: Optional[str] = None


class SiteContextResponse(BaseModel):
    """The declared site (site/*.md) the daemon applied. Read-only; not /api/v1."""

    declared: bool
    directory: Optional[str] = None
    revision: Optional[str] = None
    # ok | rejected | degraded | none (no declared directory)
    state: str
    reason: str
    hash: Optional[str] = None
    applied_at: Optional[str] = None
    rejected: Optional[Dict[str, Any]] = None
    zones: list[SiteZone] = Field(default_factory=list)
    crown_jewels: list[SiteCrownJewel] = Field(default_factory=list)
    owners: list[SiteOwner] = Field(default_factory=list)
    blind_spots: list[SiteBlindSpot] = Field(default_factory=list)
    # Telemetry the site carries beyond the shipped hunt data domains (#5291).
    telemetry: list[SiteTelemetry] = Field(default_factory=list)
    # Declared and sighted agents (#5660); undeclared past the cap are counted.
    agents: list[SiteAgent] = Field(default_factory=list)
    agents_dropped: int = 0
    # Set when the agents read failed; the declared agents then carry no state.
    agents_unread: Optional[str] = None
    # Set when the agents' held grants could not be read; the rest stands.
    grants_unread: Optional[str] = None
    # What entities are (#5839), and the shipped preferred names; others are accepted.
    roles: list[SiteRole] = Field(default_factory=list)
    # Expected links between declared ends (#6517).
    links: list[SiteLink] = Field(default_factory=list)
    # Where a drafted cloud fix opens its pull request (#6587).
    repositories: list[SiteRepository] = Field(default_factory=list)
    # Keys declared to name one subject (#6581).
    subjects: list[SiteSubject] = Field(default_factory=list)
    # Values left out of the case indicator exports (#6958).
    do_not_share: list[SiteDoNotShare] = Field(default_factory=list)
    role_names: list[SiteRoleName] = Field(default_factory=list)
    files: list[SiteFile] = Field(default_factory=list)
    # The latest Day 1 Report's site checks and evidence; None before one ran.
    report: Optional[Dict[str, Any]] = None
    # The open site proposal (#5229), with its status and diff; None when none.
    proposal: Optional[SiteProposalResponse] = None
    site_questions: list[SiteQuestion] = Field(default_factory=list)


@router.get("/site", response_model=SiteContextResponse, dependencies=_PLATFORM_READ)
def get_site_context(
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """The applied site/ revision: state, any refusal with file and line, each
    item with file, line and resolved owner, and the applied files' text; the
    declared and sighted agents with their state; the open proposal and the
    site questions."""
    view = site_view()
    try:
        site_proposal.link_answers(view.get("proposal"), current_user.user_id)
    except Exception as exc:  # noqa: BLE001 - the answers still show, unlinked
        logger.error("site proposal answers not linked: %s", type(exc).__name__)
    return view


# --- The Site map read (#7207) ------------------------------------------------


class SiteMapCount(BaseModel):
    """A number, or None with why it is not shown (never 0 for an unread count)."""

    count: Optional[int] = None
    # "not shown: needs cases.read", or "not read: ..." when the read failed.
    not_shown: Optional[str] = None


class SiteMapCounts(BaseModel):
    open_cases: SiteMapCount
    waiting_alerts: SiteMapCount
    contained_machines: SiteMapCount


class SiteMapCase(BaseModel):
    case_id: str
    title: str
    priority: Optional[str] = None


class SiteMapBlindSpot(BaseModel):
    what: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None


class SiteMapLineSource(BaseModel):
    """One source's tally of a line over the window: no address, no machine name."""

    source: str
    days: int
    connections: int
    # The highest single day on each end, never a sum of days.
    from_machines: int
    to_machines: int
    change: str
    first_kept: Optional[str] = None
    first_day: Optional[str] = None
    other_ports: Optional[int] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None


class SiteMapLine(BaseModel):
    """One (from, to, service) line of the kept totals, as the Day 1 Report
    classifies it, with the skip-level mark."""

    model_config = ConfigDict(populate_by_name=True)

    from_: str = Field(alias="from")
    to: str
    service: str
    # declared (a crown jewel's administrators), expected, not_expected, undeclared
    state: Literal["declared", "expected", "not_expected", "undeclared"]
    admin: bool = False
    direction_known: bool = True
    sources: list[SiteMapLineSource] = Field(default_factory=list)
    may_overlap: bool = False
    change: Optional[str] = None
    blind_spots: list[str] = Field(default_factory=list)
    fails: Optional[bool] = None
    why: Optional[str] = None
    # A blocked connection: attempted, refused.
    blocked: bool = False
    # Ends more than one band apart, or crossing 3.5 without ending in it.
    skips_level: bool = False


class SiteMapZone(BaseModel):
    name: str
    # "0" ... "5", "3.5" the industrial DMZ; None when not declared.
    level: Optional[str] = None
    description: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None
    owners: list[SiteOwnerRef] = Field(default_factory=list)
    # Roles whose selectors overlap the zone's.
    roles: list[str] = Field(default_factory=list)
    crown_jewels: list[str] = Field(default_factory=list)
    blind_spots: list[SiteMapBlindSpot] = Field(default_factory=list)
    counts: SiteMapCounts
    cases: list[SiteMapCase] = Field(default_factory=list)
    cases_left_out: int = 0
    alert_ids: list[str] = Field(default_factory=list)
    alerts_left_out: int = 0
    # Lines to or from a crown jewel in this zone, or its administrators.
    jewel_links: list[SiteMapLine] = Field(default_factory=list)


class SiteMapSourceDay(BaseModel):
    day: str
    # read, first_pass_only, not_read (with its reason), or no_read_yet
    state: str
    reason: Optional[str] = None


class SiteMapSource(BaseModel):
    source: str
    read: int
    of: int
    first_pass_only: int
    # Days not read in the window, by reason.
    not_read: Dict[str, int] = Field(default_factory=dict)
    by_day: list[SiteMapSourceDay] = Field(default_factory=list)


class SiteMapWindow(BaseModel):
    first: str
    last: str
    days: int
    capped_from: Optional[int] = None
    # Closed days the totals hold (at most 90), and the window choices from them.
    kept_days: int
    choices: list[int] = Field(default_factory=list)
    last_read_at: Optional[str] = None


class SiteMapResponse(BaseModel):
    declared: bool
    revision: Optional[str] = None
    zones: list[SiteMapZone] = Field(default_factory=list)
    links: list[SiteMapLine] = Field(default_factory=list)
    blocked: list[SiteMapLine] = Field(default_factory=list)
    # Lines to a crown jewel that declares no zone.
    unzoned_jewel_links: list[SiteMapLine] = Field(default_factory=list)
    window: Optional[SiteMapWindow] = None
    sources: list[SiteMapSource] = Field(default_factory=list)
    traffic_not_checked: Optional[str] = None
    checked_at: str


@router.get("/site/map", response_model=SiteMapResponse, dependencies=_PLATFORM_READ)
def get_site_map(
    days: int = Query(7, ge=1, le=90),
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """What the Site map draws: each zone with its level, owners, roles, crown
    jewels, blind spots and what is open in it (open cases, waiting alerts,
    contained machines), and every line of the kept site traffic in the last
    ``days`` closed days with its state and skip-level mark. A count the caller
    may not read says so; it is never 0. Informs only."""
    from services.api.site_map_read import site_map

    return site_map(current_user.user_id, days)


@router.get(
    "/site/proposal/archive",
    dependencies=_PLATFORM_READ,
    responses={200: {"content": {"application/gzip": {}}}},
)
def download_site_proposal() -> Response:
    """The proposed site/ folder as a .tar.gz, to unpack into the declared directory."""
    value = site_proposal.read_proposal()
    if not site_proposal._is_proposal(value):
        raise HTTPException(status_code=404, detail="There is no site proposal")
    if value.get("discarded"):
        raise HTTPException(status_code=409, detail="The site proposal was discarded")
    return Response(
        content=site_proposal.archive(value),
        media_type="application/gzip",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{site_proposal.archive_name(value)}"'
            )
        },
    )


@router.get(
    "/declared/export",
    dependencies=_PLATFORM_READ + _INTEGRATIONS_READ + _AUTONOMY_READ,
    responses={200: {"content": {"application/gzip": {}}}},
)
def export_declared(
    current_user: User = Depends(get_current_active_user),
    registry: Any = Depends(provide_mcp_registry),
) -> Response:
    """The install's effective settings as a declared directory (.tar.gz):
    INTENT.md, site/, sources/, integrations/ and a README naming each secret
    to supply. No secret value and no REVISION. Writes only its audit entry."""
    from core.declared_export import export_files
    from core.tarball import tar_gz

    files = export_files(registry.tool_servers())
    now = time.time()
    _for_user(current_user).record_audit(
        config_type="intent",
        config_key="declared.export",
        action="export",
        old_value=None,
        new_value={"files": [name for name, _ in files]},
        change_reason=f"declared directory exported by {current_user.username}",
    )
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
    return Response(
        content=tar_gz(files, now),
        media_type="application/gzip",
        headers={
            "Content-Disposition": f'attachment; filename="vigil-declared-{stamp}.tar.gz"'
        },
    )


class SiteProposalDiscardBody(BaseModel):
    reason: str = Field(min_length=1)


@router.post(
    "/site/proposal/discard",
    response_model=SiteProposalResponse,
    dependencies=[permission_gate("ai_chat.use")],
)
def discard_site_proposal(
    body: SiteProposalDiscardBody,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Discard the open proposal; the reason goes on its audit entry."""
    if not body.reason.strip():
        raise HTTPException(status_code=422, detail="A discard needs a reason")
    try:
        site_proposal.discard(session, body.reason, current_user.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except site_proposal.ProposalRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    session.flush()
    return site_proposal.proposal_view(applied_site(fresh=True), session=session)


@router.post(
    "/site/proposal/apply",
    response_model=SiteProposalResponse,
    dependencies=_PLATFORM_WRITE,
)
def apply_site_proposal(
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """With no declared directory, a person applies the open proposal as the
    site (revision ``console:<id>``). A token is 403; declared mode is 409."""
    if is_machine_request(current_user):
        raise HTTPException(
            status_code=403, detail="A person applies the site proposal, not a token"
        )
    directory = declared_dir()
    if directory is not None:
        raise HTTPException(
            status_code=409,
            detail=f"The site is declared in {directory / 'site'}/; commit the proposal there",
        )
    try:
        site_proposal.apply(session, current_user.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except site_proposal.ProposalRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    session.flush()
    return site_proposal.proposal_view(applied_site(fresh=True), session=session)


@router.post(
    "/site/proposal/refresh",
    dependencies=[permission_gate("ai_chat.use")],
)
async def refresh_site_proposal(
    request: Request, current_user: User = Depends(get_current_active_user)
) -> JSONResponse:
    """Queue the site agent to draft a refresh now, as this user. 200 when queued;
    409 with the reason when refused (agent or workflow off, AutoOps off, a
    refresh unfinished, or another start in progress)."""
    from services.api.routers.orchestrator import _person

    person = _person(current_user, tool_principal.sid_of(request))
    outcome = await site_proposal.start_refresh(person, provide_mcp_registry(request))
    code = {site_proposal.REFUSED: 409, site_proposal.NOT_QUEUED: 500}.get(
        outcome["status"], 200
    )
    return JSONResponse(outcome, status_code=code)


def refuse_unreviewed(
    current_user: User,
    read: Any,
    revision: str,
    digest: Optional[str],
    *,
    machine: str,
    then: Any = None,
) -> Dict[str, Any]:
    """The checks every declared-directory accept makes: a person, not a machine
    (403), then ``then`` (the route's own gate), then the applied revision and
    hash are the ones the person reviewed (409). Returns what ``read`` read."""
    if is_machine_request(current_user):
        raise HTTPException(status_code=403, detail=machine)
    if then is not None:
        then()
    applied = read()
    if not applied.get("directory"):
        raise HTTPException(status_code=409, detail="No declared directory is applied")
    if applied.get("revision") != revision or (
        digest is not None and digest != applied.get("hash")
    ):
        raise HTTPException(
            status_code=409,
            detail=f"The applied revision is now {applied.get('revision')}; review it again",
        )
    return applied


class IntentAcceptBody(BaseModel):
    """The revision (and hash) the person reviewed; a newer one is a 409."""

    revision: str
    hash: Optional[str] = None


@router.post(
    "/intent/accept", response_model=IntentReportResponse, dependencies=_AUTONOMY_WRITE
)
def accept_intent_pending(
    body: IntentAcceptBody,
    current_user: User = Depends(get_current_active_user),
    registry: Any = Depends(provide_mcp_registry),
) -> Dict[str, Any]:
    """Apply the pending loosenings of the applied revision. A person's act.

    Each key's declared value goes into its store under the person's name,
    with the revision on the audit entry. No timer, and not over /mcp.
    """

    def not_stopped() -> None:
        try:
            stopped = read_ceiling().stopped
        except Exception as exc:
            raise HTTPException(
                status_code=503, detail="Could not read the autonomy ceiling"
            ) from exc
        if stopped:
            raise HTTPException(status_code=409, detail="Stopped: resume first")

    report = refuse_unreviewed(
        current_user,
        intent_body,
        body.revision,
        body.hash,
        machine="A service account or API token cannot raise autonomy",
        then=not_stopped,
    )
    if not report["pending"]:
        raise HTTPException(status_code=409, detail="Nothing is pending")
    who = current_user.username or str(current_user.user_id)
    try:
        accept_pending(
            report["pending"],
            body.revision,
            body.hash,
            str(current_user.user_id),
            who,
            held=registry.held_definitions(),
            principal=current_user.principal_id,
        )
    except CeilingRefusal as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    except (CeilingWriteError, StoreWriteFailed) as exc:
        raise HTTPException(
            status_code=500, detail="The pending keys were not all stored"
        ) from exc
    return intent_body()


@router.get("/sources", dependencies=_INTEGRATIONS_READ)
def get_sources() -> Dict[str, Any]:
    """Declared remote MCP sources (#5302): each one's URL, credential fields
    and where each is set, accepted or pending and what a pending change
    alters, and the rejection if any. Never a header or credential value."""
    return sources_view()


class SourcesAcceptBody(BaseModel):
    """The revision, hash and sources the person reviewed; a mismatch is a 409."""

    revision: str
    hash: str
    sources: List[str] = Field(min_length=1)


@router.post("/sources/accept")
def accept_sources_pending(
    body: SourcesAcceptBody,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Accept new or changed declared sources. A person's act, allowed while
    stopped: it widens reach, not autonomy; each new tool still asks first."""
    refuse_unreviewed(
        current_user,
        lambda: applied_sources(fresh=True),
        body.revision,
        body.hash,
        machine="A service account or API token cannot accept a declared source",
        then=lambda: deny_unless(current_user.user_id, "integrations.install"),
    )
    who = current_user.username or str(current_user.user_id)
    try:
        accept_sources(
            body.sources,
            body.revision,
            body.hash,
            str(current_user.user_id),
            who,
            delete_tool_classes,
        )
    except SourcesRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return sources_view()


class ConsoleSourceBody(BaseModel):
    """A console source (#5809). A header given as null keeps its current
    template; ``values`` are credential values, stored only for declared
    fields and never echoed. An empty value leaves the stored one."""

    url: str
    headers: Dict[str, Optional[str]] = Field(default_factory=dict)
    credentials: List[str] = Field(default_factory=list)
    values: Dict[str, str] = Field(default_factory=dict)


def _source_refused(exc: Exception) -> HTTPException:
    if isinstance(exc, SourceInvalid):
        return HTTPException(status_code=422, detail=f"{exc.field}: {exc.reason}")
    return HTTPException(status_code=exc.status_code, detail=exc.detail)


@router.put("/sources/{name}")
def put_source(
    name: str,
    body: ConsoleSourceBody,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Add or change a remote MCP source with no declared directory. Adding is
    the accept, so a person holding integrations.install, never a machine."""
    from core.response.ceiling import own_tool_names
    from core.response.emulation import ATOMIC_TOOLS

    if is_machine_request(current_user):
        raise HTTPException(
            status_code=403, detail="A service account or API token cannot add a source"
        )
    deny_unless(current_user.user_id, "integrations.install")
    reserved = reserved_names((*own_tool_names(), *ATOMIC_TOOLS))
    # the mirror of _new_instances: an integration's id is not a source's name
    for iid in load_integrations_config()["integrations"]:
        reserved.setdefault(iid, "an integration has this id")
    who = current_user.username or str(current_user.user_id)
    try:
        put_console_source(
            name,
            body.url,
            body.headers,
            body.credentials,
            reserved,
            str(current_user.user_id),
            who,
            delete_tool_classes,
        )
    except (SourceInvalid, SourcesRefused) as exc:
        raise _source_refused(exc) from exc
    # after the row is accepted: source_secret_fields answers only then
    not_stored = [
        field
        for field, value in body.values.items()
        if value
        and field in body.credentials
        and not set_secret(credential_key(name, field), value)
    ]
    if not_stored:
        raise HTTPException(
            status_code=500,
            detail=secret_write_failure_detail(
                f"{name} was saved; its credentials were not ({', '.join(not_stored)})"
            ),
        )
    return sources_view()


@router.delete("/sources/{name}", dependencies=_INTEGRATIONS_WRITE)
def delete_source(
    name: str, current_user: User = Depends(get_current_active_user)
) -> Dict[str, Any]:
    """Remove a console source, its class rows and stored credentials. Only
    tightens, so integrations.write is enough and a machine may call it."""
    who = current_user.username or str(current_user.user_id)
    try:
        remove_console_source(name, str(current_user.user_id), who, delete_tool_classes)
    except SourcesRefused as exc:
        raise _source_refused(exc) from exc
    return sources_view()


def refuse_managed_widening(values: Dict[str, Any]) -> None:
    """409 when a local write would widen a key the declared directory manages."""
    applied = applied_intent(fresh=True)
    for key, value in values.items():
        refused = managed_widening(key, value, applied)
        if refused:
            raise HTTPException(status_code=409, detail=refused)


@router.get(
    "/orchestrator",
    response_model=OrchestratorConfigResponse,
    dependencies=_AUTONOMY_READ,
)
def get_orchestrator_config():
    """Get orchestrator configuration.

    ``profiles`` is extra on this body so the Settings cards can render it.
    It is not read back from storage.
    """
    try:
        config_service = get_config_service()
        config_value = config_service.get_system_config("orchestrator.settings")
        return _orchestrator_payload(config_value if config_value else None)
    except Exception as e:
        logger.error(f"Error getting orchestrator config: {e}")
        return _orchestrator_payload(None)


@router.post("/orchestrator", dependencies=_AUTONOMY_WRITE)
def set_orchestrator_config(
    config: OrchestratorSettingsConfig,
    current_user: User = Depends(get_current_active_user),
):
    """Set orchestrator configuration.

    A ``profiles`` field on the body is ignored. The stored object stays the
    flat keys; no profile name is written.
    """
    managed = save_orchestrator_config(config, current_user)
    settle_pending(managed, str(current_user.user_id))

    return {"success": True, "message": "Orchestrator settings saved"}


def save_orchestrator_config(
    config: OrchestratorSettingsConfig,
    current_user: User,
    session: Optional[Session] = None,
) -> Dict[str, Any]:
    """Store the orchestrator row, refusing a widening of an INTENT.md managed key.

    With ``session`` the write joins that transaction and the caller commits.
    Returns the managed values, for the caller to settle once the write lands.
    """
    config_data = config.model_dump()
    managed = {
        f"investigate.{name}": config_data[name]
        for name in (
            "enabled",
            "max_cost_per_investigation",
            "max_total_hourly_cost",
            "max_runtime_per_investigation",
        )
    }
    refuse_managed_widening(managed)

    config_service = _for_user(current_user)
    success = config_service.set_system_config(
        key="orchestrator.settings",
        value=config_data,
        description="Autonomous orchestrator settings",
        config_type="orchestrator",
        change_reason="Updated via Settings UI",
        session=session,
    )

    if not success:
        raise HTTPException(
            status_code=500, detail="Failed to save orchestrator config to database"
        )
    return managed


# ---- Darktrace webhook receiver config ----
class DarktraceConfig(BaseModel):
    """Darktrace webhook receiver configuration.

    Non-secret fields live in ``system_config['darktrace.settings']``; the
    HMAC shared secret is stored via the secrets manager under
    ``DARKTRACE_WEBHOOK_SECRET``. Env vars are honoured as fallback so
    existing deployments keep working.
    """

    enabled: bool = False
    url: str = ""
    # Same 1–16384 the Settings field offers. A value outside it is refused
    # before anything is written; GET still returns a number stored earlier.
    max_body_kb: int = Field(1024, ge=1, le=16384)
    webhook_secret: Optional[str] = None  # write-only; never returned


DARKTRACE_SETTINGS_KEY = "darktrace.settings"
DARKTRACE_DEFAULTS: Dict[str, Any] = {
    "enabled": False,
    "url": "",
    "max_body_kb": 1024,
}


@router.get("/darktrace", dependencies=_INTEGRATIONS_READ)
def get_darktrace_config():
    """Return the current Darktrace webhook receiver config (without the secret)."""
    try:
        config_service = get_config_service()
        value = config_service.get_system_config(DARKTRACE_SETTINGS_KEY) or {}
        merged = {**DARKTRACE_DEFAULTS, **value, "enabled": darktrace_enabled()}
        secret = get_secret("DARKTRACE_WEBHOOK_SECRET") or ""
        return {**merged, "configured": bool(secret)}
    except Exception as e:
        logger.error(f"Error getting Darktrace config: {e}")
        return {**DARKTRACE_DEFAULTS, "configured": False}


@router.post("/darktrace", dependencies=_INTEGRATIONS_WRITE)
def set_darktrace_config(
    config: DarktraceConfig,
    current_user: User = Depends(get_current_active_user),
):
    """Persist Darktrace config. The webhook_secret is stored separately via the
    secrets manager; if omitted, the existing secret is preserved."""
    config_service = _for_user(current_user)
    settings = {
        "enabled": config.enabled,
        "url": config.url,
        "max_body_kb": config.max_body_kb,
    }
    ok = config_service.set_system_config(
        key=DARKTRACE_SETTINGS_KEY,
        value=settings,
        description="Darktrace webhook receiver settings",
        config_type="darktrace",
        change_reason="Updated via Settings UI",
    )
    if not ok:
        raise HTTPException(status_code=500, detail="Failed to save Darktrace settings")
    if config.webhook_secret is not None and config.webhook_secret != "":
        if not set_secret("DARKTRACE_WEBHOOK_SECRET", config.webhook_secret):
            raise HTTPException(
                status_code=500,
                detail=secret_write_failure_detail(
                    "Failed to save Darktrace webhook secret"
                ),
            )
    return {"success": True, "message": "Darktrace config saved"}


# ---------------------------------------------------------------------------
# Secrets manager status / migration
# ---------------------------------------------------------------------------


class _SecretsMigrateRequest(BaseModel):
    keys: Optional[List[str]] = None
    remove_from_dotenv: bool = True


@router.get("/secrets/status", dependencies=_PLATFORM_READ)
def secrets_status() -> Dict[str, Any]:
    """Report which backend the secrets manager is using and why.

    Used by the Settings UI (and `curl` debugging) to answer "why are my
    creds not landing in ~/.vigil/secrets.enc?". Includes the chosen
    write backend, what was expected per ``SECRETS_BACKEND`` env, whether
    cryptography imported, and where each backend lives on disk.
    """
    mgr = get_secrets_manager()
    return mgr.get_backend_status()


def _audit_secrets_migration(report: Dict[str, Any], remove: bool, user: User) -> None:
    """Record the migration by key NAME only. Best-effort: never fails the call."""
    try:
        _for_user(user).record_audit(
            config_type="secrets",
            config_key="SECRETS_MIGRATE_TO_ENCRYPTED",
            action="update",
            old_value=None,
            new_value={
                "remove_from_dotenv": remove,
                "migrated": list(report.get("migrated", [])),
                "already_present": list(report.get("already_present", [])),
                "conflicts": [c.get("key") for c in report.get("conflicts", [])],
                "errors": [e.get("key") for e in report.get("errors", [])],
            },
        )
    except Exception as e:  # noqa: BLE001
        logger.warning("Could not write secrets migration audit log: %s", e)


@router.post("/secrets/migrate-to-encrypted", dependencies=_PLATFORM_WRITE)
def secrets_migrate_to_encrypted(
    request: Optional[_SecretsMigrateRequest] = None,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Move secrets from the dotenv backend to ``~/.vigil/secrets.enc``.

    Encrypted store is authoritative on conflicts: if a key exists in
    both with different values, the dotenv entry is left in place and
    the conflict is reported so an operator can resolve it manually.

    Body is optional. Pass ``{"keys": ["FOO_BAR"]}`` to migrate only a
    subset. ``{"remove_from_dotenv": false}`` is NOT a preview: it still
    writes every value to ``secrets.enc`` and only leaves the dotenv copy
    in place.

    Returns the report with 200 on success (conflicts included), 503 when
    the encrypted backend is unavailable, and 500 when any key errored.
    """

    mgr = get_secrets_manager()
    keys = request.keys if request else None
    remove = request.remove_from_dotenv if request else True
    report = mgr.migrate_dotenv_secrets_to_encrypted(
        keys=keys, remove_from_dotenv=remove
    )
    _audit_secrets_migration(report, remove, current_user)
    if not report["encrypted_available"]:
        return JSONResponse(status_code=503, content=report)
    if report["errors"]:
        return JSONResponse(status_code=500, content=report)
    return report
