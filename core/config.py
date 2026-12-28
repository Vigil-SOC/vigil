import json
import logging
import os
import sys
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, List, Literal, Optional

from pydantic import SecretStr, ValidationError, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

logger = logging.getLogger(__name__)

_VIGIL_DIRNAME = ".vigil"
_LEGACY_DIRNAME = ".deeptempo"


DEFAULT_REDIS_URL = "redis://localhost:6379/0"
DEFAULT_SANDBOX_FILE_TYPES = "exe,dll,doc,docx,xls,xlsx,pdf,js,vbs,ps1,bat,msi"


def _safe_home() -> Path:
    """Return the user's home directory, or a safe writable fallback if home is root (/)."""
    try:
        home = Path.home()
    except Exception:
        home = Path("/")
    if home == Path("/") or str(home) == "/":
        # When running in a container where HOME=/ or unset, Path.home() is Path("/").
        # Root (/) is never a valid user home directory and writing to /.vigil will fail
        # with PermissionError (Errno 13).
        if Path("/home/vigil").is_dir():
            return Path("/home/vigil")
        # Last-resort writable fallback when HOME is unusable.
        return Path("/tmp")  # nosec B108
    return home


# The State Directory: the one per-install directory holding what the metadata
# DB does not. VIGIL_DIR if exported, else ~/.vigil — nothing else. A write that
# cannot happen raises; callers that want to degrade catch it themselves.
#
# Reads fall back to the legacy ~/.deeptempo copy from before the rename; writes
# always target the State Directory, so data drifts over on the next save.
def vigil_path(*parts: str, write: bool = False) -> Path:
    # os.environ, not Settings: resolves before Settings is safe to build, so
    # VIGIL_DIR must be exported rather than set in .env.
    override = os.environ.get("VIGIL_DIR")  # noqa: ENV001 - pre-Settings bootstrap
    if override:
        target = legacy = Path(override)
    else:
        home = _safe_home()
        target, legacy = home / _VIGIL_DIRNAME, home / _LEGACY_DIRNAME
    if parts:
        target, legacy = target.joinpath(*parts), legacy.joinpath(*parts)
    if write:
        (target.parent if parts else target).mkdir(parents=True, exist_ok=True)
        return target
    # Only ever a per-file shim. Asked for the directory itself it must answer
    # with the State Directory, or the secrets backend adopts the legacy copy as
    # its write target.
    if parts and not target.exists() and legacy.exists():
        return legacy
    return target


def state_dir_status() -> dict:
    """Where the State Directory resolved to, and whether it can be written.

    Read-only: never creates the directory, so a health probe cannot be the
    thing that brings the credential store into existence. A directory that does
    not exist yet is probed at its nearest existing ancestor, which answers the
    question that matters — whether the first save will land.
    """
    path = vigil_path()
    status: dict = {"path": str(path), "exists": path.is_dir()}
    target = path
    while not target.is_dir() and target != target.parent:
        target = target.parent
    # Unique per process: a shared name races with concurrent health probes,
    # where one caller's unlink makes the other's look unwritable.
    probe = target / f".vigil-write-probe.{os.getpid()}"
    try:
        probe.touch()
        return {**status, "writable": True}
    except OSError as exc:
        return {**status, "writable": False, "error": str(exc)}
    finally:
        try:
            probe.unlink(missing_ok=True)
        except OSError:
            pass


REPO_ROOT = Path(__file__).resolve().parents[1]


def dotenv_allowed() -> bool:
    """False when this process has already decided where its config comes from.

    A test run sets ``VIGIL_DISABLE_DOTENV`` before collection so that nothing
    reads a developer's ``.env`` and makes the suite answer differently on one
    machine than another. Every reader of a ``.env`` has to ask -- pydantic's
    ``env_file`` here and the secrets backend that reads the state directory's
    own file -- because a single unguarded one puts the developer's
    configuration back.

    ``os.environ``, not ``Settings``: this is answered while ``Settings`` is
    still being defined, like ``VIGIL_DIR``. The vendor tool servers ask the
    same question inline (GH #974) rather than importing this: spawned outside
    the repo they may have no ``core`` package to import from.
    """
    disabled = os.environ.get("VIGIL_DISABLE_DOTENV")  # noqa: ENV001 - pre-Settings
    return not disabled


def _settings_env_file() -> Optional[Path]:
    if not dotenv_allowed():
        return None
    return REPO_ROOT / ".env"


class Settings(BaseSettings):
    # Anchored to the repo so the same .env loads regardless of working directory.
    # Real env vars still win, keeping container and Helm injection authoritative.
    model_config = SettingsConfigDict(
        env_file=_settings_env_file(),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Runtime
    dev_mode: bool = False
    testing: bool = False
    environment: str = "development"
    release_version: str = "unknown"
    demo_mode: Optional[bool] = None
    autostart_services: Optional[str] = None
    max_upload_size_mb: int = 500
    # Any request body over this is refused before the app reads it; only the
    # upload routes, for a signed-in caller, take more (services/api/middleware/body_limit.py).
    max_request_body_mb: int = 10
    # Uploads parsed whole in the API process (a history import, or a findings
    # JSON file the streaming reader rejects) are held to this smaller cap.
    max_in_memory_import_mb: int = 25
    # os.pathsep-separated roots beyond the home directory that local detection
    # rule sources may live under.
    vigil_detection_local_roots: str = ""
    vigil_context_path: str = ""
    vigil_frontend_url: str = ""
    # Empty means the repo-root INTENT.md, as core.platform.autostart_config does.
    vigil_intent_path: str = ""
    # A directory holding INTENT.md and a REVISION marker. When set, the daemon
    # applies each new revision (services/daemon/intent_apply.py); empty is
    # observe mode only.
    vigil_intent_dir: str = ""
    # One extra root of SKILL.md directories, read alongside core/skills/library
    # and written by the skills API. A top-level folder without its own SKILL.md
    # is searched where `npx skills add` searches a repo, so category folders
    # and whole cloned skills repos load; a skill folder's subfolders are never
    # skills. Unset (None) is the State Directory's skills/ folder; empty turns
    # operator skills off, as the Helm chart does.
    vigil_skills_path: Optional[str] = None
    # Hosts skills and detection rule libraries may be read from as a git repo
    # (core.skills.skill_sources), over https only; SKILL_SOURCE_<HOST>_USER/_TOKEN
    # credentials apply to both. Empty turns reading from a repo off.
    vigil_skill_source_hosts: Annotated[List[str], NoDecode] = ["github.com"]
    # Repos the stored credential (GITHUB_TOKEN, SKILL_SOURCE_<HOST>_*) is sent
    # to: owner/repo or owner/* on github.com, host/group/repo or host/group/*
    # elsewhere, "*" for all. Empty, the default, reads every repo anonymously.
    vigil_skill_source_repos: Annotated[List[str], NoDecode] = []
    # The SkillSpector program that scans a skill folder (core.skills.skill_scan).
    # Empty, the default, turns scanning off; the backend image sets it to the
    # copy it installs. A path that does not exist reads as "scanner
    # unavailable", never a crash.
    vigil_skill_scanner: str = ""
    # Hold each new repo rule or version from coverage until the import check
    # (core.detections.inventory.import_check) passes it or a person approves it.
    # Off, new versions are written 'unchecked' and count, and the daemon's sweep
    # turns pending ones unchecked; back on, it judges them. The API and daemon
    # must agree.
    vigil_rule_import_check: bool = True
    # Let the scanner look up a skill's declared dependencies on osv.dev. Off, it
    # uses its bundled list of known-bad packages and sends nothing out.
    vigil_skill_scanner_osv: bool = False
    # A Bifrost model id (e.g. vertex/gemini-2.5-pro) to run the scanner's
    # model-backed analyzers with, sending each skill's full content to it.
    # Empty, the default, keeps the scan static with no model calls. The hold's
    # rule depends on the mode, so every process must agree on it.
    vigil_skill_scanner_model: str = ""
    # python -m core.upgrade: run history directory (unset = none kept), and
    # the version-bound acknowledgement that stands in for a restore point.
    vigil_upgrade_dir: Optional[str] = None
    # Where erased-principals.txt lives, shared by every backend replica.
    # Unset falls back to vigil_upgrade_dir.
    vigil_erasure_dir: Optional[str] = None
    vigil_upgrade_ack_version: str = ""
    vigil_upgrade_ack_reason: str = ""

    # Database. DATABASE_URL is not a field: Settings.extra is ignore so the
    # agent can keep it in the environment.
    # Python sessions go through DatabaseConfig (encrypted DSN / POSTGRES_*).
    postgresql_connection_string: Optional[str] = None
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_db: str = "deeptempo_soc"
    postgres_user: str = "deeptempo"
    postgres_ssl_mode: str = "prefer"
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_pool_timeout: int = 30
    db_pool_recycle: int = 3600
    db_config_check_interval: float = 5.0
    # Server-side session timeouts in milliseconds, sent as libpq `options`
    # on every platform-engine connection; 0 (or less) disables one. Statement
    # timeout is off by default so long maintenance queries keep working; an
    # idle-in-transaction session is always a leak, so it is bounded. See #1443.
    db_statement_timeout_ms: int = 0
    db_idle_in_transaction_timeout_ms: int = 300000
    # Refuse to start when the schema cannot serve the models. Off by
    # default: a missing nullable column should not take a running SOC
    # offline. See #562.
    db_strict_schema: bool = False

    # Redis / queue. None means "no Redis configured" — the rate limiter falls back
    # to in-memory on None, so a default here would silently change its behavior.
    redis_url: Optional[str] = None
    # Overrides any password in REDIS_URL. Empty is unset: a blank env var must
    # not turn auth on. No default. SecretStr so repr does not spell the value.
    redis_password: Optional[SecretStr] = None
    llm_max_concurrent: int = 5
    # Seconds the llm-worker lets one model call run once it has started it.
    llm_job_timeout: int = 180

    # HTTP security
    vigil_cors_origins: Optional[str] = None
    vigil_csp_policy: Optional[str] = None
    vigil_csp_enabled: bool = True
    vigil_hsts_enabled: bool = True
    vigil_hsts_max_age: int = 31536000
    vigil_frame_options_enabled: bool = True
    vigil_content_type_options_enabled: bool = True
    vigil_referrer_policy_enabled: bool = True
    # Vigil's own MCP surface, served over HTTP for callers that are not Vigil.
    # Off on a fresh install: it is another front door into a SOC, and one
    # nobody asked for should not be listening. This is the floor an operator
    # sets before boot; the Settings toggle overrides it at runtime.
    vigil_mcp_enabled: bool = False
    # OAuth on that surface (#4763), the floor for the Settings toggle. Only takes
    # effect with the surface open and an https or loopback VIGIL_FRONTEND_URL.
    vigil_mcp_oauth_enabled: bool = False
    # Dynamic client registration (RFC 7591) beside client ID metadata documents.
    # MCP 2026-07-28 deprecated it; on until real clients are seen to use
    # documents. The floor for the Settings toggle.
    vigil_mcp_oauth_dynamic_registration: bool = True
    # Medic's master switch (C8), read by Medic and by the backend so Off never
    # shows as Down. A string, parsed by core/platform/medic_status.py exactly as
    # Medic parses it: a bool here would accept spellings Medic reads as off and
    # fail startup on a typo.
    vigil_medic_enabled: str = "false"
    # Where the backend polls Medic's status op (C5 §5.3): the gateway's inbound
    # listener on Compose and Helm, empty until Medic is enabled. The key file
    # holds the per-install X-Medic-Key (X2); a file, never env.
    vigil_medic_api_url: str = ""
    vigil_medic_api_key_file: str = ""
    vigil_csrf_enabled: bool = True
    vigil_csrf_report_only: bool = False
    vigil_csrf_exempt_paths: Optional[str] = None
    vigil_cookie_secure: bool = True
    vigil_cookie_samesite: str = "strict"
    # The hostname people reach the console at, with no scheme or port: the
    # WebAuthn relying-party id for security keys (core/auth/security_keys.py).
    # Empty, or not HTTPS and not loopback: security keys are unavailable.
    vigil_console_hostname: str = ""

    # Auth
    # Comma-separated IPs and CIDRs of reverse proxies allowed to set
    # X-Forwarded-For. Empty trusts the TCP peer only. "*" is ignored:
    # a client who can reach the backend directly could otherwise choose
    # the address the anonymous rate-limit buckets use.
    vigil_trusted_proxies: str = ""

    # Vigil's own Wazuh manager, the wazuh-sandbox compose profile (#4099): it
    # counts shadow Wazuh copies with wazuh-logtest. Empty: no sandbox.
    wazuh_sandbox_url: str = ""
    wazuh_sandbox_username: str = "vigil"
    wazuh_sandbox_password: Optional[SecretStr] = None

    # LLM / gateway
    # Host-run default: `bifrost` resolves only inside the compose network, and
    # compose, Helm and start.sh all inject the right hostname explicitly.
    bifrost_url: str = "http://localhost:8080"
    # HTTP Basic password for Bifrost's management API (/api/*). The username
    # is the fixed "vigil" in infra/docker/bifrost/config.json. Inference stays
    # open. Empty does not turn auth off: the gateway answers 401. start.sh
    # and dc() mint one before a normal boot.
    bifrost_admin_password: str = ""
    # Where the agent worker listens. Two calls go this way rather than through
    # the queue: a chat turn, which is synchronous, and a run's projection.
    agent_url: str = "http://localhost:6989"
    ollama_url: str = "http://localhost:11434"
    # Empty: a missing model choice is refused, never sent to one vendor.
    default_model: str = ""
    ollama_extra_tool_models: str = ""
    model_catalog_refresh_interval_s: int = 300
    prompt_injection_block: bool = False
    mcp_auto_connect_on_startup: Optional[bool] = None
    # The MCP runner; empty runs each server as a stdio child (start.sh).
    mcp_runner_url: str = ""
    # Root of the pinned MCP connectors (npm/ and uv-tools/ under it), installed
    # from infra/docker/mcp-packages. start.sh sets it to the repo's .mcp/.
    vigil_mcp_prefix: str = "/opt/vigil/mcp"
    llm_budget_unlimited: bool = False
    extension_connector_allowlist: Annotated[List[str], NoDecode] = []

    # Email
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: Optional[str] = None
    smtp_username: Optional[str] = None
    smtp_from: str = "noreply@vigil.local"
    smtp_tls: bool = True
    vigil_email_backend: str = "console"

    # Observability
    sentry_dsn: str = ""
    # Process log output: "json" (one object per line) or plain "text".
    vigil_log_format: Literal["json", "text"] = "json"
    # Empty exports nothing; setting it turns on traces and OTLP metric export.
    otel_exporter_otlp_endpoint: str = ""

    # Daemon
    daemon_log_level: str = "INFO"
    daemon_webhook_enabled: bool = True
    daemon_webhook_port: int = 8081
    daemon_auto_triage: bool = True
    # People's precedent a triage dismissal needs to stand; 0 is off (#5772).
    daemon_triage_dismiss_precedent: float = 0.5
    daemon_auto_enrich: bool = True
    # Which findings may spend VirusTotal IP lookups: "successful_auth" (only a
    # finding recording a successful login) or "all".
    virustotal_ip_lookup_scope: str = "successful_auth"
    daemon_triage_timeout: int = 60
    daemon_enrich_max_inflight: int = 50
    daemon_enrich_backfill: bool = True
    daemon_enrich_backfill_interval: int = 300
    daemon_enrich_backfill_batch: int = 50
    # Measured from when Vigil stored the finding, not its event time
    daemon_enrich_backfill_max_age_hours: int = 168
    daemon_auto_response: bool = True
    # The confidence band (#916); see core.response.config.
    daemon_review_threshold: float = 0.85
    daemon_monitor_threshold: float = 0.70
    daemon_force_approval: bool = False
    daemon_dry_run: bool = False
    # Severity bands whose findings go to auto-investigation even when the
    # response gate does not fire. A dismiss verdict never goes. Empty keeps only
    # the response gate and threat-intel hits.
    daemon_investigate_severities: Annotated[List[str], NoDecode] = [
        "critical",
        "high",
        "medium",
        "low",
        "unknown",
    ]
    # Call sites disagree on the default (config.from_env on, orchestrator off), so
    # this stays tri-state and each site supplies its own fallback.
    daemon_slack_enabled: Optional[bool] = None
    daemon_pagerduty_enabled: bool = False
    daemon_threat_hunt_interval: int = 86400
    # Known-answer probes (#923): an hourly sweep, injected once a day by id.
    daemon_probes_enabled: bool = True
    daemon_probe_interval: int = 3600
    # The supervisory model's scheduled check. Off by default until its page (#5157)
    # and its hold on a dismissed or undone suggestion (#5262) land. Off: no check runs.
    daemon_supervisory_enabled: bool = False
    daemon_supervisory_interval: int = 3600
    daemon_cleanup_retention_days: int = 90
    # Separate from cleanup_retention_days on purpose: that only ages out the
    # episodic read log, while an unanswered containment proposal goes stale
    # in days (#675).
    daemon_approval_expiry_days: int = 7
    daemon_metrics_enabled: bool = True
    daemon_metrics_port: int = 9090
    daemon_health_host: str = "localhost"
    # Set only on the desktop stack (clients/desktop/standalone/docker-compose.yml),
    # which ships no background service. Install readiness then says so, instead
    # of probing a daemon that was never part of that install.
    vigil_desktop_app: bool = False
    # Address the daemon's own listeners bind to (health/status/metrics/webhook).
    # Separate from daemon_health_host, which is the client address the backend
    # uses. Containers need 0.0.0.0; host-native installs should use 127.0.0.1.
    daemon_bind_host: str = "0.0.0.0"  # nosec B104
    # The inbound webhook listener is authenticated and meant to be reached by
    # external senders, so it keeps its own address and does not follow
    # daemon_bind_host (which host-native installs narrow to loopback).
    daemon_webhook_bind_host: str = "0.0.0.0"  # nosec B104
    daemon_health_port: int = 9091

    # Orchestrator
    orchestrator_enabled: bool = False
    orchestrator_loop_interval: int = 60
    orchestrator_max_agents: int = 3
    orchestrator_max_iterations: int = 50
    orchestrator_max_cost: float = 5.0
    orchestrator_max_hourly_cost: float = 20.0
    orchestrator_max_runtime: int = 3600
    # Wall for an investigate or compose run whose start names none, in seconds.
    # Unset is 30 minutes. A number outside 60–86400 is ignored and the run keeps
    # 30 minutes (core.workflows.playbook_resolver.deployment_wall_ms); it does not
    # stop this process. Autonomous runs keep orchestrator_max_runtime.
    workflow_default_wall_seconds: int = 1800
    # A hunt whose start names no limits (chat, scheduled, or a blank run form).
    # Iterations 1–40, cost above 0 up to 100 USD, wall 60–86400 seconds; outside
    # that the setting is ignored and the shipped value stands
    # (core.workflows.playbook_resolver.hunt_limits). The hunt's hard ceilings
    # follow at twice these. A per-run limit on execute still wins.
    hunt_default_iterations: int = 8
    hunt_default_cost_usd: float = 15.0
    hunt_default_wall_seconds: int = 5400
    orchestrator_stale_threshold: int = 300
    orchestrator_workdir: str = "data/investigations"
    orchestrator_dry_run: bool = False
    # A case investigation that failed for a passing reason (a provider 5xx, a
    # timeout) is launched again once it is case_run_retry_after_seconds old, at
    # most case_run_retries times in a row (core/cases/run_retry.py). 0 turns it off.
    case_run_retries: int = 1
    case_run_retry_after_seconds: int = 300

    # Kafka ingestion. Credentials go through the secrets store, not here.
    kafka_enabled: bool = False
    kafka_bootstrap_servers: str = "localhost:9092"
    kafka_consumer_group: str = "vigil-soc"
    kafka_topics: Annotated[List[str], NoDecode] = []
    kafka_auto_offset_reset: str = "latest"
    kafka_max_poll_records: int = 500
    kafka_session_timeout_ms: int = 30000
    kafka_security_protocol: str = "PLAINTEXT"
    kafka_sasl_mechanism: Optional[str] = None
    kafka_ssl_ca_location: Optional[str] = None

    # Ingestion / webhooks
    darktrace_enabled: bool = False
    darktrace_url: str = ""
    # The site's trace viewer, with {run_id} where a run's id goes (VIGIL_TRACE_LINK).
    # Empty: Watch run offers no "Open trace".
    vigil_trace_link: str = ""
    darktrace_max_body_kb: int = 1024
    cloudy_ingestion_enabled: bool = False
    cloudy_webhook_max_body_kb: int = 1024
    threat_feed_poll_interval: int = 900

    # Sandbox
    sandbox_auto_submit: bool = False
    sandbox_poll_interval: int = 60
    sandbox_allowed_file_types: str = DEFAULT_SANDBOX_FILE_TYPES
    sandbox_max_file_size_mb: int = 100
    sandbox_analysis_timeout: int = 300
    joe_sandbox_enabled: bool = False
    joe_sandbox_url: str = "https://jbxcloud.joesecurity.org/api"
    cape_sandbox_enabled: bool = False
    cape_sandbox_url: str = ""
    hybrid_analysis_enabled: bool = False
    anyrun_enabled: bool = False

    @field_validator(
        "extension_connector_allowlist",
        "vigil_skill_source_hosts",
        "vigil_skill_source_repos",
        "daemon_investigate_severities",
        "kafka_topics",
        mode="before",
    )
    @classmethod
    def _split_csv(cls, v: Any) -> Any:
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v

    @field_validator("redis_password", mode="before")
    @classmethod
    def _blank_redis_password_is_unset(cls, v: Any) -> Any:
        if v == "":
            return None
        return v

    @field_validator(
        "demo_mode",
        "daemon_slack_enabled",
        "mcp_auto_connect_on_startup",
        mode="before",
    )
    # Tri-state: blank means "no opinion, use the call site's fallback".
    @classmethod
    def _blank_is_unset(cls, v: Any) -> Any:
        if isinstance(v, str) and not v.strip():
            return None
        return v


def in_container() -> bool:
    """Whether this process runs in a Docker container (the usual marker file)."""
    return os.path.exists("/.dockerenv")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def _format_validation_error(exc: ValidationError) -> str:
    details = []
    for error in exc.errors():
        loc = ".".join(str(part) for part in error.get("loc", ()))
        msg = error.get("msg", "invalid value")
        details.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(details) or "invalid settings"


def validate_settings_or_exit() -> Settings:
    try:
        return get_settings()
    except ValidationError as exc:
        print(f"configuration error: {_format_validation_error(exc)}", file=sys.stderr)
        sys.exit(os.EX_CONFIG)


# The system_config row holding the demo toggle: {"enabled": bool}.
DEMO_MODE_KEY = "general.demo_mode"


def _legacy_demo_mode() -> Optional[dict]:
    """demo_mode from general_config.json, where it lived before the DB row."""
    value = get_general_config("demo_mode")
    return None if value is None else {"enabled": bool(value)}


def stored_demo_mode() -> bool:
    """The saved toggle, ignoring DEMO_MODE; raises when the DB cannot be read."""
    from core.storage.config_service import read_or_import_system_config

    row = read_or_import_system_config(
        DEMO_MODE_KEY, _legacy_demo_mode, "Serve generated sample data"
    )
    return bool((row or {}).get("enabled", False))


def is_demo_mode() -> bool:
    """DEMO_MODE in the environment wins, then the DB row, then off."""
    enabled = get_settings().demo_mode
    if enabled is not None:
        return enabled
    try:
        return stored_demo_mode()
    except Exception as exc:  # noqa: BLE001 - an unreadable DB means no demo toggle
        logger.warning("Demo mode unreadable from the database, off: %s", exc)
        return False


def _load_json_config(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        with open(path, "r") as f:
            data = json.load(f)
    except (ValueError, IOError) as e:
        logger.error(f"Config load error {path}: {e}")
        return {}
    return data if isinstance(data, dict) else {}


def load_integrations_config(config_service: Any = None) -> dict[str, Any]:
    """Enabled set and per-integration config. The database owns both.

    Rows in ``integration_configs`` win. ``integrations_config.json`` is only
    the fallback when that table is empty or unreachable — ``list_integrations``
    already returns ``[]`` on error, and a failure before that call is treated
    the same way. ``configured`` is false only when neither source has anything.

    Pass ``config_service`` when the caller already holds one (the settings
    route). Otherwise this builds one. An integration that is not enabled is
    still present under ``integrations``; ``get_integration_config`` is what
    hides it.
    """
    rows = _integration_rows(config_service)
    if rows:
        return {
            "configured": True,
            "enabled_integrations": [
                row["integration_id"] for row in rows if row.get("enabled")
            ],
            "integrations": {
                row["integration_id"]: row.get("config") or {} for row in rows
            },
        }
    return _integrations_from_file()


def _integration_rows(config_service: Any) -> list:
    # core.storage.connection imports get_settings from this module, so a
    # top-level import of core.storage would cycle.
    from core.storage.connection import MissingPostgresPasswordError, get_db_manager

    try:
        if config_service is None:
            from core.storage.config_service import get_config_service

            # Raised here, not swallowed and logged inside list_integrations.
            get_db_manager()
            config_service = get_config_service()
        return config_service.list_integrations() or []
    except MissingPostgresPasswordError:
        # No database configured at all, as in an MCP runner child: its settings
        # arrive in its env, which resolve() reads next. Nothing to warn about.
        return []
    except Exception:
        logger.warning(
            "Integration config unavailable from the database; using the file",
            exc_info=True,
        )
        return []


def _integrations_from_file() -> dict[str, Any]:
    path = vigil_path("integrations_config.json")
    if not path.exists():
        return {
            "configured": False,
            "enabled_integrations": [],
            "integrations": {},
        }
    data = _load_json_config(path)
    integrations = data.get("integrations") or {}
    return {
        "configured": True,
        "enabled_integrations": list(data.get("enabled_integrations") or []),
        "integrations": {
            integration_id: cfg or {} for integration_id, cfg in integrations.items()
        },
    }


def get_integration_config(integration_id: str) -> dict[str, Any]:
    data = load_integrations_config()
    if integration_id not in data["enabled_integrations"]:
        return {}
    return data["integrations"].get(integration_id) or {}


def is_integration_enabled(integration_id: str) -> bool:
    return integration_id in load_integrations_config()["enabled_integrations"]


def get_general_config(key: str, default: Any = None) -> Any:
    data = _load_json_config(vigil_path("general_config.json"))
    return data.get(key, default)
