"""The daemon's configuration (``DaemonConfig``), read from env and the stores.

In ``core`` so the intent report (``core.intent_report``) builds it for
GET /intent and the /mcp tool alike.
"""

import logging
from dataclasses import dataclass, field
from typing import Dict, List

from core.config import get_settings
from core.ingestion.kafka_config import KafkaConfig, apply_kafka_settings
from core.intent import COMPARE_STORE, INTENT_FIELDS, NUMERIC_KEYS, window_text
from core.response.config import (  # ResponseConfig re-exported for DaemonConfig
    ResponseConfig,
    applied_intent,
)
from core.secrets import get_secret
from core.telemetry import configure_logging

logger = logging.getLogger(__name__)


@dataclass
class PollingConfig:
    webhook_enabled: bool = True
    webhook_port: int = 8081
    webhook_token: str = ""  # required bearer for /ingest; empty = fail closed


@dataclass
class ProcessingConfig:
    auto_triage_enabled: bool = True
    # Wilson lower bound of people's "not real" a triage dismissal needs (#5772).
    dismiss_precedent: float = 0.5
    auto_enrich_enabled: bool = True
    max_concurrent_tasks: int = 5
    triage_timeout: int = 60  # seconds
    enrich_max_inflight: int = (
        50  # cap on pending background enrich tasks (backpressure)
    )
    enrich_backfill_enabled: bool = True  # sweep for stored-but-never-enriched findings
    enrich_backfill_interval: int = 300  # seconds between sweeps
    enrich_backfill_batch: int = 50  # findings re-queued per sweep
    enrich_backfill_max_age_hours: int = (
        168  # only backfill findings stored within this window (7d), not by event time
    )
    # Severity bands (critical/high/medium/low/unknown) whose findings are
    # offered to intake even below the response gate; a dismiss verdict never is.
    investigate_severities: List[str] = field(
        default_factory=lambda: ["critical", "high", "medium", "low", "unknown"]
    )


@dataclass
class SchedulerConfig:
    threat_hunt_interval: int = 86400  # Daily (24 hours)
    probes_enabled: bool = True  # known-answer probes (#923)
    probe_interval: int = 3600  # hourly tick; the day-scoped id makes it daily
    supervisory_enabled: bool = False  # the supervisory model's scheduled check
    supervisory_interval: int = 3600
    cleanup_interval: int = 86400  # Daily
    cleanup_retention_days: int = 90
    approval_expiry_days: int = 7
    # Scheduled model comparisons' daily UTC window (#6078); "" is none. The
    # task reads the store each tick; this copy is the intent report's.
    compare_window: str = ""


@dataclass
class MetricsConfig:
    enabled: bool = True


@dataclass
class CeilingConfig:
    """Stored autonomy ceiling as the intent report reads it.

    Effective act flags are forced off by the environment overlay. ``stopped``
    is operational state and is not a declared knob.
    """

    act_reversible: bool = False
    act_irreversible: bool = False
    four_eyes: bool = False
    hold_crown_jewels: bool = True
    confidence_precedent: bool = True
    confidence_blind_spots: bool = True
    confidence_run_quality: bool = True
    confidence_proven_detection: bool = False
    confidence_detector_score: bool = False
    confidence_seen_before: bool = False
    confidence_rule_guide: bool = False
    confidence_outside_influence: bool = False
    auto_model_changes: bool = False
    auto_procedures: bool = True
    guarded_reader: bool = False


@dataclass
class OrchestratorConfig:
    enabled: bool = False
    loop_interval: int = 60
    max_concurrent_agents: int = 3
    max_iterations_per_agent: int = 50
    max_cost_per_investigation: float = 5.0
    max_total_hourly_cost: float = 20.0
    max_runtime_per_investigation: int = 3600
    stale_threshold: int = 300
    workdir_base: str = "data/investigations"
    dry_run: bool = False
    # Findings of one detection per UTC hour that launch alone; past it they
    # share a storm case. 0 turns storms off.
    storm_threshold: int = 20
    # Alerts since a Case's last run before it is looked at again, once the Case
    # has also doubled since that run. 0 turns it off.
    case_review_threshold: int = 50
    # How long a queued trigger may wait, the last-quarter promotion
    # window, and the queued depth that warrants one human signal.
    # Constants, not settings: one policy, not an operator dial.
    intake_ttl_seconds: int = 4 * 3600
    intake_ttl_promote_fraction: float = 0.25
    intake_surge_depth: int = 20


def _overlay_applied_intent(config: "DaemonConfig") -> None:
    """An applied INTENT.md revision (the ``intent.applied`` row) over env.

    triage/enrich values come from the row (respond.* already did, through
    ``ResponseConfig.from_settings``); act.* and investigate.* values are in
    their own rows. A managed key that is not pending reports ``declared``;
    a row value no longer in the file reports ``db``.
    """
    applied = applied_intent()
    values = applied.get("values") or {}
    managed = set(applied.get("keys") or {}) - set(applied.get("pending") or [])
    for f in INTENT_FIELDS:
        if f.key in values and f.key.split(".")[0] in ("triage", "enrich"):
            cast = float if f.key in NUMERIC_KEYS else bool
            setattr(config.processing, f.path.split(".")[1], cast(values[f.key]))
        if f.key in managed:
            config.sources[f.path] = "declared"
        elif f.key in values:
            config.sources[f.path] = "db"


@dataclass
class DaemonConfig:
    polling: PollingConfig = field(default_factory=PollingConfig)
    processing: ProcessingConfig = field(default_factory=ProcessingConfig)
    response: ResponseConfig = field(default_factory=ResponseConfig)
    ceiling: CeilingConfig = field(default_factory=CeilingConfig)
    scheduler: SchedulerConfig = field(default_factory=SchedulerConfig)
    metrics: MetricsConfig = field(default_factory=MetricsConfig)
    orchestrator: OrchestratorConfig = field(default_factory=OrchestratorConfig)
    kafka: KafkaConfig = field(default_factory=KafkaConfig)

    # Logging
    log_level: str = "INFO"

    # Where each intent knob's value came from (env | db | default | declared),
    # keyed by attribute path, recorded by from_env() for the INTENT.md report.
    sources: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "DaemonConfig":
        config = cls()
        settings = get_settings()

        # pydantic-settings marks a field set iff env or .env supplied it.
        for intent_field in INTENT_FIELDS:
            config.sources[intent_field.path] = (
                "env"
                if intent_field.setting
                and intent_field.setting in settings.model_fields_set
                else "default"
            )

        config.log_level = settings.daemon_log_level

        config.polling.webhook_enabled = settings.daemon_webhook_enabled
        config.polling.webhook_port = settings.daemon_webhook_port
        config.polling.webhook_token = get_secret("DAEMON_WEBHOOK_TOKEN") or ""

        config.processing.auto_triage_enabled = settings.daemon_auto_triage
        config.processing.dismiss_precedent = settings.daemon_triage_dismiss_precedent
        config.processing.auto_enrich_enabled = settings.daemon_auto_enrich
        config.processing.triage_timeout = settings.daemon_triage_timeout
        config.processing.enrich_max_inflight = settings.daemon_enrich_max_inflight
        config.processing.enrich_backfill_enabled = settings.daemon_enrich_backfill
        config.processing.enrich_backfill_interval = (
            settings.daemon_enrich_backfill_interval
        )
        config.processing.enrich_backfill_batch = settings.daemon_enrich_backfill_batch
        config.processing.enrich_backfill_max_age_hours = (
            settings.daemon_enrich_backfill_max_age_hours
        )
        config.processing.investigate_severities = [
            s.lower() for s in settings.daemon_investigate_severities
        ]

        config.response = ResponseConfig.from_settings(settings)

        config.scheduler.threat_hunt_interval = settings.daemon_threat_hunt_interval
        config.scheduler.probes_enabled = settings.daemon_probes_enabled
        config.scheduler.probe_interval = settings.daemon_probe_interval
        config.scheduler.supervisory_enabled = settings.daemon_supervisory_enabled
        config.scheduler.supervisory_interval = settings.daemon_supervisory_interval
        config.scheduler.cleanup_retention_days = settings.daemon_cleanup_retention_days
        config.scheduler.approval_expiry_days = settings.daemon_approval_expiry_days

        config.metrics.enabled = settings.daemon_metrics_enabled

        config.orchestrator.enabled = settings.orchestrator_enabled
        config.orchestrator.loop_interval = settings.orchestrator_loop_interval
        config.orchestrator.max_concurrent_agents = settings.orchestrator_max_agents
        config.orchestrator.max_iterations_per_agent = (
            settings.orchestrator_max_iterations
        )
        config.orchestrator.max_cost_per_investigation = settings.orchestrator_max_cost
        config.orchestrator.max_total_hourly_cost = (
            settings.orchestrator_max_hourly_cost
        )
        config.orchestrator.max_runtime_per_investigation = (
            settings.orchestrator_max_runtime
        )
        config.orchestrator.stale_threshold = settings.orchestrator_stale_threshold
        config.orchestrator.workdir_base = settings.orchestrator_workdir
        config.orchestrator.dry_run = settings.orchestrator_dry_run

        config.kafka = KafkaConfig.from_env()

        # Override with DB-persisted settings (set via Settings UI)
        try:
            from core.storage.config_service import get_config_service

            config_service = get_config_service()
            db_config = config_service.get_system_config("orchestrator.settings")
            if db_config and isinstance(db_config, dict):
                field_map = {
                    "enabled": bool,
                    "loop_interval": int,
                    "max_concurrent_agents": int,
                    "max_iterations_per_agent": int,
                    "max_cost_per_investigation": float,
                    "max_total_hourly_cost": float,
                    "max_runtime_per_investigation": int,
                    "stale_threshold": int,
                    "workdir_base": str,
                    "dry_run": bool,
                }
                for key, cast in field_map.items():
                    if key in db_config:
                        setattr(config.orchestrator, key, cast(db_config[key]))
                        config.sources[f"orchestrator.{key}"] = "db"
                logger.debug("Orchestrator config overridden from database settings")
        except Exception as e:
            logger.debug(
                f"Could not load orchestrator config from DB (using env/defaults): {e}"
            )

        # Kafka: merge non-secret DB settings on top of env defaults
        try:
            from core.storage.config_service import get_config_service

            config_service = get_config_service()
            kafka_db = config_service.get_system_config("kafka.settings")
            if kafka_db and isinstance(kafka_db, dict):
                apply_kafka_settings(config.kafka, kafka_db)
                logger.debug("Kafka config overridden from database settings")
        except Exception as e:
            logger.debug(
                f"Could not load Kafka config from DB (using env/defaults): {e}"
            )

        try:
            from core.storage.config_service import get_config_service

            stored = get_config_service().get_system_config(COMPARE_STORE)
            if isinstance(stored, dict) and "window" in stored:
                config.scheduler.compare_window = window_text(stored["window"])
                config.sources["scheduler.compare_window"] = "db"
        except Exception as e:  # noqa: BLE001 -- a bad row reads as no window
            logger.debug(f"Could not load the comparison window from DB: {e}")

        _overlay_applied_intent(config)
        return config

    def setup_logging(self):
        configure_logging(self.log_level)
        logger.info("Logging configured at %s level", self.log_level)
