"""Kafka consumer configuration.

Lives with the consumer that reads it rather than in the daemon's config
module: core/ingestion/ owns the Kafka ingestion path, and a capability
domain must not reach up into a deployable for its own settings.
core/daemon_config.py re-exports it for DaemonConfig.
"""

from dataclasses import dataclass, field
from typing import List, Optional

from core.config import get_settings
from core.secrets import get_secret


@dataclass
class KafkaConfig:
    # JSON-only deserialization, single consumer group. Non-secret fields are
    # overridable via SystemConfig["kafka.settings"]; credentials via get_secret.
    enabled: bool = False
    bootstrap_servers: str = "localhost:9092"
    consumer_group: str = "vigil-soc"
    topics: List[str] = field(default_factory=list)
    auto_offset_reset: str = "latest"  # "latest" | "earliest"
    max_poll_records: int = 500
    session_timeout_ms: int = 30_000
    # Security (env-only for secrets)
    security_protocol: str = "PLAINTEXT"  # PLAINTEXT | SASL_SSL | SSL
    sasl_mechanism: Optional[str] = None  # PLAIN | SCRAM-SHA-256 | SCRAM-SHA-512
    sasl_username: Optional[str] = None
    sasl_password: Optional[str] = None
    ssl_ca_location: Optional[str] = None

    @classmethod
    def from_env(cls) -> "KafkaConfig":
        settings = get_settings()
        return cls(
            enabled=settings.kafka_enabled,
            bootstrap_servers=settings.kafka_bootstrap_servers,
            consumer_group=settings.kafka_consumer_group,
            topics=list(settings.kafka_topics),
            auto_offset_reset=settings.kafka_auto_offset_reset,
            max_poll_records=settings.kafka_max_poll_records,
            session_timeout_ms=settings.kafka_session_timeout_ms,
            security_protocol=settings.kafka_security_protocol,
            sasl_mechanism=settings.kafka_sasl_mechanism or None,
            sasl_username=get_secret("KAFKA_SASL_USERNAME") or None,
            sasl_password=get_secret("KAFKA_SASL_PASSWORD") or None,
            ssl_ca_location=settings.kafka_ssl_ca_location or None,
        )


# What the bundled Compose broker requires (infra/docker/kafka/entrypoint.sh).
BUNDLED_SECURITY = {
    "security_protocol": "SASL_PLAINTEXT",
    "sasl_mechanism": "PLAIN",
    "sasl_username": "vigil",
}
_BUNDLED_ADDRESSES = {"localhost:9092", "kafka:29092"}


def upgrade_saved_settings(saved: dict) -> dict:
    """Move a row saved against the old open broker to the bundled login.

    Recognised: the address names the bundled broker, the protocol is the old
    shipped PLAINTEXT, and there is no username. Anything else is the operator's
    and is returned unchanged. The address is never touched. Done on every read;
    the next save in Settings > Kafka persists it.
    """
    if (
        str(saved.get("bootstrap_servers", "")).strip() in _BUNDLED_ADDRESSES
        and saved.get("security_protocol") == "PLAINTEXT"
        and not saved.get("sasl_username")
    ):
        return {**saved, **BUNDLED_SECURITY}
    return saved


def apply_kafka_settings(config: KafkaConfig, saved: dict) -> None:
    """Overlay the ``kafka.settings`` row that PUT /api/kafka/config saves."""
    saved = upgrade_saved_settings(saved)
    if "enabled" in saved:
        config.enabled = bool(saved["enabled"])
    if "bootstrap_servers" in saved:
        config.bootstrap_servers = str(saved["bootstrap_servers"])
    if "consumer_group" in saved:
        config.consumer_group = str(saved["consumer_group"])
    if "topics" in saved and isinstance(saved["topics"], list):
        config.topics = [str(t) for t in saved["topics"]]
    if "auto_offset_reset" in saved:
        config.auto_offset_reset = str(saved["auto_offset_reset"])
    if "security_protocol" in saved:
        config.security_protocol = str(saved["security_protocol"])
    if "sasl_mechanism" in saved:
        config.sasl_mechanism = saved["sasl_mechanism"] or None
    if "sasl_username" in saved:
        config.sasl_username = saved["sasl_username"] or None
    if "max_poll_records" in saved:
        config.max_poll_records = int(saved["max_poll_records"])
    if "session_timeout_ms" in saved:
        config.session_timeout_ms = int(saved["session_timeout_ms"])
