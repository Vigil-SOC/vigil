"""System, integration, federation, and threat-intel ORM models."""

from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    ARRAY,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from core.storage.models.base import Base
from core.time import utcnow


class SketchMapping(Base):
    """Timesketch mapping model - links cases/findings to Timesketch sketches."""

    __tablename__ = "sketch_mappings"

    # Primary key
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    # Mapping information
    case_id: Mapped[Optional[str]] = mapped_column(
        String(50), ForeignKey("cases.case_id", ondelete="CASCADE"), nullable=True
    )
    finding_id: Mapped[Optional[str]] = mapped_column(
        String(50), ForeignKey("findings.finding_id", ondelete="CASCADE"), nullable=True
    )

    # Timesketch information
    sketch_id: Mapped[int] = mapped_column(Integer, nullable=False)
    sketch_name: Mapped[str] = mapped_column(String(200), nullable=False)
    sketch_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )

    # Indexes
    __table_args__ = (
        Index("idx_sketch_case_id", "case_id"),
        Index("idx_sketch_finding_id", "finding_id"),
        Index("idx_sketch_id", "sketch_id"),
    )


class SystemConfig(Base):
    """
    System Configuration - Stores system-wide configuration settings.

    This replaces file-based configs in ~/.vigil/ for better multi-user
    support, ACID compliance, and audit trails.
    """

    __tablename__ = "system_config"

    # Primary key
    key: Mapped[str] = mapped_column(String(100), primary_key=True)

    # Configuration value (flexible JSONB storage)
    value: Mapped[dict] = mapped_column(JSONB, nullable=False)

    # Metadata
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    config_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default="general", server_default="general"
    )

    # Audit fields
    updated_by: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=text("now()"),
    )

    # Indexes
    __table_args__ = (
        Index("idx_system_config_type", "config_type"),
        Index("idx_system_config_updated_at", "updated_at"),
    )


class UserPreference(Base):
    """
    User Preferences - Stores per-user preferences and settings.

    Supports multi-user deployments with individual user settings.
    """

    __tablename__ = "user_preferences"

    # Primary key
    user_id: Mapped[str] = mapped_column(String(100), primary_key=True)

    # Preferences as flexible JSONB
    preferences: Mapped[dict] = mapped_column(JSONB, nullable=False, default={})

    # User metadata
    display_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    email: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=text("now()"),
    )

    # Last login tracking
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class IntegrationConfig(Base):
    """
    Integration Configuration - Stores non-sensitive integration settings.

    Note: Secrets (API keys, passwords) remain in secrets_manager for security.
    This stores connection details, preferences, and enabled/disabled state.
    """

    __tablename__ = "integration_configs"

    # Primary key
    integration_id: Mapped[str] = mapped_column(String(100), primary_key=True)

    # Integration state
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # Configuration (non-sensitive only)
    config: Mapped[dict] = mapped_column(JSONB, nullable=False, default={})

    # Metadata
    integration_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    integration_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Health status
    last_test_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_test_success: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Audit
    updated_by: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=text("now()"),
    )

    # Indexes
    __table_args__ = (
        Index("idx_integration_enabled", "enabled"),
        Index("idx_integration_type", "integration_type"),
        Index("idx_integration_updated_at", "updated_at"),
    )


class FederationSource(Base):
    """
    Federation Source - Per-source state for the federated monitoring poller.

    One row per data source the daemon pulls from on a configurable cadence.
    Rows are auto-seeded on daemon boot from configured integrations (enabled
    when the integration is switched on). The global on/off lives in
    ``system_config`` under the key ``federation.settings`` — a source only
    polls when both the global toggle and its own ``enabled`` flag are true.
    """

    __tablename__ = "federation_sources"

    # Primary key — matches integration ids (e.g. "splunk", "crowdstrike")
    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)

    # Toggle + cadence
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    interval_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=300, server_default="300"
    )
    max_items: Mapped[int] = mapped_column(
        Integer, nullable=False, default=100, server_default="100"
    )

    # Optional severity floor: only ingest findings >= this severity.
    # Nullable means "no filter".
    min_severity: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)

    # Adapter-defined cursor (e.g. {"earliest_time": "..."} for Splunk).
    cursor: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )

    # Health
    last_poll_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Whose fault the last failure was (auth, network, config, quota, upstream,
    # unknown); null while healthy. Set by the runner's classifier, never from text.
    last_error_kind: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    consecutive_errors: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )

    # Cumulative records received but lost to a transform or id-less drop.
    dropped_total: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=text("now()"),
    )

    __table_args__ = (
        Index("idx_federation_sources_enabled", "enabled"),
        CheckConstraint(
            "last_error_kind IN ('auth','network','config','quota','upstream','unknown')",
            name="federation_sources_last_error_kind_check",
        ),
    )


class SourceHealth(Base):
    """Integration Health: one record per source, from scheduled collection,
    Test, detection-source syncs and the push sources (Kafka, the daemon
    webhook, the Darktrace and Cloudflare receivers).

    Keyed by integration id, or a prefixed id for Vigil's own inputs (``kafka``,
    ``webhook:<name>``, ``detection_source:<id>``). No secret, no vendor payload.
    """

    __tablename__ = "source_health"

    source_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    # Last attempt of any kind (poll, Test, sync); null is "no attempt yet".
    last_attempt_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    last_attempt_ok: Mapped[Optional[bool]] = mapped_column(Boolean)
    last_error: Mapped[Optional[str]] = mapped_column(Text)
    last_error_kind: Mapped[Optional[str]] = mapped_column(Text)
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    consecutive_failures: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    # Dropped or unreadable records: cumulative, plus the current hour's window.
    dropped_total: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    # Findings the severity floor skipped. Cumulative, kept across a reset.
    # Not a drop: the judge does not read it.
    filtered_total: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    dropped_window_start: Mapped[Optional[datetime]] = mapped_column(DateTime)
    dropped_window: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    last_dropped_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    # Federation poll counts under the same window; null until the first
    # successful poll after upgrade restarts it (duplicates are derived on read).
    returned_window: Mapped[Optional[int]] = mapped_column(Integer)
    stored_window: Mapped[Optional[int]] = mapped_column(Integer)
    filtered_window: Mapped[Optional[int]] = mapped_column(Integer)
    last_data_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    # Sender labels (a webhook data_source, a receiver's alert type) and when
    # each was last seen. Information only: the judge does not read this.
    labels: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    # What a collector read from the source itself (OpenCTI's version, newest
    # intelligence, backlog). Null until its first read; the judge does not read it.
    facts: Mapped[Optional[dict]] = mapped_column(JSONB)
    # Last real check (credential_check), apart from attempts that only probe.
    last_check_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    last_check_ok: Mapped[Optional[bool]] = mapped_column(Boolean)
    last_check_error: Mapped[Optional[str]] = mapped_column(Text)
    # Switched on, or credential or endpoint changed: back to "no attempt yet".
    reset_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )

    __table_args__ = (
        CheckConstraint(
            "last_error_kind IN ('auth','network','config','quota','upstream','unknown')",
            name="source_health_last_error_kind_check",
        ),
    )


class ConfigAuditLog(Base):
    """
    Configuration Audit Log - Tracks all configuration changes for compliance.

    Provides full audit trail of who changed what and when.
    """

    __tablename__ = "config_audit_log"

    # Primary key
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    # What was changed
    config_type: Mapped[str] = mapped_column(String(50), nullable=False)
    config_key: Mapped[str] = mapped_column(String(200), nullable=False)

    # Change details
    action: Mapped[str] = mapped_column(
        String(20), nullable=False
    )  # create, update, delete
    old_value: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    new_value: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # Who made the change
    changed_by: Mapped[str] = mapped_column(String(100), nullable=False)
    change_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # When
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )

    # Indexes
    __table_args__ = (
        Index("idx_audit_config_type", "config_type"),
        Index("idx_audit_config_key", "config_key"),
        Index("idx_audit_changed_by", "changed_by"),
        Index("idx_audit_timestamp", "timestamp"),
    )


class SharedIOC(Base):
    """The shared IOC index: the indicators a Case holds, which intake joins alerts by."""

    __tablename__ = "shared_iocs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[str] = mapped_column(
        String(50),
        ForeignKey("cases.case_id", ondelete="CASCADE"),
        nullable=False,
    )
    ioc_type: Mapped[str] = mapped_column(String(30), nullable=False)
    value: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )

    __table_args__ = (
        Index("idx_shared_ioc_value", "value"),
        Index("idx_shared_ioc_type", "ioc_type"),
        # Also serves reads by Case alone.
        Index("uq_shared_ioc_case_key", "case_id", "ioc_type", "value", unique=True),
    )


class ThreatIndicator(Base):
    """Global threat indicator from external feeds (Cloudforce One STIX/TAXII, etc.).

    Distinct from `CaseIOC` (case-scoped). Polled by `daemon/threat_feed_poller.py`
    and joined against finding IOCs during enrichment in `daemon/processor.py`.
    See `infra/database/init/14_threat_indicators.sql`.
    """

    __tablename__ = "threat_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    collection_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    confidence: Mapped[Optional[float]] = mapped_column(Numeric(5, 2), nullable=True)
    threat_level: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    labels: Mapped[Optional[List[str]]] = mapped_column(ARRAY(Text), nullable=True)
    valid_from: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    valid_until: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    raw_stix: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )

    __table_args__ = (
        # Mirrors 14_threat_indicators.sql so a create_all database dedupes
        # the same way an init-SQL one does.
        UniqueConstraint(
            "source",
            "indicator_type",
            "indicator_value",
            name="threat_indicators_unique",
        ),
        Index("idx_threat_indicators_type_value", "indicator_type", "indicator_value"),
        Index("idx_threat_indicators_source", "source"),
        Index("idx_threat_indicators_last_seen", "last_seen"),
        Index("idx_threat_indicators_valid_until", "valid_until"),
    )
