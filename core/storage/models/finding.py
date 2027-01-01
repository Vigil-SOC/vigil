"""Finding ORM models."""

from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import (
    DDL,
    Computed,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    event,
    literal_column,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
    validates,
)

from core.storage.ip_address import canonical_entity_context
from core.storage.models.base import Base, case_findings
from core.time import utcnow

# A Finding's stored end (entity_context.event_end_time, epoch ms) when it is a
# JSON number, else NULL, so a bad value never throws. The window reads filter on
# it and idx_finding_event_end indexes it: both must keep the same text.
EVENT_END_IS_NUMBER = "jsonb_typeof(entity_context -> 'event_end_time') = 'number'"
EVENT_END_MS = (
    f"(CASE WHEN {EVENT_END_IS_NUMBER} "
    "THEN (entity_context ->> 'event_end_time')::numeric END)"
)


def _activity_at(key: str) -> str:
    # NULL unless the stored value is ISO-shaped, so a stray value is not cast.
    value = f"(entity_context ->> '{key}')"
    return (
        f"(CASE WHEN {value} ~ '^\\d{{4}}-\\d{{2}}-\\d{{2}}T' "
        f"THEN ({value})::timestamptz AT TIME ZONE 'UTC' END)"
    )


# A Finding's activity window (entity_context.first_activity_at / last_activity_at,
# UTC ISO-8601) as naive UTC; one stored bound is a point. NULL when neither is set.
HAS_ACTIVITY = (
    "(entity_context ? 'first_activity_at' OR entity_context ? 'last_activity_at')"
)
ACTIVITY_FROM = (
    f"COALESCE({_activity_at('first_activity_at')}, {_activity_at('last_activity_at')})"
)
ACTIVITY_TO = (
    f"COALESCE({_activity_at('last_activity_at')}, {_activity_at('first_activity_at')})"
)

if TYPE_CHECKING:
    from core.storage.models.case import Case


class Finding(Base):
    """Finding model - represents a security finding from DeepTempo LogLM."""

    __tablename__ = "findings"

    # Primary key
    finding_id: Mapped[str] = mapped_column(String(50), primary_key=True)

    anomaly_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    # Short alert name from the source; the console shows it ahead of description
    title: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Human-readable description (populated from ingestion or synthesized from entity_context)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Entity context (optional fields)
    entity_context: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # Each address under FINDING_IP_KEYS, filled by Postgres (revision 0019);
    # the IP-exclusion filter reads it.
    ip_addresses: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(Text), Computed("finding_ips(entity_context)", persisted=True)
    )

    # Every normalized Entity Key extracted from entity_context (revision 0234);
    # multi-entity exclusions match against it.
    entity_keys: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(Text), Computed("finding_entity_keys(entity_context)", persisted=True)
    )

    # Evidence links
    evidence_links: Mapped[Optional[List[dict]]] = mapped_column(JSONB, nullable=True)

    # Metadata
    timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # Set once, when triage first records a verdict. A later triage leaves it.
    first_verdict_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )
    data_source: Mapped[str] = mapped_column(String(50), nullable=False)
    # Source-native ID. Combined with data_source it forms the dedup key
    # for federated ingest (see uniq_findings_source_extid).
    external_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    cluster_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    # A noise mark is the finding's dismissal: its own terminal state, with who
    # (and which ClosedByKind) dismissed it and why. It hides the row from the
    # Overview feed.
    noise_marked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    noise_marked_by: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    noise_marked_by_kind: Mapped[Optional[str]] = mapped_column(
        String(20), nullable=True
    )
    noise_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Which kind of fix the dismissal is (FalsePositiveCause), or null when
    # none was chosen. Cleared with the mark.
    noise_cause: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # A rescue is the noise mark's opposite: a person's word that triage's
    # verdict was wrong and the alert is real. Each clears the other.
    rescued_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    rescued_by: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    rescue_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # The emulated step that explains this alert (#6773): {run_id, step, technique,
    # hostname, marked_at}. Written once (core/detections/inventory/emulated.py).
    emulation: Mapped[Optional[dict]] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )

    # AI-generated enrichment (cached analysis)
    ai_enrichment: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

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

    # Relationships
    # Plain lazy: a linked case row (all of its JSONB) loads only when read.
    # selectin loaded it on every Finding query and the reads discarded it (#3656).
    cases: Mapped[List["Case"]] = relationship(
        "Case", secondary=case_findings, back_populates="findings", lazy="select"
    )
    mitre_prediction_rows: Mapped[List["FindingMitrePrediction"]] = relationship(
        "FindingMitrePrediction",
        back_populates="finding",
        cascade="all, delete-orphan",
        lazy="selectin",
    )

    @validates("entity_context")
    def _canonical_ips(self, _key, entity_context):
        return canonical_entity_context(entity_context)

    # Indexes
    __table_args__ = (
        Index("idx_finding_timestamp", "timestamp"),
        Index(
            "idx_finding_event_end",
            literal_column(EVENT_END_MS),
            postgresql_where=text(EVENT_END_IS_NUMBER),
        ),
        Index(
            "idx_finding_created_at",
            text("created_at DESC"),
            text("finding_id DESC"),
        ),
        Index("idx_finding_severity", "severity"),
        Index("idx_finding_data_source", "data_source"),
        Index("idx_finding_cluster_id", "cluster_id"),
        Index("idx_finding_anomaly_score", "anomaly_score"),
        Index(
            "idx_finding_description",
            "description",
            postgresql_ops={"description": "gin_trgm_ops"},
            postgresql_using="gin",
        ),
        Index(
            "idx_finding_finding_id_trgm",
            "finding_id",
            postgresql_ops={"finding_id": "gin_trgm_ops"},
            postgresql_using="gin",
        ),
        # matched as entity_context::text by the command bar and findings search
        Index(
            "idx_finding_entity_context_trgm",
            literal_column("(entity_context::text)"),
            postgresql_ops={"(entity_context::text)": "gin_trgm_ops"},
            postgresql_using="gin",
        ),
        Index("idx_finding_ip_addresses", "ip_addresses", postgresql_using="gin"),
        Index("idx_finding_entity_keys", "entity_keys", postgresql_using="gin"),
        Index(
            "uniq_findings_source_extid",
            "data_source",
            "external_id",
            unique=True,
            postgresql_where=text(
                "data_source IS NOT NULL AND external_id IS NOT NULL"
            ),
        ),
    )


class FindingMitrePrediction(Base):
    """One predicted ATT&CK technique (or ingest key) for a finding.

    Keys are stored as text: parquet/CSV ingest uses tactic names, not only T-IDs.
    """

    __tablename__ = "finding_mitre_predictions"

    finding_id: Mapped[str] = mapped_column(
        String(50),
        ForeignKey("findings.finding_id", ondelete="CASCADE"),
        primary_key=True,
    )
    technique_id: Mapped[str] = mapped_column(Text, primary_key=True)
    confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    finding: Mapped["Finding"] = relationship(
        "Finding", back_populates="mitre_prediction_rows"
    )

    __table_args__ = (
        Index(
            "idx_finding_mitre_predictions_technique_confidence",
            "technique_id",
            text("confidence DESC"),
        ),
    )


# ip_addresses is generated by finding_ips(), which revision 0019 defines. A
# create_all on an empty database needs it first, from that same file.
_REVISION_SQL = (
    Path(__file__).resolve().parents[2]
    / "upgrade/versions/0019_finding_ip_addresses.sql"
)
event.listen(
    Finding.__table__,
    "before_create",
    DDL(
        _REVISION_SQL.read_text(encoding="utf-8").split(
            "-- create_all runs everything above this line"
        )[0]
    ),
)

# entity_keys is generated by finding_entity_keys(), which revision 0234 defines
# on top of finding_ips(). Registered second so finding_ips() exists first.
_ENTITY_KEYS_SQL = (
    Path(__file__).resolve().parents[2]
    / "upgrade/versions/0234_multi_entity_exclusions.sql"
)
event.listen(
    Finding.__table__,
    "before_create",
    DDL(
        _ENTITY_KEYS_SQL.read_text(encoding="utf-8").split(
            "-- create_all runs everything above this line"
        )[0]
    ),
)
