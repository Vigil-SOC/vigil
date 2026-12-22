"""Detection rule ORM models.

The schema is core/upgrade/versions/0026_detection_rules.sql,
0027_detection_rule_checks.sql, 0028_detection_rule_origin.sql,
0029_detection_rule_stages.sql, 0031_detection_rule_changes.sql,
0033_detection_rule_known_name.sql, 0034_siem_searches.sql and
0035_detection_rule_exceptions.sql,
0071_exception_citations.sql and 0186_detection_rule_proof_events.sql; these models
mirror it for core/detections/inventory.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from core.storage.models.base import Base

# disabled: a SIEM rule that is listed but switched off.
DETECTION_RULE_STATUSES = ("active", "disabled", "removed")
DETECTION_RULE_STAGES = ("shadow", "live", "off")
# How a SIEM copy's origin was decided; 'same_id' and 'known_name' are the sync's own.
LINK_KINDS = ("same_id", "known_name", "agent", "declined")


class DetectionRule(Base):
    """One copy of a rule, keyed by its source and the source's own key for it."""

    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint(
            "source", "native_key", name="detection_rules_source_native_key"
        ),
        CheckConstraint(
            "status IN ('active', 'disabled', 'removed')",
            name="detection_rules_status_check",
        ),
        CheckConstraint(
            "latest_version >= 1", name="detection_rules_latest_version_check"
        ),
        CheckConstraint(
            "(link_kind IN ('same_id', 'known_name', 'agent', 'declined')"
            " AND origin_rule_id IS NOT NULL)"
            " OR (link_kind IS NULL AND origin_rule_id IS NULL)",
            name="detection_rules_link_kind_check",
        ),
        Index("idx_detection_rules_techniques", "techniques", postgresql_using="gin"),
        Index("idx_detection_rules_origin_rule_id", "origin_rule_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    native_key: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    language: Mapped[str] = mapped_column(Text, nullable=False)
    techniques: Mapped[List[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=text("'{}'::text[]")
    )
    tactics: Mapped[List[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=text("'{}'::text[]")
    )
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'active'")
    )
    latest_version: Mapped[int] = mapped_column(Integer, nullable=False)
    path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # A SIEM copy's repo rule. With link_kind 'declined' it is the pair refused.
    origin_rule_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("detection_rules.id"), nullable=True
    )
    link_kind: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    linked_by: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    link_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    linked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class DetectionRuleVersion(Base):
    """One version of a rule's logic. Append-only but for ``checks``."""

    __tablename__ = "detection_rule_versions"
    __table_args__ = (
        CheckConstraint("version >= 1", name="detection_rule_versions_version_check"),
    )

    rule_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("detection_rules.id"), primary_key=True
    )
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(Text, nullable=False)
    content: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False)
    query: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    # {"runs": {result, reason, checked_at}}; empty until a check is recorded.
    checks: Mapped[Dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


class DetectionRuleStage(Base):
    """One stage an overlay rule entered. Append-only; the latest row is current."""

    __tablename__ = "detection_rule_stages"
    __table_args__ = (
        CheckConstraint(
            "stage IN ('shadow', 'live', 'off')",
            name="detection_rule_stages_stage_check",
        ),
        CheckConstraint("version >= 1", name="detection_rule_stages_version_check"),
        Index("idx_detection_rule_stages_rule", "rule_id", "id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    rule_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("detection_rules.id"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    stage: Mapped[str] = mapped_column(Text, nullable=False)
    proof: Mapped[Dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


class DetectionRuleCheckChange(Base):
    """A rule's check result as sync recorded it changing. Append-only.

    ``check_key`` is 'runs', 'sees' or 'status'; ``old_result`` is the previous row's
    ``new_result`` for that rule and check, any version, or None on first sight.
    ``data_source`` / ``missing_fields``: what a Sees result named (#6775); NULL
    on other checks and on rows from before.
    """

    __tablename__ = "detection_rule_check_changes"
    __table_args__ = (
        Index(
            "idx_detection_rule_check_changes_latest",
            "rule_id",
            "check_key",
            text("changed_at DESC"),
            text("id DESC"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    rule_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("detection_rules.id"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    check_key: Mapped[str] = mapped_column(Text, nullable=False)
    old_result: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    new_result: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    data_source: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    missing_fields: Mapped[Optional[List[str]]] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


class SiemSearch(Base):
    """A search a check sent a SIEM: the shared max_searches_per_hour window (#3741)."""

    __tablename__ = "siem_searches"
    __table_args__ = (
        Index("idx_siem_searches_window", "integration_id", "searched_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    integration_id: Mapped[str] = mapped_column(Text, nullable=False)
    search_key: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    searched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


class DetectionRuleException(Base):
    """A customer-specific exception to one overlay copy (#3794). Removal is a soft delete."""

    __tablename__ = "detection_rule_exceptions"
    __table_args__ = (
        CheckConstraint(
            "jsonb_typeof(match) = 'object' AND match <> '{}'::jsonb",
            name="detection_rule_exceptions_match_check",
        ),
        CheckConstraint(
            "cited_finding_ids IS NULL OR jsonb_typeof(cited_finding_ids) = 'array'",
            name="detection_rule_exceptions_cited_check",
        ),
        CheckConstraint(
            "btrim(note) <> ''", name="detection_rule_exceptions_note_check"
        ),
        CheckConstraint(
            "(removed_at IS NULL) = (removed_by IS NULL)",
            name="detection_rule_exceptions_removal_check",
        ),
        Index(
            "idx_detection_rule_exceptions_active",
            "rule_id",
            postgresql_where=text("removed_at IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    rule_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("detection_rules.id"), nullable=False
    )
    # {field: value} in the copy's own SIEM field names; every pair must equal.
    match: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    # Finding ids an agent cited. Null for a person, a Sigma copy, or a handed-off
    # copy; [] when an agent added it and the copy had nothing judged false.
    # none_as_null keeps a person's exception as SQL NULL. JSON null fails the check.
    cited_finding_ids: Mapped[Optional[List[str]]] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    created_by: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    removed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    removed_by: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    removal_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class DetectionRuleProofEvent(Base):
    """A whole event read from the SIEM that proved an overlay copy at save (#6769).

    Keyed by rule, not version: a later version is checked against it. A save with
    new proof replaces the copy's rows; a removed copy's rows are deleted."""

    __tablename__ = "detection_rule_proof_events"
    __table_args__ = (Index("idx_detection_rule_proof_events_rule", "rule_id"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    rule_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("detection_rules.id"), nullable=False
    )
    siem: Mapped[str] = mapped_column(Text, nullable=False)
    event_id: Mapped[str] = mapped_column(Text, nullable=False)
    # The hit as the SIEM returned it: {"_id": ..., "_source": {...}}.
    document: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False)
    kept_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
