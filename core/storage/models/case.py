"""Case ORM model."""

from datetime import datetime
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    event,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.orm.base import NEVER_SET, NO_VALUE

from core.storage.models.base import Base, JSONBList, case_findings
from core.time import utcnow

if TYPE_CHECKING:
    from core.storage.models.finding import Finding
    from core.storage.models.team import Team


class Case(Base):
    """Case model - represents an investigation case grouping related findings."""

    __tablename__ = "cases"

    # Primary key
    case_id: Mapped[str] = mapped_column(String(50), primary_key=True)

    # Basic case information
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True, default="")

    # Status and priority
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="new", server_default="new"
    )
    priority: Mapped[str] = mapped_column(
        String(20), nullable=False, default="medium", server_default="medium"
    )

    # Assignment. The team is required; the owner stays a username.
    assignee: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    team_id: Mapped[str] = mapped_column(
        String(50),
        ForeignKey("teams.team_id", ondelete="RESTRICT"),
        nullable=False,
    )
    team: Mapped["Team"] = relationship(lazy="selectin")

    # Restricted cases (#4354): who may read it. NULL or empty is open; the rule
    # is core.auth.permissions.may_read_case / case_read_clause.
    reader_principal_ids: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(Text), nullable=True
    )
    reader_team_ids: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String(50)), nullable=True
    )

    # Opened from a re-check (#5095): source, closed_at, run_id. Null otherwise.
    # Agreement leaves a marked Case out. One column is the whole mark.
    recheck_mark: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # A person's handoff awaiting acknowledgment (#6750): recipient, hander,
    # handed_at, due_at, outcome. It counts only while its recipient owns the open
    # case (core.cases.assignee.live_handoff); null otherwise or once acknowledged.
    handoff: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # A confirmed attack's alarm (#7019): the runs and evidence it rests on, who
    # has it, who owes it, its notices and how it last ended (core.cases.case_alarm).
    alarm: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # Tags (array of strings)
    tags: Mapped[List[str]] = mapped_column(ARRAY(String), nullable=True, default=list)

    # Notes (JSONB array)
    notes: Mapped[List[dict]] = mapped_column(JSONBList, nullable=True, default=list)

    # Timeline events (JSONB array)
    timeline: Mapped[List[dict]] = mapped_column(
        JSONBList, nullable=False, default=list
    )

    # Activities (JSONB array)
    activities: Mapped[Optional[List[dict]]] = mapped_column(
        JSONBList, nullable=True, default=list
    )

    # Resolution steps (JSONB array)
    resolution_steps: Mapped[Optional[List[dict]]] = mapped_column(
        JSONBList, nullable=True, default=list
    )

    # MITRE ATT&CK techniques
    mitre_techniques: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String), nullable=True
    )

    # The shared IOC index (#4733): when this Case's rows last matched what it
    # holds. Stale: a write to the index failed and none has succeeded since.
    indicators_synced_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    indicators_stale_since: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )

    # When a false-positive mark or clear last reached a closed Case that its
    # Verdict reads. The Case memory job compares it with the one its marker saw;
    # its own column because ``updated_at`` and ``closed_at`` must not move.
    ioc_marks_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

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
    findings: Mapped[List["Finding"]] = relationship(
        "Finding", secondary=case_findings, back_populates="cases", lazy="selectin"
    )

    # Indexes
    __table_args__ = (
        Index("idx_case_status", "status"),
        Index("idx_case_priority", "priority"),
        Index("idx_case_assignee", "assignee"),
        Index("idx_case_team_id", "team_id"),
        Index("idx_case_created_at", "created_at"),
        Index("idx_case_updated_at", "updated_at"),
        # The shared IOC index's catch-up loop and its bell counts (#4734).
        Index(
            "idx_case_indicators_stale",
            "indicators_stale_since",
            postgresql_where=text("indicators_stale_since IS NOT NULL"),
        ),
        Index(
            "idx_case_indicators_synced",
            "indicators_synced_at",
            postgresql_where=text("indicators_synced_at IS NOT NULL"),
        ),
        Index(
            "idx_case_title_trgm",
            "title",
            postgresql_ops={"title": "gin_trgm_ops"},
            postgresql_using="gin",
        ),
        Index(
            "idx_case_description_trgm",
            "description",
            postgresql_ops={"description": "gin_trgm_ops"},
            postgresql_using="gin",
        ),
    )


@event.listens_for(Case.assignee, "set", active_history=True)
def _owner_changed(target: Case, value, oldvalue, _initiator) -> None:
    # A handoff is read live (core.cases.assignee.live_handoff); clearing it here
    # keeps one from coming back if its recipient is later given the case again.
    if (
        oldvalue not in (NO_VALUE, NEVER_SET)
        and (oldvalue or "").strip() != (value or "").strip()
    ):
        target.handoff = None


@event.listens_for(Case.status, "set", active_history=True)
def _status_set(target: Case, value, oldvalue, _initiator) -> None:
    # A closed case owes no acknowledgment, and a reopen starts none.
    if value == "closed" and oldvalue != "closed":
        target.handoff = None
