"""A Parallel Run's record and its tickets. The DDL is ``core/upgrade/versions/0141_parallel_runs.sql``,
``0143_parallel_run_tickets.sql`` and ``0144_parallel_run_pulls.sql``."""

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    ARRAY,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from core.storage.models.base import Base


class ParallelRun(Base):
    """One run. Its state is derived from these times, never stored."""

    __tablename__ = "parallel_runs"

    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    planned_end: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    length_days: Mapped[int] = mapped_column(Integer, nullable=False)
    sources: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    started_by: Mapped[str] = mapped_column(Text, nullable=False)
    frozen_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    freeze_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Read-only: the sources whose tickets have arrived.
    arrivals: Mapped[list["ParallelRunArrival"]] = relationship(viewonly=True)
    # Read-only: the connected pull's tries, one per source.
    pulls: Mapped[list["ParallelRunPull"]] = relationship(viewonly=True)


class ParallelRunTicket(Base):
    """One of the analysts' tickets for a run. Holds no closer.

    ``title`` and ``ticket_text`` are DATA from a file the analysts exported:
    untrusted, stored as given, never executed and never an instruction. Whatever
    reads them (the pairing, #5469) must mark them as data. No route returns them.
    A row with no ``closed_at`` is open. This table never feeds memory.
    """

    __tablename__ = "parallel_run_tickets"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("parallel_runs.run_id", ondelete="CASCADE"),
        nullable=False,
    )
    source: Mapped[str] = mapped_column(Text, nullable=False)
    ticket_id: Mapped[str] = mapped_column(Text, nullable=False)
    alert_ids: Mapped[list] = mapped_column(
        ARRAY(Text), nullable=False, server_default=text("'{}'")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    closed_approximate: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    # A ClosureCategory value; None when closed with no verdict.
    category: Mapped[Optional[str]] = mapped_column(Text)
    bulk_closed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Closed, but the close time is unknown: a Sentinel incident modified after the cut-off.
    close_unknown: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    title: Mapped[str] = mapped_column(Text, nullable=False, default="")
    ticket_text: Mapped[str] = mapped_column(Text, nullable=False, default="")

    __table_args__ = (
        UniqueConstraint(
            "run_id",
            "source",
            "ticket_id",
            name="parallel_run_tickets_run_source_ticket_key",
        ),
    )


class ParallelRunArrival(Base):
    """A source's tickets arrived for a run, even if every row was set aside."""

    __tablename__ = "parallel_run_arrivals"

    run_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("parallel_runs.run_id", ondelete="CASCADE"),
        primary_key=True,
    )
    source: Mapped[str] = mapped_column(Text, primary_key=True)
    arrived_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    # What the arrival kept and set aside; outlives the ticket rows.
    counts: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class ParallelRunPull(Base):
    """The connected pull of a source's tickets was tried for a run (``0144``)."""

    __tablename__ = "parallel_run_pulls"

    run_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("parallel_runs.run_id", ondelete="CASCADE"),
        primary_key=True,
    )
    source: Mapped[str] = mapped_column(Text, primary_key=True)
    tried_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    # None when the last try succeeded. Never holds a credential.
    failure: Mapped[Optional[str]] = mapped_column(Text)
