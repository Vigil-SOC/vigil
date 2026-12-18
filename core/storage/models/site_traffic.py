"""Daily site traffic totals and each day's read (#6516); revision 0175_site_traffic.

Totals between declared ends only: no address, machine name or record from the
traffic. Written by ``core/site_traffic.py``. Naive UTC (core/time.py).
"""

from datetime import date, datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Index,
    Integer,
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from core.storage.models.base import Base


class SiteTrafficTotal(Base):
    """One day's connections from one declared end to another, at one port and outcome."""

    __tablename__ = "site_traffic_totals"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    day: Mapped[date] = mapped_column(Date, nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    from_end: Mapped[str] = mapped_column(Text, nullable=False)
    to_end: Mapped[str] = mapped_column(Text, nullable=False)
    # Null on the "other" row (folded > 0) and where no port was read.
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    folded: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    outcome: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    direction_known: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    connections: Mapped[int] = mapped_column(BigInteger, nullable=False)
    from_machines: Mapped[int] = mapped_column(Integer, nullable=False)
    to_machines: Mapped[int] = mapped_column(Integer, nullable=False)
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    from_fingerprint: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    to_fingerprint: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    __table_args__ = (Index("ix_site_traffic_totals_day", "day", "source"),)


class SiteTrafficRead(Base):
    """Whether a day was read from a source: read, first pass only, or not read."""

    __tablename__ = "site_traffic_reads"

    day: Mapped[date] = mapped_column(Date, primary_key=True)
    source: Mapped[str] = mapped_column(Text, primary_key=True)
    state: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    read_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=text("now()")
    )
