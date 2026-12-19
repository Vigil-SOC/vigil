"""Cached RSS/Atom feed entries (#6553); revision 0178_rss_entries.

Written by ``services/api/rss_facts.py``, read by the ``list_rss_entries`` tool.
A cache, not an archive: at most 500 rows per feed, for 90 days from first seen.
Removing the feed's integration row removes its entries. Naive UTC (core/time.py).
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from core.storage.models.base import Base


class RssEntry(Base):
    """One entry of one feed: publisher text, plain and length-limited."""

    __tablename__ = "rss_entries"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    feed_id: Mapped[str] = mapped_column(
        String(100),
        ForeignKey("integration_configs.integration_id", ondelete="CASCADE"),
        nullable=False,
    )
    entry_key: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    link: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        UniqueConstraint("feed_id", "entry_key", name="uq_rss_entries_feed_key"),
        Index("ix_rss_entries_seen", "first_seen_at", "id"),
        Index("ix_rss_entries_feed_seen", "feed_id", "first_seen_at", "id"),
    )
