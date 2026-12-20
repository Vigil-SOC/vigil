"""Two Entity Keys a source states name one subject (#6581)."""

from datetime import datetime
from typing import Optional

from sqlalchemy import BigInteger, DateTime, Index, String, text
from sqlalchemy.orm import Mapped, mapped_column

from core.storage.models.base import Base


class EntityLink(Base):
    """One row per (key pair, source), ``key_a`` sorting first; revision
    0179_entity_links. Written and read by ``core/memory/entity_links.py``.
    Naive UTC (core/time.py)."""

    __tablename__ = "entity_links"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    key_a: Mapped[str] = mapped_column(String(512), nullable=False)
    key_b: Mapped[str] = mapped_column(String(512), nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    stated_by_key: Mapped[str] = mapped_column(String(512), nullable=False)
    first_stated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_stated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    __table_args__ = (
        Index("uq_entity_links_pair_source", "key_a", "key_b", "source", unique=True),
        Index("idx_entity_links_key_b", "key_b"),
        Index(
            "idx_entity_links_stated",
            "source",
            "stated_by_key",
            postgresql_where=text("ended_at IS NULL"),
        ),
    )
