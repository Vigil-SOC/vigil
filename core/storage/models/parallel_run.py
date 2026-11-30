"""A Parallel Run's record. The DDL is ``core/upgrade/versions/0141_parallel_runs.sql``."""

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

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
