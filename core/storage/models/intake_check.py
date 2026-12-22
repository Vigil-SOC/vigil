"""Intake check (#6748): one row per federation source and settled UTC hour.

Written by ``core/federation/intake_check.py``; revision 0183_intake_checks.
Naive UTC (core/time.py). Counts are null when the hour could not be checked.
"""

from datetime import datetime
from typing import List, Optional

from sqlalchemy import DateTime, Integer, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from core.storage.models.base import Base


class IntakeCheck(Base):
    """Upstream alert IDs of one hour against the findings stored for them."""

    __tablename__ = "intake_checks"

    source_id: Mapped[str] = mapped_column(Text, primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime, primary_key=True)
    state: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=text("now()")
    )
    # The source's severity floor the hour was judged under.
    min_severity: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    upstream: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    stored: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    filtered: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    recovered: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    missed: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    # At most 100 IDs each; the counts above stay exact.
    missed_ids: Mapped[Optional[List[str]]] = mapped_column(JSONB, nullable=True)
    recovered_ids: Mapped[Optional[List[str]]] = mapped_column(JSONB, nullable=True)
