"""The one-in-20 check of an agent's dismissals (#7061).

The DDL is ``core/upgrade/versions/0208_dismissal_samples.sql``. One row per
finding, drawn when an agent dismissed it. Undo, rescue, a new mark and a case
reopen leave it alone; only a signed-in person's answer is written to it.
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from core.storage.models.base import Base
from core.time import utcnow


class DismissalSample(Base):
    """``kind``: ``triage`` said dismiss, or a ``run`` marked the finding noise.
    ``answer`` is ``real`` or ``noise``, null until a person answers. It is not a
    noise mark, so ``finding_precedent`` never reads it."""

    __tablename__ = "dismissal_samples"

    finding_id: Mapped[str] = mapped_column(
        String(50),
        ForeignKey("findings.finding_id", ondelete="CASCADE"),
        primary_key=True,
    )
    drawn_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    run_id: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    answer: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    answered_by: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    answered_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    __table_args__ = (
        CheckConstraint(
            "kind IN ('triage', 'run')", name="dismissal_samples_kind_check"
        ),
        CheckConstraint(
            "answer IS NULL OR answer IN ('real', 'noise')",
            name="dismissal_samples_answer_check",
        ),
        Index("idx_dismissal_samples_drawn_at", "drawn_at"),
    )
