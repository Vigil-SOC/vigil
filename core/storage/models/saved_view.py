"""A list on Cases or Triage saved under a name, private or shared with a team (#6865)."""

from datetime import datetime
from typing import Optional

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from core.storage.models.base import Base
from core.time import utcnow


class SavedView(Base):
    """``query`` is the screen's URL query string, stored as given; the screen
    parses it. No ``team_id`` means private to its owner. A view grants nothing:
    the screen's own gates still apply."""

    __tablename__ = "saved_views"

    view_id: Mapped[str] = mapped_column(String(50), primary_key=True)
    screen: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    query: Mapped[str] = mapped_column(Text, nullable=False)
    principal_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey("principals.principal_id", ondelete="RESTRICT"),
        nullable=False,
    )
    team_id: Mapped[Optional[str]] = mapped_column(
        String(50), ForeignKey("teams.team_id", ondelete="RESTRICT"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )

    __table_args__ = (
        CheckConstraint(
            "screen IN ('cases', 'triage')", name="saved_views_screen_check"
        ),
        Index("idx_saved_views_owner", "principal_id", "screen"),
        Index("idx_saved_views_team", "team_id", "screen"),
    )
