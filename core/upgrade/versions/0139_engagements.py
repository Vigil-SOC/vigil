"""Engagements and their imported steps, each step's verdict stored (#5396).

Chains after ``0138_finding_event_end``.
"""

from core.upgrade.revision import run_sql

revision = "0139_engagements"
down_revision = "0138_finding_event_end"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
