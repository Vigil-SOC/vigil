"""Engagements and their imported steps, each step's verdict stored (#5396).

Chains after ``0137_emulator_bindings``.
"""

from core.upgrade.revision import run_sql

revision = "0138_engagements"
down_revision = "0137_emulator_bindings"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
