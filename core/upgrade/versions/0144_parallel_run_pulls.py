"""Parallel Run: the connected pull's attempts and the close-time-unknown flag (#5468).

Chains after ``0143_parallel_run_tickets``.
"""

from core.upgrade.revision import run_sql

revision = "0144_parallel_run_pulls"
down_revision = "0143_parallel_run_tickets"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
