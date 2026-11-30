"""Parallel Run: the analysts' tickets and the arrival of each source's (#5467).

Chains after ``0141_parallel_runs``.
"""

from core.upgrade.revision import run_sql

revision = "0142_parallel_run_tickets"
down_revision = "0141_parallel_runs"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
