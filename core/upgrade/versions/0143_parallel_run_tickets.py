"""Parallel Run: the analysts' tickets and the arrival of each source's (#5467).

Chains after ``0142_read_log_hold``.
"""

from core.upgrade.revision import run_sql

revision = "0143_parallel_run_tickets"
down_revision = "0142_read_log_hold"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
