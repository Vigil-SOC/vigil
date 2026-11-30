"""Read log: the Case and Parallel Run a held read was made under (#5466).

Chains after ``0141_parallel_runs``.
"""

from core.upgrade.revision import run_sql

revision = "0142_read_log_hold"
down_revision = "0141_parallel_runs"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
