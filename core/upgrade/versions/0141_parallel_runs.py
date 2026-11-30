"""Parallel Run: its record, with its start, end and freeze (#5465).

Chains after ``0140_proof_report_triggers``.
"""

from core.upgrade.revision import run_sql

revision = "0141_parallel_runs"
down_revision = "0140_proof_report_triggers"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
