"""Index a late run's note on the audit trail, for the disagreements list (#7074).

Chains after ``0215_closure_concluded_at``.
"""

from core.upgrade.revision import run_sql

revision = "0216_audit_trail_late_run_index"
down_revision = "0215_closure_concluded_at"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
