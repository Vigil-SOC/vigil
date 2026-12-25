"""Index a late run's note on the audit trail, for the disagreements list (#7074).

Chains after ``0214_closure_draw_answer``.
"""

from core.upgrade.revision import run_sql

revision = "0215_audit_trail_late_run_index"
down_revision = "0214_closure_draw_answer"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
