"""Index a late run's note on the audit trail, for the disagreements list (#7074).

Chains after ``0213_audit_trail_case_index``.
"""

from core.upgrade.revision import run_sql

revision = "0214_audit_trail_late_run_index"
down_revision = "0213_audit_trail_case_index"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
