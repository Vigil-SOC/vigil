"""Index a run's refused close on the audit trail, for the disagreements list (#7115).

Chains after ``0216_audit_trail_late_run_index``.
"""

from core.upgrade.revision import run_sql

revision = "0217_audit_trail_refused_index"
down_revision = "0216_audit_trail_late_run_index"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
