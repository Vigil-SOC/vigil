"""A closure's conclusion has its own time, apart from when the case closed (#7079).

Chains after ``0213_audit_trail_case_index``.
"""

from core.upgrade.revision import run_sql

revision = "0214_closure_concluded_at"
down_revision = "0213_audit_trail_case_index"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
