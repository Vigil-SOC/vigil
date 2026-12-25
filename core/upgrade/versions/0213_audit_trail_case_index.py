"""Index the audit trail by case, so a list across cases reads it without a scan (#7060).

Chains after ``0212_closer_kind``.
"""

from core.upgrade.revision import run_sql

revision = "0213_audit_trail_case_index"
down_revision = "0212_closer_kind"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
