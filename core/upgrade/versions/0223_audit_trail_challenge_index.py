"""Index an agent's challenge on the audit trail, for the disagreements list (#7140).

Chains after ``0222_cf_waf_block_request_class``.
"""

from core.upgrade.revision import run_sql

revision = "0223_audit_trail_challenge_index"
down_revision = "0222_cf_waf_block_request_class"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
