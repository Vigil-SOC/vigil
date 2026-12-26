"""Index an agent's challenge on the audit trail, for the disagreements list (#7140).

Chains after ``0223_weaknesses``.
"""

from core.upgrade.revision import run_sql

revision = "0224_audit_trail_challenge_index"
down_revision = "0223_weaknesses"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
