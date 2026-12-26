"""A role an admin marks as a wall display (#7119).

Chains after ``0217_audit_trail_refused_index``.
"""

from core.upgrade.revision import run_sql

revision = "0218_role_display"
down_revision = "0217_audit_trail_refused_index"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
