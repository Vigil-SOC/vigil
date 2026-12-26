"""A role an admin marks as a wall display (#7119).

Chains after ``0218_shared_channel_hiding``.
"""

from core.upgrade.revision import run_sql

revision = "0219_role_display"
down_revision = "0218_shared_channel_hiding"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
