"""Entra's account lookup for disable_user is a read, as aad_get_user is.

Chains after ``0179_entity_links``.
"""

from core.upgrade.revision import run_sql

revision = "0180_aad_account_read"
down_revision = "0179_entity_links"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
