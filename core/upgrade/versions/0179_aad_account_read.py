"""Entra's account lookup for disable_user is a read, as aad_get_user is.

Chains after ``0178_rss_entries``.
"""

from core.upgrade.revision import run_sql

revision = "0179_aad_account_read"
down_revision = "0178_rss_entries"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
