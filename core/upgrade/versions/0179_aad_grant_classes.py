"""Effect class for the Entra revoke and restore grant tools (#6585).

Chains after ``0178_rss_entries``.
"""

from core.upgrade.revision import run_sql

revision = "0179_aad_grant_classes"
down_revision = "0178_rss_entries"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
