"""Saved views on Cases and Triage, private or shared with a team (#6865).

Chains after ``0191_drop_loglm_connector``.
"""

from core.upgrade.revision import run_sql

revision = "0192_saved_views"
down_revision = "0191_drop_loglm_connector"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
