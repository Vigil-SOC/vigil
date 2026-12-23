"""The supervisory record: predictions, apply context and measured results, and
the held_back state (#6936).

Chains after ``0192_saved_views``.
"""

from core.upgrade.revision import run_sql

revision = "0193_supervisory_record"
down_revision = "0192_saved_views"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
