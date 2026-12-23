"""The reason of the close that stands, kept on the closure row (#6870).

Chains after ``0194_supervisory_coverage``.
"""

from core.upgrade.revision import run_sql

revision = "0195_standing_close_reason"
down_revision = "0194_supervisory_coverage"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
