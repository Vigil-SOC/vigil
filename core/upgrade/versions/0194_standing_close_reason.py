"""The reason of the close that stands, kept on the closure row (#6870).

Chains after ``0193_supervisory_record``.
"""

from core.upgrade.revision import run_sql

revision = "0194_standing_close_reason"
down_revision = "0193_supervisory_record"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
