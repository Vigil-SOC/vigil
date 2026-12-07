"""Remove comment-mention and new-comment notices nothing ever listed (#5842).

Chains after ``0152_internetdata_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0153_drop_unseen_comment_notices"
down_revision = "0152_internetdata_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
