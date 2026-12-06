"""Remove comment-mention and new-comment notices nothing ever listed (#5842).

Chains after ``0151_agentgateway_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0152_drop_unseen_comment_notices"
down_revision = "0151_agentgateway_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
