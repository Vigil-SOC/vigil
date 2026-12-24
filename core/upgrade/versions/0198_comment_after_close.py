"""A comment added to a closed case keeps the time of that close (#6965).

Chains after ``0197_indicator_confirmations``.
"""

from core.upgrade.revision import run_sql

revision = "0198_comment_after_close"
down_revision = "0197_indicator_confirmations"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
