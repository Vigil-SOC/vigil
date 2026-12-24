"""A confirmed attack's alarm on its case (#7019).

Chains after ``0200_comment_after_close``.
"""

from core.upgrade.revision import run_sql

revision = "0201_case_alarm"
down_revision = "0200_comment_after_close"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
