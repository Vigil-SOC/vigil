"""A Slack member ID bound to an account (#7102).

Chains after ``0203_case_challenge``.
"""

from core.upgrade.revision import run_sql

revision = "0204_user_slack_id"
down_revision = "0203_case_challenge"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
