"""A Slack member ID bound to an account (#7102).

Chains after ``0204_trust_jira``.
"""

from core.upgrade.revision import run_sql

revision = "0205_user_slack_id"
down_revision = "0204_trust_jira"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
