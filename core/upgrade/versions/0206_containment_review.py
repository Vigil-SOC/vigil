"""Containment with no end time gets a first review date (#7015).

Chains after ``0205_user_slack_id``.
"""

from core.upgrade.revision import run_sql

revision = "0206_containment_review"
down_revision = "0205_user_slack_id"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
