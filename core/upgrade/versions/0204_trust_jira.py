"""A Jira close's own Trust word in episodic memory (#6941).

Chains after ``0203_case_challenge``.
"""

from core.upgrade.revision import run_sql

revision = "0204_trust_jira"
down_revision = "0203_case_challenge"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
