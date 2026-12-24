"""A comment added to a closed case keeps the time of that close (#6965).

Chains after ``0199_cases_close_restrict``.
"""

from core.upgrade.revision import run_sql

revision = "0200_comment_after_close"
down_revision = "0199_cases_close_restrict"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
