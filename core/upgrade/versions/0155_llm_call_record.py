"""The record of each model call outside an agent run (#5903).

Chains after ``0154_admin_notices``.
"""

from core.upgrade.revision import run_sql

revision = "0155_llm_call_record"
down_revision = "0154_admin_notices"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
