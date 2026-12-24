"""The agent layer reads the personal-data masking setting through a view (#7002).

Chains after ``0199_cases_close_restrict``.
"""

from core.upgrade.revision import run_sql

revision = "0200_agent_personal_data_masking"
down_revision = "0199_cases_close_restrict"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
