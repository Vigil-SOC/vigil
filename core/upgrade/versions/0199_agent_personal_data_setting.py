"""A one-row view the agent reads the personal-data masking setting through (#7002).

Chains after ``0198_ioc_mark_maker``.
"""

from core.upgrade.revision import run_sql

revision = "0199_agent_personal_data_setting"
down_revision = "0198_ioc_mark_maker"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
