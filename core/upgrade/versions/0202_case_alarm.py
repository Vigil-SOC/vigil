"""A confirmed attack's alarm on its case (#7019).

Chains after ``0201_agent_personal_data_masking``.
"""

from core.upgrade.revision import run_sql

revision = "0202_case_alarm"
down_revision = "0201_agent_personal_data_masking"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
