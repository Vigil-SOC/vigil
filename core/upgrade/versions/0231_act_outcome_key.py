"""A weakness retest's result moves to ``parameters.outcome`` (#7677).

Chains after ``0230_agent_guarded_reader``.
"""

from core.upgrade.revision import run_sql

revision = "0231_act_outcome_key"
down_revision = "0230_agent_guarded_reader"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
