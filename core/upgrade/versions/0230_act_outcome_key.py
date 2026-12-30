"""A weakness retest's result moves to ``parameters.outcome`` (#7677).

Chains after ``0229_mde_capture_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0230_act_outcome_key"
down_revision = "0229_mde_capture_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
