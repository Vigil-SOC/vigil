"""Model comparison (#6058): one investigation replay row per candidate per
comparison, every row kept.

Chains after ``0160_use_case_check_trigger``.
"""

from core.upgrade.revision import run_sql

revision = "0161_model_comparison"
down_revision = "0160_use_case_check_trigger"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
