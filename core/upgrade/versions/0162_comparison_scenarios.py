"""Model comparison scenarios (#6071): each candidate's use case scenario
results, and why its scenario part did not run, on its own row.

Chains after ``0161_model_comparison``.
"""

from core.upgrade.revision import run_sql

revision = "0162_comparison_scenarios"
down_revision = "0161_model_comparison"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
