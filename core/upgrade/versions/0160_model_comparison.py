"""Model comparison (#6058): one investigation replay row per candidate per
comparison, every row kept.

Chains after ``0159_custom_agent_versions``.
"""

from core.upgrade.revision import run_sql

revision = "0160_model_comparison"
down_revision = "0159_custom_agent_versions"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
