"""An engagement step may name the Entity Key it targets (``subject``).

Chains after ``0147_federation_default_on``.
"""

from core.upgrade.revision import run_sql

revision = "0148_engagement_step_subject"
down_revision = "0147_federation_default_on"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
