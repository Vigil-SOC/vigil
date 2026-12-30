"""The agent layer reads the guarded reader switch through a view (#7700).

Chains after ``0229_mde_capture_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0230_agent_guarded_reader"
down_revision = "0229_mde_capture_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
