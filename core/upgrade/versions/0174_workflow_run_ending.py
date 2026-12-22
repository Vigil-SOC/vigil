"""How a run ended, on the run row (#6503).

Chains after ``0173_approval_status_accepted``.
"""

from core.upgrade.revision import run_sql

revision = "0174_workflow_run_ending"
down_revision = "0173_approval_status_accepted"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
