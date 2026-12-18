"""Daily site traffic totals between declared ends, and each day's read (#6516).

Chains after ``0174_workflow_run_ending``.
"""

from core.upgrade.revision import run_sql

revision = "0175_site_traffic"
down_revision = "0174_workflow_run_ending"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
