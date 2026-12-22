"""Intake check: each settled hour's upstream alert IDs against stored findings (#6748).

Chains after ``0182_gcp_scc_tool_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0183_intake_checks"
down_revision = "0182_gcp_scc_tool_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
