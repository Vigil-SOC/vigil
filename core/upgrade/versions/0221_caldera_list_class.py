"""Caldera's ability list is a read: it lists abilities and runs nothing (#7379).

Chains after ``0220_vulnmcp_tool_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0221_caldera_list_class"
down_revision = "0220_vulnmcp_tool_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
