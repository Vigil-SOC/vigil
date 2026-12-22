"""A finding an emulated step explains carries that step (#6773).

Chains after ``0185_aws_mcp_tool_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0186_finding_emulation"
down_revision = "0185_aws_mcp_tool_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
