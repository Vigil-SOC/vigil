"""The AWS MCP server's knowledge tools are reads; its AWS API tools stay gated.

Chains after ``0184_case_handoff``.
"""

from core.upgrade.revision import run_sql

revision = "0185_aws_mcp_tool_classes"
down_revision = "0184_case_handoff"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
