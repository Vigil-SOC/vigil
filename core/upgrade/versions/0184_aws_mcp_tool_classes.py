"""The AWS MCP server's knowledge tools are reads; its AWS API tools stay gated.

Chains after ``0183_intake_checks``.
"""

from core.upgrade.revision import run_sql

revision = "0184_aws_mcp_tool_classes"
down_revision = "0183_intake_checks"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
