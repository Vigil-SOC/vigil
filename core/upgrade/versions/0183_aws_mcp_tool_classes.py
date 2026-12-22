"""The AWS MCP server's knowledge tools are reads; its AWS API tools stay gated.

Chains after ``0182_gcp_scc_tool_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0183_aws_mcp_tool_classes"
down_revision = "0182_gcp_scc_tool_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
