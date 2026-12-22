"""Whole events kept from the SIEM that proved an overlay copy at save (#6769).

Chains after ``0185_aws_mcp_tool_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0186_detection_rule_proof_events"
down_revision = "0185_aws_mcp_tool_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
