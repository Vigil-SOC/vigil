"""VulnMCP's create_sighting is irreversible and its reads are reads (#7371).

Chains after ``0219_role_display``.
"""

from core.upgrade.revision import run_sql

revision = "0220_vulnmcp_tool_classes"
down_revision = "0219_role_display"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
