"""Effect classes for the agentgateway block server's tools (#5814).

Chains after ``0150_outbound_tools_irreversible``.
"""

from core.upgrade.revision import run_sql

revision = "0151_agentgateway_classes"
down_revision = "0150_outbound_tools_irreversible"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
