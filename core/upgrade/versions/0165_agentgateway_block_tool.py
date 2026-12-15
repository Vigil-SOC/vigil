"""Effect class for the agentgateway server's tool block (#6228).

Chains after ``0164_case_external_links``.
"""

from core.upgrade.revision import run_sql

revision = "0165_agentgateway_block_tool"
down_revision = "0164_case_external_links"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
