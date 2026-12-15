"""One terminal per run in the record (#6303).

Chains after ``0165_agentgateway_block_tool``.
"""

from core.upgrade.revision import run_sql

revision = "0166_agent_events_one_terminal"
down_revision = "0165_agentgateway_block_tool"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
