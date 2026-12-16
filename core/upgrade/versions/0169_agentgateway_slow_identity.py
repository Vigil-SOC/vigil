"""Effect class for the agentgateway server's slow (#6358).

Chains after ``0168_agent_route_step_downs``.
"""

from core.upgrade.revision import run_sql

revision = "0169_agentgateway_slow_identity"
down_revision = "0168_agent_route_step_downs"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
