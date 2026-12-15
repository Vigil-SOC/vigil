"""The request shapes a gateway route refused, as the agent learned them (#6333).

Chains after ``0167_run_delivery``.
"""

from core.upgrade.revision import run_sql

revision = "0168_agent_route_step_downs"
down_revision = "0167_run_delivery"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
