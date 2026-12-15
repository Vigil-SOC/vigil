"""Whether a run's ending has been delivered (#6304).

Chains after ``0166_agent_events_one_terminal``.
"""

from core.upgrade.revision import run_sql

revision = "0167_run_delivery"
down_revision = "0166_agent_events_one_terminal"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
