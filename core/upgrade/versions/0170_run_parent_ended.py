"""A parent's ending ends its open child runs (#6410).

Chains after ``0169_agentgateway_slow_identity``.
"""

from core.upgrade.revision import run_sql

revision = "0170_run_parent_ended"
down_revision = "0169_agentgateway_slow_identity"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
