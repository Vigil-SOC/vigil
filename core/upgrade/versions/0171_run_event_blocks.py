"""What Defender's event data recorded as blocked for a run's WMI steps (#6452).

Chains after ``0170_run_parent_ended``.
"""

from core.upgrade.revision import run_sql

revision = "0171_run_event_blocks"
down_revision = "0170_run_parent_ended"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
