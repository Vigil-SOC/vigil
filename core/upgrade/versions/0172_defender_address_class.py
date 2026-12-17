"""Effect class for Defender's address read (#6474).

Chains after ``0171_run_event_blocks``.
"""

from core.upgrade.revision import run_sql

revision = "0172_defender_address_class"
down_revision = "0171_run_event_blocks"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
