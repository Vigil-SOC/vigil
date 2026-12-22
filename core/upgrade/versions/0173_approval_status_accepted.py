"""Two more approval statuses: accepted and not_taken (#6481).

Chains after ``0172_defender_address_class``.
"""

from core.upgrade.revision import run_sql

revision = "0173_approval_status_accepted"
down_revision = "0172_defender_address_class"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
