"""A finding an emulated step explains carries that step (#6773).

Chains after ``0187_check_change_source``.
"""

from core.upgrade.revision import run_sql

revision = "0188_finding_emulation"
down_revision = "0187_check_change_source"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
