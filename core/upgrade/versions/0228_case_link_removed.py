"""A person's removal of a Case link, with its reason (#7594).

Chains after ``0227_pan_mark_ip_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0228_case_link_removed"
down_revision = "0227_pan_mark_ip_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
