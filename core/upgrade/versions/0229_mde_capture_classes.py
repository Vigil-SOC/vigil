"""Effect classes for Defender's capture tools (#7657).

Chains after ``0228_case_link_removed``.
"""

from core.upgrade.revision import run_sql

revision = "0229_mde_capture_classes"
down_revision = "0228_case_link_removed"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
