"""Effect classes for the Coraza carrier's tools (#7681).

Chains after ``0229_mde_capture_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0230_coraza_classes"
down_revision = "0229_mde_capture_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
