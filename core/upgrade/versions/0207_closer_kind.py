"""A close names its closer's kind: a run id on the row, and a channel per door (#7056).

Chains after ``0206_containment_review``.
"""

from core.upgrade.revision import run_sql

revision = "0207_closer_kind"
down_revision = "0206_containment_review"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
