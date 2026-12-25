"""A closure's conclusion has its own time, apart from when the case closed (#7079).

Chains after ``0212_closer_kind``.
"""

from core.upgrade.revision import run_sql

revision = "0213_closure_concluded_at"
down_revision = "0212_closer_kind"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
