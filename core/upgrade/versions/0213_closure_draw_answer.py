"""A drawn close keeps its answer, and the upgrade's time is stored once (#7057).

Chains after ``0212_closer_kind``.
"""

from core.upgrade.revision import run_sql

revision = "0213_closure_draw_answer"
down_revision = "0212_closer_kind"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
