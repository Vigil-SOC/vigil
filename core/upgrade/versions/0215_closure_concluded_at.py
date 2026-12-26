"""A closure's conclusion has its own time, apart from when the case closed (#7079).

Chains after ``0214_closure_draw_answer``.
"""

from core.upgrade.revision import run_sql

revision = "0215_closure_concluded_at"
down_revision = "0214_closure_draw_answer"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
