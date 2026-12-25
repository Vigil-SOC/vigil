"""A drawn close keeps its answer, and the upgrade's time is stored once (#7057).

Chains after ``0213_audit_trail_case_index``.
"""

from core.upgrade.revision import run_sql

revision = "0214_closure_draw_answer"
down_revision = "0213_audit_trail_case_index"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
