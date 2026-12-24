"""Record who made a false-positive mark and how, and flag marked Cases for memory (#6890).

Chains after ``0197_indicator_confirmations``.
"""

from core.upgrade.revision import run_sql

revision = "0198_ioc_mark_maker"
down_revision = "0197_indicator_confirmations"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
