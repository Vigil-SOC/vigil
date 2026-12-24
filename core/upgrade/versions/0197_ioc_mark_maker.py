"""Record who made a false-positive mark and how, and flag marked Cases for memory (#6890).

Chains after ``0196_entities_clear``.
"""

from core.upgrade.revision import run_sql

revision = "0197_ioc_mark_maker"
down_revision = "0196_entities_clear"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
