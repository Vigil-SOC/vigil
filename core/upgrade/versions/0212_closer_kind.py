"""A close names its closer's kind: a run id on the row, and a channel per door (#7056).

Chains after ``0211_setup_guide_principal``.
"""

from core.upgrade.revision import run_sql

revision = "0212_closer_kind"
down_revision = "0211_setup_guide_principal"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
