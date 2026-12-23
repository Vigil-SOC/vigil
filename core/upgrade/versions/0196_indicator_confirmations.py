"""Feed indicators a person or agent confirmed were seen on a case (#6969).

Chains after ``0195_standing_close_reason``.
"""

from core.upgrade.revision import run_sql

revision = "0196_indicator_confirmations"
down_revision = "0195_standing_close_reason"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
