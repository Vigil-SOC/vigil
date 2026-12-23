"""Feed indicators a person or agent confirmed were seen on a case (#6969).

Chains after ``0193_supervisory_record``.
"""

from core.upgrade.revision import run_sql

revision = "0194_indicator_confirmations"
down_revision = "0193_supervisory_record"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
