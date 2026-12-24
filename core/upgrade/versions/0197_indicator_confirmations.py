"""Feed indicators a person or agent confirmed were seen on a case (#6969).

Chains after ``0196_entities_clear``.
"""

from core.upgrade.revision import run_sql

revision = "0197_indicator_confirmations"
down_revision = "0196_entities_clear"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
