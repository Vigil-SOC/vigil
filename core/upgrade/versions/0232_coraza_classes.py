"""Effect classes for the Coraza carrier's tools (#7681).

Chains after ``0231_act_outcome_key``.
"""

from core.upgrade.revision import run_sql

revision = "0232_coraza_classes"
down_revision = "0231_act_outcome_key"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
