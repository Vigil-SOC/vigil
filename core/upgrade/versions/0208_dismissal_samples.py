"""A record of the dismissals an agent made, drawn one in 20 for a person to check (#7061).

Chains after ``0207_slack_update_irreversible``.
"""

from core.upgrade.revision import run_sql

revision = "0208_dismissal_samples"
down_revision = "0207_slack_update_irreversible"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
