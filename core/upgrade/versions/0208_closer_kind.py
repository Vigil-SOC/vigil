"""A close names its closer's kind: a run id on the row, and a channel per door (#7056).

Chains after ``0207_slack_update_irreversible``.
"""

from core.upgrade.revision import run_sql

revision = "0208_closer_kind"
down_revision = "0207_slack_update_irreversible"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
