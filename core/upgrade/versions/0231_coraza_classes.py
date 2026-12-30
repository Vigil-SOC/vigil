"""Effect classes for the Coraza carrier's tools (#7681).

Chains after ``0230_agent_guarded_reader``.
"""

from core.upgrade.revision import run_sql

revision = "0231_coraza_classes"
down_revision = "0230_agent_guarded_reader"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
