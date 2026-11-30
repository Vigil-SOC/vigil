"""Proof Report triggers and the run's edition (#5464).

``proof`` is an automatic run at Production Start + 7 or + 30 days, and
``proof_on_demand`` is a person's run. ``report_runs.edition`` names which.
"""

from core.upgrade.revision import run_sql

revision = "0140_proof_report_triggers"
down_revision = "0139_sign_in_length_cap"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
