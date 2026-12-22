"""A case's handoff waiting on its new owner's acknowledgment (#6750).

Chains after ``0183_intake_checks``.
"""

from core.upgrade.revision import run_sql

revision = "0184_case_handoff"
down_revision = "0183_intake_checks"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
