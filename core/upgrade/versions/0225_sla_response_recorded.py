"""An SLA says whether its response is recorded, apart from whether it is answered (#6893).

Chains after ``0224_audit_trail_challenge_index``.
"""

from core.upgrade.revision import run_sql

revision = "0225_sla_response_recorded"
down_revision = "0224_audit_trail_challenge_index"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
