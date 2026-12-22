"""The data source and missing fields a Sees result named, on its change row (#6775).

Chains after ``0186_detection_rule_proof_events``.
"""

from core.upgrade.revision import run_sql

revision = "0187_check_change_source"
down_revision = "0186_detection_rule_proof_events"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
