"""The setup guide agent's principal (#7213).

Chains after ``0210_opencti_sightings``.
"""

from core.upgrade.revision import run_sql

revision = "0211_setup_guide_principal"
down_revision = "0210_opencti_sightings"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
