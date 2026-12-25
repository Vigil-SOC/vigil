"""The setup guide agent's principal (#7213).

Chains after ``0209_opencti_share_irreversible``.
"""

from core.upgrade.revision import run_sql

revision = "0210_setup_guide_principal"
down_revision = "0209_opencti_share_irreversible"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
