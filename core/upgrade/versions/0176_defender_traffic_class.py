"""Effect class for Defender's traffic read (#6518).

Chains after ``0175_site_traffic``.
"""

from core.upgrade.revision import run_sql

revision = "0176_defender_traffic_class"
down_revision = "0175_site_traffic"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
