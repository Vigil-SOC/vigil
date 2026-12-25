"""The sighting Vigil keeps in OpenCTI for each confirmed indicator (#7247).

Chains after ``0209_opencti_share_irreversible``.
"""

from core.upgrade.revision import run_sql

revision = "0210_opencti_sightings"
down_revision = "0209_opencti_share_irreversible"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
