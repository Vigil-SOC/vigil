"""Effect classes for the Palo Alto mark carrier's tools (#7597).

Chains after ``0226_tetragon_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0227_pan_mark_ip_classes"
down_revision = "0226_tetragon_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
