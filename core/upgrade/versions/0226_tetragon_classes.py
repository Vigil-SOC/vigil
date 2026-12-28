"""Effect classes for the Tetragon carrier's tools (#7555).

Chains after ``0225_sla_response_recorded``.
"""

from core.upgrade.revision import run_sql

revision = "0226_tetragon_classes"
down_revision = "0225_sla_response_recorded"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
