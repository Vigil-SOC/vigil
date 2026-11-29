"""Index a Finding's stored end, so a window read finds a span that began before
it (#5372).

Chains after ``0137_emulator_bindings``.
"""

from core.upgrade.revision import run_sql

revision = "0138_finding_event_end"
down_revision = "0137_emulator_bindings"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
