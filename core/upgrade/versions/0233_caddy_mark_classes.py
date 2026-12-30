"""Effect classes for the Caddy mark_ip tools (#7727).

Chains after ``0232_coraza_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0233_caddy_mark_classes"
down_revision = "0232_coraza_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
