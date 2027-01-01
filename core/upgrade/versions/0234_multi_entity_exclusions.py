"""Support multi-entity exclusions, optional end dates, and indexed
findings.entity_keys (#7772, epic #7771).

Chains after ``0233_caddy_mark_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0234_multi_entity_exclusions"
down_revision = "0233_caddy_mark_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
