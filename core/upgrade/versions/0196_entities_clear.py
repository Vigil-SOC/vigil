"""Grant entities.clear to every role, built-in and custom (#6993).

A role without it is a hidden-identity role. Every role held real values before
the permission existed, so after this no one's access changes. Service accounts
hold a role like anyone else, and are covered by the same grant.

Chains after ``0195_standing_close_reason``.
"""

from core.upgrade.revision import run_sql

revision = "0196_entities_clear"
down_revision = "0195_standing_close_reason"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
