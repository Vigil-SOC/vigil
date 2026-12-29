"""A person's removal of a Case link, with its reason (#7594).

Chains after ``0226_tetragon_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0227_case_link_removed"
down_revision = "0226_tetragon_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
