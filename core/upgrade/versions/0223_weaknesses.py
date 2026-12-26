"""Weaknesses a weakness_test tool proved, with their state history (#7381).

Chains after ``0222_cf_waf_block_request_class``.
"""

from core.upgrade.revision import run_sql

revision = "0223_weaknesses"
down_revision = "0222_cf_waf_block_request_class"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
