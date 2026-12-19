"""Cached RSS/Atom feed entries (#6553).

Chains after ``0177_mcp_bundled_opt_in``.
"""

from core.upgrade.revision import run_sql

revision = "0178_rss_entries"
down_revision = "0177_mcp_bundled_opt_in"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
