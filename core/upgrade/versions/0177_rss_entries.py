"""Cached RSS/Atom feed entries (#6553).

Chains after ``0176_defender_traffic_class``.
"""

from core.upgrade.revision import run_sql

revision = "0177_rss_entries"
down_revision = "0176_defender_traffic_class"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
