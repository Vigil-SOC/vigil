"""Entity Links: two Entity Keys a source states name one subject (#6581, epic #6573).

One row per (unordered key pair, source), written and read only by
``core/memory/entity_links.py``. Chains after ``0178_rss_entries``.
"""

from core.upgrade.revision import run_sql

revision = "0179_entity_links"
down_revision = "0178_rss_entries"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
