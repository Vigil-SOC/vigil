"""The per-host store of KEV entries, per source (#5915)."""

from core.upgrade.revision import run_sql

revision = "0158_kev_host_entries"
down_revision = "0157_erase_append_only_actors"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
