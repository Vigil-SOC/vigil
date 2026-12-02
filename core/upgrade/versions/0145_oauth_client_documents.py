"""OAuth clients identified by a client ID metadata document (MCP 2026-07-28).

Widens the client id to hold an https URL and adds the fetched document and its
cache fields to ``oauth_clients``. Chains after ``0144_parallel_run_pulls``.
"""

from core.upgrade.revision import run_sql

revision = "0145_oauth_client_documents"
down_revision = "0144_parallel_run_pulls"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
