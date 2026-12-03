"""Entra's service-principal lookup is a read, as aad_get_user is.

Chains after ``0145_oauth_client_documents``.
"""

from core.upgrade.revision import run_sql

revision = "0146_aad_service_principal_read"
down_revision = "0145_oauth_client_documents"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
