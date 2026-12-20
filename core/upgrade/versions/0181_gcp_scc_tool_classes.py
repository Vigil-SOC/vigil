"""Google SCC's mute tool is reversible and its searches and reads are reads.

Chains after ``0180_aad_account_read``.
"""

from core.upgrade.revision import run_sql

revision = "0181_gcp_scc_tool_classes"
down_revision = "0180_aad_account_read"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
