"""Effect classes for the InternetData server's tools.

Chains after ``0151_agentgateway_classes``.
"""

from core.upgrade.revision import run_sql

revision = "0152_internetdata_classes"
down_revision = "0151_agentgateway_classes"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
