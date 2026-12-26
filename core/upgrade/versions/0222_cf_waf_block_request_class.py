"""Effect classes for Cloudflare's WAF custom rule block and its removal (#7385).

Chains after ``0221_caldera_list_class``.
"""

from core.upgrade.revision import run_sql

revision = "0222_cf_waf_block_request_class"
down_revision = "0221_caldera_list_class"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
