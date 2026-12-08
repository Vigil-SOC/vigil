"""An index on the ledger's spend events by time, for the spend read (#5905).

Chains after ``0155_llm_call_record``.
"""

from core.upgrade.revision import run_sql

revision = "0156_spend_ts_index"
down_revision = "0155_llm_call_record"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
