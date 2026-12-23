"""A chat answer the provider cut off keeps why (#6815).

Chains after ``0188_finding_emulation``.
"""

from core.upgrade.revision import run_sql

revision = "0189_chat_message_stop_cause"
down_revision = "0188_finding_emulation"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
