"""A chat answer the provider cut off keeps why (#6815).

Chains after ``0189_atomic_list_tests_class``.
"""

from core.upgrade.revision import run_sql

revision = "0190_chat_message_stop_cause"
down_revision = "0189_atomic_list_tests_class"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
