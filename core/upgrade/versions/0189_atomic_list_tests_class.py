"""Atomic Red Team's test list is a read: it reads the operator's atomics folder
and runs nothing (#6787).

Chains after ``0188_finding_emulation``.
"""

from core.upgrade.revision import run_sql

revision = "0189_atomic_list_tests_class"
down_revision = "0188_finding_emulation"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
