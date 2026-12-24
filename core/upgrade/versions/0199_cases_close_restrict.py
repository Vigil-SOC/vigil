"""Grant cases.close and cases.restrict to every role holding cases.write (#6996).

Both were part of cases.write until now, so after this no one's access changes.

Chains after ``0198_ioc_mark_maker``.
"""

from core.upgrade.revision import run_sql

revision = "0199_cases_close_restrict"
down_revision = "0198_ioc_mark_maker"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
