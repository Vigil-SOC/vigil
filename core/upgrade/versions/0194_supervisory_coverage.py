"""The supervisory coverage record: what each check counted under the model in
force (#6956).

Chains after ``0193_supervisory_record``.
"""

from core.upgrade.revision import run_sql

revision = "0194_supervisory_coverage"
down_revision = "0193_supervisory_record"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
