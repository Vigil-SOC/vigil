"""Use case check trigger (#6050).

``use_case_check`` is a person's run of every shipped scenario on the
install's investigation model. ``report_runs.reason`` and ``progressed_at``
let a check that did not complete be shown and a stale one be passed over.
"""

from core.upgrade.revision import run_sql

revision = "0160_use_case_check_trigger"
down_revision = "0159_custom_agent_versions"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
