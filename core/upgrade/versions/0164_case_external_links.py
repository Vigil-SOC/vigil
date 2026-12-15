"""Where a case is outside Vigil (#6223): one row per Jira issue (and, later,
Slack thread) a case has, a ``source`` on comments that came from there, and
``jira`` as a person's close channel.

Chains after ``0163_finding_rescue``.
"""

from core.upgrade.revision import run_sql

revision = "0164_case_external_links"
down_revision = "0163_finding_rescue"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
