"""A person's rescue of a finding (#6114): who said triage's verdict was wrong,
when, and why. The opposite of the noise mark, on the same row.

Chains after ``0162_comparison_scenarios``.
"""

from core.upgrade.revision import run_sql

revision = "0163_finding_rescue"
down_revision = "0162_comparison_scenarios"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
