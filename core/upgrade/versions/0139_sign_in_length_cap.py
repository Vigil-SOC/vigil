"""Record the sign-in length cap, and when that length is counted from (#5410).

A later raise of the length does not lengthen a sign-in that has a cap.
Rows from before this revision stay null and still lengthen on a raise.
``ends_at`` is unchanged: it is an end sooner than the policy's, and a
password sign-in never has one. The count starts at the provider sign-in
when that factor counted, and at the start otherwise. It is not
``confirmed_at``, which a later confirm moves.

Chains after ``0138_finding_event_end``.
"""

from core.upgrade.revision import run_sql

revision = "0139_sign_in_length_cap"
down_revision = "0138_finding_event_end"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
