"""Delete the notices the daemon addressed to the user id 'admin' (#5846).

No account has that id, so nobody ever saw those rows. The daemon now
addresses these notices to the people they are for. Every other notice stays.
The report counts the rows deleted; running it again deletes none.
"""

from alembic import op
from sqlalchemy import text

from core.upgrade.revision import stash_report

revision = "0154_admin_notices"
down_revision = "0153_drop_unseen_comment_notices"


def upgrade() -> None:
    gone = op.get_bind().execute(
        text("DELETE FROM public.case_notifications WHERE user_id = 'admin'")
    )
    stash_report(revision, {"admin_notices_deleted": gone.rowcount})


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
