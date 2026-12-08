"""Let erasure rewrite the username on the append-only detection records.

``detection_proposal_events``, ``detection_rule_stages`` and
``detection_rule_exceptions.created_by`` stay insert-only for ``vigil_app``.
``erase_append_only_actors`` is the one rewrite: a username to its
``erased-<principal_id>`` form, for the account being erased (#5910).
"""

from core.upgrade.revision import run_sql

revision = "0157_erase_append_only_actors"
down_revision = "0156_spend_ts_index"


def upgrade() -> None:
    run_sql(__file__)


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
