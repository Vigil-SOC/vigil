"""The install setting "Hide identities in shared channels" (#7122).

No row means on, so a fresh install writes nothing. An upgraded install, one that
already has users or cases, gets an explicit off row, so the upgrade changes nothing
for existing operators. An admin flips it either way. Chains after
``0217_audit_trail_refused_index``.
"""

from alembic import op
from sqlalchemy import text

revision = "0218_shared_channel_hiding"
down_revision = "0217_audit_trail_refused_index"


def upgrade() -> None:
    conn = op.get_bind()
    # A fresh install reaches this revision with its tables empty.
    upgraded = conn.execute(
        text("SELECT EXISTS (SELECT 1 FROM users) OR EXISTS (SELECT 1 FROM cases)")
    ).scalar()
    if not upgraded:
        return
    conn.execute(
        text(
            "INSERT INTO system_config (key, value, description, config_type, updated_by)"
            " VALUES ('hidden_identities.shared_channels', CAST(:v AS jsonb),"
            " 'Hide identities in what Vigil sends to shared channels (#7122)',"
            " 'hidden_identities', 'system')"
            " ON CONFLICT (key) DO NOTHING"
        ),
        {"v": '{"enabled": false}'},
    )


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
