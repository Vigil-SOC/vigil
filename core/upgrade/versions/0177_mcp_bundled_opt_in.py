"""Bundled integration tool servers become opt-in (#6552).

security-detections and splunk-selfhosted no longer default on. This writes the
marker ``mcp.bundled_defaults_carryover``; the API's next start keeps on each of
the two with no saved switch that is already set up there, then deletes it
(core/integrations/mcp/carryover.py). The check needs the app's env and State
Directory, which this one-shot does not have. A fresh install writes the marker
too; with nothing set up yet it keeps nothing on. Chains after
``0176_defender_traffic_class``.
"""

from alembic import op
from sqlalchemy import text

revision = "0177_mcp_bundled_opt_in"
down_revision = "0176_defender_traffic_class"


def upgrade() -> None:
    op.get_bind().execute(
        text(
            "INSERT INTO system_config (key, value, description, config_type, updated_by)"
            " VALUES ('mcp.bundled_defaults_carryover', CAST(:v AS jsonb),"
            " 'Keep set-up bundled MCP servers on once (#6552)', 'mcp', 'system')"
            " ON CONFLICT (key) DO NOTHING"
        ),
        {"v": '{"pending": true}'},
    )


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
