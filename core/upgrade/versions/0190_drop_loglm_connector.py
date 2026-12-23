"""Remove the retired LogLM connector's URL and the loglm.view key (#6898).

The ``loglm`` row and its ``enabled`` are kept: that switch is finding intake
(#6089). The report names each role that held ``loglm.view`` as true and whether
a connector URL was cleared. Literals only: this does not read
``core.auth.permissions``.

Chains after ``0189_atomic_list_tests_class``.
"""

from alembic import op
from sqlalchemy import text

from core.upgrade.revision import run_sql, stash_report

revision = "0190_drop_loglm_connector"
down_revision = "0189_atomic_list_tests_class"


def upgrade() -> None:
    conn = op.get_bind()
    # Collect the holders before the SQL removes the key.
    held = [row[0] for row in conn.execute(text("""
                SELECT name FROM public.roles
                WHERE permissions->>'loglm.view' = 'true'
                ORDER BY name
                """))]
    url_cleared = conn.execute(text("""
                SELECT count(*) FROM public.integration_configs
                WHERE integration_id = 'loglm' AND config ? 'connectorUrl'
                """)).scalar() > 0
    run_sql(__file__)
    stash_report(
        revision,
        {"removed_loglm_view_from": held, "connector_url_cleared": url_cleared},
    )


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
