"""Custom agent versions (#5936): the table, and version 1 for every agent.

Version 1 is the stored file, saved at the row's ``updated_at``. It is
attributed to the newest ``config.change`` trail entry for the agent only when
that entry's manifest is the stored file exactly; otherwise saver and source
stay empty. Runs of custom agents and tries recorded workflow_version 1 as a
default, so it is cleared. The report counts each step; a second run writes no
version and clears no run.
"""

from alembic import op
from sqlalchemy import text

from core.upgrade.revision import run_sql, stash_report

revision = "0159_custom_agent_versions"
down_revision = "0158_kev_host_entries"


def upgrade() -> None:
    conn = op.get_bind()
    run_sql(__file__)
    written = conn.execute(
        text(
            "INSERT INTO public.custom_agent_versions (agent_id, version, manifest, saved_at)"
            " SELECT id, 1, manifest, updated_at FROM public.custom_agents"
            " ON CONFLICT DO NOTHING"
        )
    ).rowcount
    attributed = 0
    if conn.execute(text("SELECT to_regclass('public.audit_trail')")).scalar():
        attributed = conn.execute(
            text(
                "UPDATE public.custom_agent_versions v"
                " SET saved_by = t.actor,"
                " saved_via = CASE WHEN t.via IN ('console', 'api', 'mcp') THEN t.via END"
                " FROM public.custom_agents a CROSS JOIN LATERAL ("
                " SELECT payload->>'actor' AS actor, payload->>'via' AS via,"
                " payload->'new_value'->>'manifest' AS manifest"
                " FROM public.audit_trail"
                " WHERE payload->>'action' = 'config.change'"
                " AND payload->>'config_type' = 'custom_agent'"
                " AND payload->>'config_key' = a.id"
                " ORDER BY seq DESC LIMIT 1) t"
                " WHERE v.agent_id = a.id AND v.version = 1 AND v.saved_by IS NULL"
                " AND t.manifest = a.manifest AND t.actor <> ''"
            )
        ).rowcount
    # The trigger would move updated_at, and version 1's saved_at must stay equal to it.
    conn.execute(
        text(
            "ALTER TABLE public.custom_agents"
            " DISABLE TRIGGER trigger_custom_agents_updated_at"
        )
    )
    numbered = conn.execute(
        text("UPDATE public.custom_agents SET version = 1 WHERE version IS NULL")
    ).rowcount
    conn.execute(
        text(
            "ALTER TABLE public.custom_agents"
            " ENABLE TRIGGER trigger_custom_agents_updated_at"
        )
    )
    cleared = conn.execute(
        text(
            "UPDATE public.workflow_runs SET workflow_version = NULL"
            " WHERE workflow_version IS NOT NULL"
            " AND (workflow_id LIKE 'agent-run-custom-%' OR workflow_id LIKE 'agent-try-%')"
        )
    ).rowcount
    stash_report(
        revision,
        {
            "versions_written": written,
            "versions_attributed": attributed,
            "agents_numbered": numbered,
            "run_versions_cleared": cleared,
        },
    )


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
