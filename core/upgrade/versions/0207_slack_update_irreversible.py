"""``slack_update_message`` is classed irreversible, as ``slack_send_alert`` is.

The new Slack tool (#7103) edits a posted message with model-chosen text, which
cannot be taken back. Seeded like ``0150_outbound_tools_irreversible``: the base
row ``slack_slack_update_message``, and a copy for each Slack instance that has
its own ``<instance>_slack_send_alert`` row. A row already there, whoever set
it, is left. Each insert has its trail entry. Chains after ``0206_containment_review``.
"""

from alembic import op
from sqlalchemy import text

revision = "0207_slack_update_irreversible"
down_revision = "0206_containment_review"

SEND = "_slack_send_alert"
UPDATE = "_slack_update_message"


def seed(conn) -> list[str]:
    from core.audit import trail

    if (
        conn.execute(text("SELECT to_regclass('public.tool_effect_classes')")).scalar()
        is None
    ):
        return []
    ready = trail.in_use(conn)
    rows = conn.execute(text("SELECT tool_name FROM public.tool_effect_classes"))
    names = {"slack" + UPDATE} | {
        n[: -len(SEND)] + UPDATE for n in rows.scalars() if n.endswith(SEND)
    }
    added = []
    for name in sorted(names):
        inserted = conn.execute(
            text("""
                INSERT INTO public.tool_effect_classes
                    (tool_name, effect_class, classified_by)
                VALUES (:n, 'irreversible', 'system')
                ON CONFLICT (tool_name) DO NOTHING
                """),
            {"n": name},
        ).rowcount
        if not inserted:
            continue
        if ready:
            trail.append(
                conn,
                {
                    trail.ACTION: "autonomy.tool_classified",
                    trail.ACTOR: trail.SYSTEM,
                    "tool": name,
                    "class_before": "unclassified",
                    "class_after": "irreversible",
                },
                gated=False,
            )
        added.append(name)
    return added


def upgrade() -> None:
    seed(op.get_bind())


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
