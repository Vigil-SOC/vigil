"""Slack's update tool is classed irreversible, as its send is (#7103).

``slack_update_message`` replaces a message's text in Slack, outside Vigil,
which cannot be taken back. Unclassed it would wait for a person; as a read it
would be offered to chat. Seeded as ``0150`` raised ``slack_send_alert``: the
base row (``slack_slack_update_message``) and a copy for each instance that
holds a copy of the send (``<instance>_slack_update_message``). A row already
there, a person's, stays as it is. Each row added has its trail entry. Chains
after ``0206_containment_review``.
"""

from alembic import op
from sqlalchemy import text

revision = "0207_slack_update_irreversible"
down_revision = "0206_containment_review"

BASE = "slack_slack_update_message"
SEND = "slack_send_alert"
TOOL = "slack_update_message"


def seed(conn) -> list[str]:
    from core.audit import trail

    if (
        conn.execute(text("SELECT to_regclass('public.tool_effect_classes')")).scalar()
        is None
    ):
        return []
    ready = trail.in_use(conn)
    sends = conn.execute(
        text(
            "SELECT tool_name FROM public.tool_effect_classes WHERE tool_name LIKE :p"
        ),
        {"p": f"%\\_{SEND}"},
    ).scalars()
    names = {BASE} | {n[: -len(SEND)] + TOOL for n in sends if n != f"slack_{SEND}"}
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
                    "class_before": None,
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
