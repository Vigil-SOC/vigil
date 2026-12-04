"""Slack and Teams send, and CAPE submit, are classed irreversible.

``0017_tool_effect_classes`` seeded these four as ``read_unverified``: the
retired verb heuristic had no "send" or "submit". A read is offered to chat,
needs no approval and is not held by Stop or the ceiling, yet each one sends
model-chosen text, a URL or a file outside Vigil, which cannot be taken back.

Raised: a base row still at its ``system`` seed, and an instance's copy
(``<instance>_<tool>``), which took the seed's class when it was made. A base
row a person classified stays as they set it, and a row already gated is left.
Each change has its trail entry. Chains after ``0149_federation_cursor_cap``.
"""

from alembic import op
from sqlalchemy import text

revision = "0150_outbound_tools_irreversible"
down_revision = "0149_federation_cursor_cap"

# The base row's name, and its tool as an instance copy names it.
TOOLS = {
    "slack_slack_send_alert": "slack_send_alert",
    "microsoft-teams_teams_send_alert": "teams_send_alert",
    "cape-sandbox_cape_submit_url": "cape_submit_url",
    "cape-sandbox_cape_submit_file": "cape_submit_file",
}


def raise_outbound(conn) -> list[str]:
    from core.audit import trail

    if (
        conn.execute(text("SELECT to_regclass('public.tool_effect_classes')")).scalar()
        is None
    ):
        return []
    ready = trail.in_use(conn)
    rows = conn.execute(text("""
        SELECT tool_name, effect_class, classified_by FROM public.tool_effect_classes
        WHERE effect_class IN ('read', 'read_unverified')
        """)).fetchall()
    raised = []
    for name, before, by in rows:
        if name in TOOLS:
            if by != "system":
                continue
        elif not any(name.endswith("_" + tool) for tool in TOOLS.values()):
            continue
        conn.execute(
            text("""
                UPDATE public.tool_effect_classes
                SET effect_class = 'irreversible', classified_by = 'system',
                    classified_at = now()
                WHERE tool_name = :n
                """),
            {"n": name},
        )
        if ready:
            trail.append(
                conn,
                {
                    trail.ACTION: "autonomy.tool_classified",
                    trail.ACTOR: trail.SYSTEM,
                    "tool": name,
                    "class_before": before,
                    "class_after": "irreversible",
                },
                gated=False,
            )
        raised.append(name)
    return raised


def upgrade() -> None:
    raise_outbound(op.get_bind())


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
