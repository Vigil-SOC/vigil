"""OpenCTI's share tool is classed irreversible (#6960, epic #6949).

``opencti_share_case`` sends a resolved case to OpenCTI as a report, outside
Vigil, which cannot be taken back. Unclassed it would wait for a person in
every run; classed, the approval and ceiling rules decide (``act_irreversible``
for a run no person started). Seeded as ``0207`` seeded Slack's update: the
base row (``opencti_opencti_share_case``) and a copy for each instance that
holds a copy of an OpenCTI tool (``<instance>_opencti_share_case``, found by
its ``opencti_search_observable`` row). A row already there, a person's, stays
as it is. Each row added has its trail entry. Chains after
``0208_dismissal_samples``.
"""

from alembic import op
from sqlalchemy import text

revision = "0209_opencti_share_irreversible"
down_revision = "0208_dismissal_samples"

BASE = "opencti_opencti_share_case"
# Any instance holding an OpenCTI copy has this lookup classed.
LOOKUP = "opencti_search_observable"
TOOL = "opencti_share_case"


def seed(conn) -> list[str]:
    from core.audit import trail

    if (
        conn.execute(text("SELECT to_regclass('public.tool_effect_classes')")).scalar()
        is None
    ):
        return []
    ready = trail.in_use(conn)
    lookups = conn.execute(
        text(
            "SELECT tool_name FROM public.tool_effect_classes WHERE tool_name LIKE :p"
        ),
        {"p": f"%\\_{LOOKUP}"},
    ).scalars()
    names = {BASE} | {
        n[: -len(LOOKUP)] + TOOL for n in lookups if n != f"opencti_{LOOKUP}"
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
