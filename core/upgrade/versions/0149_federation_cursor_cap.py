"""Pull a federation cursor that is later than now back to now (#5643).

``0147_federation_default_on`` could set a source's ``last_poll_at`` from a
finding the vendor stamped in the future. A SIEM adapter reads from the cursor
on, so such a source read an empty window every poll and still looked healthy.
Sets each later-than-now ``last_poll_at`` to now; a cursor in the past, an
unparseable one, and every other column (``enabled`` included) are left alone.
Each change is audited with actor ``system``. Chains after
``0148_engagement_step_subject``.
"""

import json
from datetime import datetime, timezone

from alembic import op
from sqlalchemy import text

from core.audit import trail

revision = "0149_federation_cursor_cap"
down_revision = "0148_engagement_step_subject"

_AUDIT_ROW = text("""
    INSERT INTO config_audit_log
        (config_type, config_key, action, old_value, new_value, changed_by)
    VALUES ('federation', :key, 'update', CAST(:old AS jsonb), CAST(:new AS jsonb), :actor)
    """)


def _audit(conn, ready: bool, key: str, old: dict, new: dict) -> None:
    # Same shape core.storage.config_service.write_config_audit writes.
    if ready:
        trail.append(
            conn,
            {
                trail.ACTION: "config.change",
                trail.ACTOR: trail.SYSTEM,
                "verb": "update",
                "config_type": "federation",
                "config_key": key,
                "change_reason": revision,
                "old_value": old,
                "new_value": new,
            },
            gated=False,
        )
        return
    conn.execute(
        _AUDIT_ROW,
        {
            "key": key,
            "old": json.dumps(old),
            "new": json.dumps(new),
            "actor": trail.SYSTEM,
        },
    )


def pull_back(conn) -> None:
    ready = trail.in_use(conn)
    # Naive UTC, the form the adapters store (cursor_at).
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    rows = conn.execute(
        text("SELECT source_id, cursor FROM federation_sources")
    ).fetchall()
    for source_id, cursor in rows:
        stamp = (cursor or {}).get("last_poll_at")
        if not isinstance(stamp, str):
            continue
        try:
            when = datetime.fromisoformat(stamp)
        except ValueError:
            continue
        # Compared as UTC: an offset-aware stamp is not in the adapters' form.
        if when.tzinfo is not None:
            when = when.astimezone(timezone.utc).replace(tzinfo=None)
        if when <= now:
            continue
        new = {**cursor, "last_poll_at": now.isoformat()}
        conn.execute(
            text(
                "UPDATE federation_sources SET cursor = CAST(:cursor AS jsonb), "
                "updated_at = now() WHERE source_id = :id"
            ),
            {"id": source_id, "cursor": json.dumps(new)},
        )
        _audit(
            conn,
            ready,
            f"federation.source:{source_id}",
            {"cursor": cursor},
            {"cursor": new},
        )


def upgrade() -> None:
    pull_back(op.get_bind())


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
