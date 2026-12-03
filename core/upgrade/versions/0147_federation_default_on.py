"""Federation becomes the only way Vigil polls a source: switch it on (#5638).

Sets ``federation.settings`` to enabled and enables the ``federation_sources`` row
of every source whose integration is switched on, creating a missing row. A row
switched on here resumes from the newest finding stored from that source, no
more than an hour back and never later than now, so the time the daemon was down
is read; with none stored the cursor stays empty, which starts from now. A row
already on keeps its settings; it keeps its cursor too when the switch was
already on, but when the switch was off the legacy loop polled that source and
the row's cursor is stale, so it gets the same catch-up cursor. Each change is
audited with actor ``system``. Chains after
``0146_aad_service_principal_read``.
"""

import json
from datetime import datetime, timedelta, timezone

from alembic import op
from sqlalchemy import text

from core.audit import trail

revision = "0147_federation_default_on"
down_revision = "0146_aad_service_principal_read"

_GLOBAL_KEY = "federation.settings"
_CATCH_UP = timedelta(hours=1)

# source_id -> (integration id, default interval). The source id is also the
# data_source its findings carry. The adapters' own values, as of this revision.
_SOURCES = {
    "splunk": ("splunk", 300),
    "crowdstrike": ("crowdstrike", 60),
    "azure_sentinel": ("azure-sentinel", 300),
    "aws_security_hub": ("aws-security-hub", 900),
    "microsoft_defender": ("microsoft-defender", 60),
    "elastic": ("elastic-siem", 300),
    "opensearch": ("opensearch", 300),
}

_AUDIT_ROW = text("""
    INSERT INTO config_audit_log
        (config_type, config_key, action, old_value, new_value, changed_by)
    VALUES ('federation', :key, :verb, CAST(:old AS jsonb), CAST(:new AS jsonb), :actor)
    """)


def _audit(conn, ready: bool, key: str, verb: str, old, new) -> None:
    # Same shape core.storage.config_service.write_config_audit writes.
    if ready:
        trail.append(
            conn,
            {
                trail.ACTION: "config.change",
                trail.ACTOR: trail.SYSTEM,
                "verb": verb,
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
            "verb": verb,
            "old": None if old is None else json.dumps(old),
            "new": json.dumps(new),
            "actor": trail.SYSTEM,
        },
    )


def _catch_up_cursor(conn, source_id: str) -> dict:
    newest = conn.execute(
        text(
            "SELECT max(coalesce(timestamp, created_at)) FROM findings "
            "WHERE data_source = :source"
        ),
        {"source": source_id},
    ).scalar()
    if newest is None:
        return {}
    # Naive UTC, the form the adapters store (cursor_at). findings.timestamp is
    # the vendor's clock, so cap at now: a later cursor reads an empty window.
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return {"last_poll_at": min(max(newest, now - _CATCH_UP), now).isoformat()}


def _switch_on_global(conn, ready: bool) -> bool:
    """Switch the master switch on; True when it was off (or unset)."""
    old = conn.execute(
        text("SELECT value FROM system_config WHERE key = :key"), {"key": _GLOBAL_KEY}
    ).scalar()
    if old is None:
        new = {"enabled": True}
        conn.execute(
            text(
                "INSERT INTO system_config (key, value, description, config_type, "
                "updated_by) VALUES (:key, CAST(:value AS jsonb), "
                "'Federated monitoring global on/off', 'federation', :actor)"
            ),
            {"key": _GLOBAL_KEY, "value": json.dumps(new), "actor": trail.SYSTEM},
        )
    elif old.get("enabled", True):
        return False
    else:
        new = {**old, "enabled": True}
        conn.execute(
            text(
                "UPDATE system_config SET value = CAST(:value AS jsonb), "
                "updated_by = :actor, updated_at = now() WHERE key = :key"
            ),
            {"key": _GLOBAL_KEY, "value": json.dumps(new), "actor": trail.SYSTEM},
        )
    _audit(conn, ready, _GLOBAL_KEY, "create" if old is None else "update", old, new)
    return True


def switch_on(conn) -> None:
    ready = trail.in_use(conn)
    was_off = _switch_on_global(conn, ready)
    on = {
        row[0]
        for row in conn.execute(
            text("SELECT integration_id FROM integration_configs WHERE enabled")
        )
    }
    for source_id, (integration_id, interval) in _SOURCES.items():
        if integration_id not in on:
            continue
        row = conn.execute(
            text(
                "SELECT enabled, interval_seconds, max_items, min_severity, cursor "
                "FROM federation_sources WHERE source_id = :id"
            ),
            {"id": source_id},
        ).first()
        if row is not None and row.enabled and not was_off:
            continue  # an install already running federation keeps its cursor
        catch_up = _catch_up_cursor(conn, source_id)
        cursor = json.dumps(catch_up)
        if row is not None and row.enabled:
            # On while the switch was off: the legacy loop polled it, so the
            # row's cursor is stale. Only the cursor changes.
            conn.execute(
                text(
                    "UPDATE federation_sources SET cursor = CAST(:cursor AS jsonb), "
                    "updated_at = now() WHERE source_id = :id"
                ),
                {"id": source_id, "cursor": cursor},
            )
            _audit(
                conn,
                ready,
                f"federation.source:{source_id}",
                "update",
                {"cursor": row.cursor},
                {"cursor": catch_up},
            )
            continue
        if row is None:
            conn.execute(
                text(
                    "INSERT INTO federation_sources "
                    "(source_id, enabled, interval_seconds, cursor) "
                    "VALUES (:id, true, :interval, CAST(:cursor AS jsonb))"
                ),
                {"id": source_id, "interval": interval, "cursor": cursor},
            )
            old = None
            max_items, min_severity = 100, None
        else:
            conn.execute(
                text(
                    "UPDATE federation_sources SET enabled = true, "
                    "cursor = CAST(:cursor AS jsonb), updated_at = now() "
                    "WHERE source_id = :id"
                ),
                {"id": source_id, "cursor": cursor},
            )
            old = {
                "enabled": False,
                "interval_seconds": row.interval_seconds,
                "max_items": row.max_items,
                "min_severity": row.min_severity,
            }
            interval, max_items, min_severity = (
                row.interval_seconds,
                row.max_items,
                row.min_severity,
            )
        new = {
            "enabled": True,
            "interval_seconds": interval,
            "max_items": max_items,
            "min_severity": min_severity,
        }
        _audit(
            conn,
            ready,
            f"federation.source:{source_id}",
            "create" if old is None else "update",
            old,
            new,
        )


def upgrade() -> None:
    switch_on(op.get_bind())


def downgrade() -> None:
    raise NotImplementedError(
        "Vigil schema revisions only run forward; restore instead"
    )
