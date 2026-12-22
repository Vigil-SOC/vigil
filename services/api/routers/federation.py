"""Federation API — control + observe federated monitoring sources.

Wraps :mod:`core.federation.store` and :func:`core.federation.runner.request_poll_now`
so the Settings → Federation UI can read state and toggle sources without
restarting the daemon. The daemon's ``FederationRunner`` re-reads DB rows on
every tick, so PATCHes here propagate within a few seconds.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.auth.permissions import permission_gate
from core.federation import intake_check
from core.federation import registry as fed_registry
from core.federation import store as fed_store
from core.federation.contract import FederationAdapter
from core.federation.lag import source_collection_lag
from core.federation.runner import request_poll_now
from core.integrations import health as source_health
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.time import utcnow
from services.api.middleware.auth import get_current_active_user

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/federation",
    tags=["federation"],
    auth=Auth.REQUIRED,
)
logger = logging.getLogger(__name__)

# The global switch and each source are integration writes.
_SETTINGS_WRITE = [permission_gate("integrations.write")]
_INTEGRATIONS_WRITE = [permission_gate("integrations.write")]
router.dependencies.append(permission_gate("integrations.read"))


_VALID_SEVERITIES = {"low", "medium", "high", "critical"}

# One fixed body for a failed store read on /sources and /health; never the
# exception text.
_READ_FAILED = "Could not read federation sources"


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class FederationGlobalSettings(BaseModel):
    enabled: bool = False


class FederationSourcePatch(BaseModel):
    """Partial update for a federation source row.

    Every field is optional — clients only send what they want to change.
    Validation that doesn't fit Pydantic (e.g. min_severity enum) is done in
    the handler so the error message can reference the field by name.
    """

    enabled: Optional[bool] = None
    interval_seconds: Optional[int] = Field(default=None, ge=10, le=86400)
    max_items: Optional[int] = Field(default=None, ge=1, le=10000)
    min_severity: Optional[str] = None  # validated against _VALID_SEVERITIES


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _enrich_with_adapter(
    row: Dict[str, Any], adapter: FederationAdapter
) -> Dict[str, Any]:
    """Merge live adapter state (is_configured, default_interval) into a row dict."""
    try:
        row["is_configured"] = bool(adapter.is_configured())
    except Exception:
        row["is_configured"] = False
    row["default_interval_seconds"] = adapter.default_interval()
    return row


def _read_failed(exc: Exception) -> HTTPException:
    logger.error("Federation store read failed: %s", type(exc).__name__)
    return HTTPException(status_code=503, detail=_READ_FAILED)


# ---------------------------------------------------------------------------
# Routes — global settings
# ---------------------------------------------------------------------------


@router.get("/settings")
async def get_settings() -> Dict[str, Any]:
    return fed_store.get_global_settings()


@router.put("/settings", dependencies=_SETTINGS_WRITE)
async def put_settings(
    payload: FederationGlobalSettings,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    fed_store.set_global_settings(
        {"enabled": payload.enabled},
        updated_by=str(current_user.user_id),
    )
    return fed_store.get_global_settings()


# ---------------------------------------------------------------------------
# Routes — per-source
# ---------------------------------------------------------------------------


@router.get("/sources")
async def list_sources() -> Dict[str, Any]:
    """List federation sources.

    Includes adapters that don't yet have a row (so the UI can show "configure
    me" entries without the daemon being up). Adapters whose integration is
    not configured are still listed but flagged ``is_configured=false``. The
    health fields (``last_poll_at`` .. ``dropped_total``, plus ``filtered_total``)
    are read from each
    source's Integration Health record. Each
    row carries ``lag_seconds`` (null until a poll has succeeded) and ``quiet``
    from :func:`core.federation.lag.source_collection_lag`. Any failed store
    read answers 503 rather than a list that looks like a fresh install.
    """
    try:
        rows = fed_store.read_sources()
        lag_rows = source_collection_lag()
        global_settings = fed_store.read_global_settings()
        records = source_health.read_all()
        checks = intake_check.read_checks()
    except Exception as exc:
        raise _read_failed(exc) from exc
    now = utcnow()
    rows_by_id = {row["source_id"]: row for row in rows}
    lag_by_id = {r["source_id"]: r for r in lag_rows}

    out: List[Dict[str, Any]] = []
    for adapter in fed_registry.list_adapters():
        row = rows_by_id.get(adapter.name)
        if row is None:
            # Adapter known to the registry but not yet seeded (the daemon seeds
            # on its next reconcile pass). Surface a synthetic row so the UI can
            # still toggle it; it reports what the daemon will do: seed it on
            # when the integration is configured and federation is on.
            row = {
                "source_id": adapter.name,
                "enabled": bool(
                    global_settings.get("enabled", True) and adapter.is_configured()
                ),
                "interval_seconds": adapter.default_interval(),
                "max_items": 100,
                "min_severity": None,
                "cursor": {},
                # Health is kept per source whether or not it is seeded.
                **fed_store.health_fields(
                    records.get(source_health.health_id(adapter.name))
                ),
            }
        # Rows the lag read doesn't cover (unseeded) have never collected.
        lag = lag_by_id.get(adapter.name, {})
        row = dict(
            row,
            lag_seconds=lag.get("lag_seconds"),
            quiet=lag.get("quiet", True),
            # Null where the check does not cover the source (#6748).
            intake_check=(
                intake_check.summary(
                    checks.get(adapter.name, []),
                    now,
                    active=bool(
                        global_settings.get("enabled", True) and row.get("enabled")
                    ),
                )
                if hasattr(adapter, "list_alert_ids")
                else None
            ),
        )
        out.append(_enrich_with_adapter(row, adapter))

    return {"sources": out, "global": global_settings}


@router.get("/sources/{source_id}/intake-checks")
async def list_intake_checks(source_id: str) -> Dict[str, Any]:
    """The source's kept intake-check hours, newest first, with their IDs (#6748)."""
    adapter = fed_registry.get_adapter(source_id)
    if adapter is None:
        raise HTTPException(status_code=404, detail=f"Unknown source: {source_id}")
    if not hasattr(adapter, "list_alert_ids"):
        return {"source_id": source_id, "covered": False, "checks": []}
    try:
        checks = intake_check.read_checks(source_id).get(source_id, [])
    except Exception as exc:
        raise _read_failed(exc) from exc
    return {"source_id": source_id, "covered": True, "checks": checks}


@router.patch("/sources/{source_id}", dependencies=_INTEGRATIONS_WRITE)
async def patch_source(
    source_id: str,
    payload: FederationSourcePatch,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    adapter = fed_registry.get_adapter(source_id)
    if adapter is None:
        raise HTTPException(status_code=404, detail=f"Unknown source: {source_id}")

    fields: Dict[str, Any] = {}
    if payload.enabled is not None:
        fields["enabled"] = payload.enabled
    if payload.interval_seconds is not None:
        fields["interval_seconds"] = payload.interval_seconds
    if payload.max_items is not None:
        fields["max_items"] = payload.max_items
    # Optional[str] = None cannot tell a missing field from an explicit null.
    # model_fields_set can: a sent null or "" clears the floor, an omitted
    # field leaves it unchanged.
    if "min_severity" in payload.model_fields_set:
        raw = payload.min_severity
        sev = raw.lower() if raw else None
        if sev and sev not in _VALID_SEVERITIES:
            raise HTTPException(
                status_code=400,
                detail=f"min_severity must be one of {sorted(_VALID_SEVERITIES)} or empty",
            )
        fields["min_severity"] = sev or None

    if not fields:
        raise HTTPException(status_code=400, detail="No fields provided")

    # Auto-create the row on first PATCH so the UI doesn't need a separate
    # "register" endpoint — same shape we'd seed on daemon boot.
    # The trail names who changed the source, in the write's own transaction.
    actor = str(current_user.user_id)
    if fed_store.get_source(source_id) is None:
        row = fed_store.upsert_source(
            source_id,
            {
                "interval_seconds": adapter.default_interval(),
                # What the seed would write, so an interval-only PATCH on a
                # configured source does not leave it off.
                "enabled": adapter.is_configured(),
                **fields,
            },
            actor=actor,
        )
    else:
        row = fed_store.update_source(source_id, fields, actor=actor)

    if row is None:
        raise HTTPException(status_code=500, detail="Failed to persist source")
    return _enrich_with_adapter(row, adapter)


@router.post("/sources/{source_id}/poll-now", dependencies=_INTEGRATIONS_WRITE)
async def poll_now(source_id: str) -> Dict[str, Any]:
    if fed_registry.get_adapter(source_id) is None:
        raise HTTPException(status_code=404, detail=f"Unknown source: {source_id}")
    ok = request_poll_now(source_id)
    return {"ok": ok, "source_id": source_id}


@router.get("/health")
async def health() -> Dict[str, Any]:
    """Compact summary for dashboards: per-source last_success + error count."""
    try:
        rows = fed_store.read_sources()
        global_settings = fed_store.read_global_settings()
    except Exception as exc:
        raise _read_failed(exc) from exc
    return {
        "global": global_settings,
        "sources": [
            {
                "source_id": r["source_id"],
                "enabled": r["enabled"],
                "last_success_at": r.get("last_success_at"),
                "consecutive_errors": r.get("consecutive_errors", 0),
                "last_error": r.get("last_error"),
                "last_error_kind": r.get("last_error_kind"),
            }
            for r in rows
        ],
    }
