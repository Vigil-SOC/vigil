"""Budgets API — read/write Vigil's Bifrost VK config + show live quota.

Lives at ``/api/analytics/budget*`` (mounted under analytics so the cost
dashboard can call it from the same axios client as the other cost
endpoints).

This is the read/write surface for the Settings › AI models
spending limit card. Three endpoints:

* ``GET  /api/analytics/budget``       — current persisted settings.
* ``PUT  /api/analytics/budget``       — admin-intent write of the same.
* ``GET  /api/analytics/budget/quota`` — live spend/quota for the
                                          configured VK, proxied from
                                          Bifrost's governance API.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.auth.permissions import missing_permission, permission_gate
from core.llm.bifrost import path_health
from core.llm.cost.budget import get_settings, set_settings
from core.routing import Auth, RouterMeta
from core.storage.models import User
from services.api.middleware.auth import get_current_active_user

router = APIRouter()
router.dependencies.append(permission_gate("platform.read"))

ROUTER_META = RouterMeta(
    # Bare /api, deliberately the same prefix as analytics, so
    # /api/analytics/budget* lives next to /api/analytics/cost. This router owns
    # the /analytics path segment in its own endpoint definitions.
    prefix="/api",
    tags=["budgets"],
    auth=Auth.REQUIRED,
)
logger = logging.getLogger(__name__)


class BudgetSettingsResponse(BaseModel):
    default_vk: str = ""


class BudgetSettingsUpdate(BaseModel):
    """Admin-intent body for PUT /budget. The spend ceiling lives on the
    virtual key in Bifrost, not here. Unknown fields are ignored, so older
    clients that still send budget_limit_usd / enforcement_mode get a 200."""

    default_vk: str = Field(default="")


def _mask(vk: str) -> str:
    """Enough of the key to tell it is set, not enough to present it."""
    return f"{vk[:4]}****{vk[-4:]}" if len(vk) > 12 else ("****" if vk else "")


@router.get("/analytics/budget", response_model=BudgetSettingsResponse)
async def get_budget_settings(
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Return the persisted Bifrost VK config.

    The key is a gateway credential: only a caller who may set it (and so may
    list the gateway's keys) reads it whole; everyone else gets a mask.
    """
    settings = get_settings()
    if missing_permission(str(current_user.user_id), "platform.write"):
        settings["default_vk"] = _mask(settings.get("default_vk", ""))
    return settings


@router.put(
    "/analytics/budget",
    response_model=BudgetSettingsResponse,
    dependencies=[permission_gate("platform.write")],
)
async def put_budget_settings(
    payload: BudgetSettingsUpdate,
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    """Update the Bifrost VK config.

    Admin operation. The dispatch path picks up the change on the next
    runtime-config TTL tick (~60s). When ``DEV_MODE=true`` or
    ``LLM_BUDGET_UNLIMITED=true`` is set, the dispatch ignores the VK
    regardless of what's stored here.
    """

    try:
        return set_settings(
            default_vk=payload.default_vk.strip(),
            updated_by=str(current_user.user_id),
        )
    except Exception as e:
        logger.error("budget settings write failed: %s", e)
        raise HTTPException(status_code=500, detail="Failed to persist settings")


@router.get("/analytics/budget/quota")
async def get_budget_quota() -> Dict[str, Any]:
    """Live spend/quota for the configured VK, from the shared Bifrost snapshot."""
    snap = await path_health.read()
    if snap["quota_error"] is not None:
        raise snap["quota_error"]
    vk = snap["vk"]
    if not vk:
        return {
            "configured": False,
            "message": (
                "No Bifrost virtual key configured. Set one in Settings › "
                "AI models to enable spend tracking."
            ),
        }

    quota = snap["quota"]
    if quota is None:
        # Soft failure — Bifrost unreachable or VK invalid. The settings
        # endpoint is still useful (lets the operator fix the config),
        # so we surface a 200 with diagnostic info instead of 502.
        return {
            "configured": True,
            "available": False,
            "message": (
                "Could not reach Bifrost or VK was rejected. Check that "
                "Bifrost is up and the configured VK exists in Bifrost's "
                "governance settings."
            ),
        }

    return {
        "configured": True,
        "available": True,
        "quota": quota,
    }
