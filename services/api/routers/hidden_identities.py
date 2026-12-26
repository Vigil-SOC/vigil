"""The install setting that hides identities in what Vigil sends to shared channels (#7122).

GET and PUT ``/api/hidden-identities/shared-channels``. Uncovered by the hidden-identity
gate, so a caller without ``entities.clear`` is refused: it is not theirs to read or flip.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from core.agents.custom_agent_service import request_via
from core.auth.hidden_identities import SHARED_CHANNELS_KEY, hide_in_shared_channels
from core.auth.permissions import permission_gate
from core.routing import Auth, RouterMeta
from core.storage.config_service import get_config_service
from core.storage.models import User
from services.api.middleware.auth import get_current_active_user

logger = logging.getLogger(__name__)

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/hidden-identities",
    tags=["hidden-identities"],
    auth=Auth.REQUIRED,
)


class SharedChannels(BaseModel):
    enabled: bool


@router.get("/shared-channels", response_model=SharedChannels)
def get_shared_channels():
    try:
        return SharedChannels(enabled=hide_in_shared_channels())
    except Exception:
        logger.exception("shared-channels setting could not be read")
        raise HTTPException(
            status_code=503, detail="the setting could not be read"
        ) from None


@router.put(
    "/shared-channels",
    response_model=SharedChannels,
    dependencies=[permission_gate("platform.write")],
)
def set_shared_channels(
    payload: SharedChannels,
    request: Request,
    current_user: User = Depends(get_current_active_user),
):
    """Install-wide: identities out of case notices, pages and exports Vigil sends."""
    if not get_config_service(str(current_user.user_id)).set_system_config(
        key=SHARED_CHANNELS_KEY,
        value={"enabled": payload.enabled},
        description="Hide identities in what Vigil sends to shared channels",
        config_type="hidden_identities",
        change_reason=f"hide_identities_in_shared_channels={'on' if payload.enabled else 'off'}",
        via=request_via(request),
    ):
        raise HTTPException(status_code=500, detail="the setting was not saved")
    return payload
