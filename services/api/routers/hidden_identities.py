"""Hidden identities: when pseudonyms last changed, changing them all, and the
install setting for shared channels.

A pseudonym is keyed by the ``pseudonym`` purpose's key in the key ring, so a
new key gives every person a new pseudonym. Rotation is ``key_ring.rotate``,
the same call the host command makes; it audits ``auth.key_rotated``.

The shared-channels routes (#7122), GET and PUT ``/api/hidden-identities/shared-channels``,
are uncovered by the hidden-identity gate, so a caller without ``entities.clear`` is
refused: the setting is not theirs to read or flip.
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from core.agents.custom_agent_service import request_via
from core.auth import key_ring
from core.auth.hidden_identities import SHARED_CHANNELS_KEY, hide_in_shared_channels
from core.auth.permissions import covered, permission_gate
from core.routing import Auth, RouterMeta
from core.storage.config_service import get_config_service
from core.storage.models import User
from core.storage.schemas.base import IsoDateTime
from services.api.middleware.auth import get_current_active_user

logger = logging.getLogger(__name__)

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/hidden-identities",
    tags=["hidden-identities"],
    auth=Auth.REQUIRED,
)


class PseudonymsChanged(BaseModel):
    changed_at: Optional[IsoDateTime] = None


@router.get(
    "/pseudonyms",
    response_model=PseudonymsChanged,
    dependencies=[permission_gate("platform.read")],
)
@covered  # holds no identity values
def pseudonyms_changed() -> PseudonymsChanged:
    """When the current pseudonym key was made: the last time continuity broke."""
    return PseudonymsChanged(changed_at=key_ring.current_since("pseudonym"))


# platform.write asks "Confirm it's you" by itself (deny_unless, STEP_UP).
@router.post(
    "/pseudonyms/rotate",
    response_model=PseudonymsChanged,
    dependencies=[permission_gate("platform.write")],
)
@covered  # holds no identity values
def change_every_pseudonym(
    user: User = Depends(get_current_active_user),
) -> PseudonymsChanged:
    """Change every pseudonym now. Nobody's earlier pseudonym matches the new one."""
    key_ring.rotate("pseudonym", operator=user.username)
    return PseudonymsChanged(changed_at=key_ring.current_since("pseudonym"))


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
