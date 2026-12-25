"""Hidden identities: when pseudonyms last changed, and changing them all.

A pseudonym is keyed by the ``pseudonym`` purpose's key in the key ring, so a
new key gives every person a new pseudonym. Rotation is ``key_ring.rotate``,
the same call the host command makes; it audits ``auth.key_rotated``.
"""

from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from core.auth import key_ring
from core.auth.permissions import covered, permission_gate
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.storage.schemas.base import IsoDateTime
from services.api.middleware.auth import get_current_active_user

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
