"""Read and set the "KEV hunts per day" setting.

``platform.write`` sets it, ``platform.read`` reads it. Any whole number from 0 up
saves; blocks are named by the offer pass, not refused here.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.auth.permissions import require_permission
from core.reporting.kev_hunts import per_day, set_per_day
from core.routing import Auth, RouterMeta
from core.storage.models import User

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/kev-hunts",
    tags=["kev-hunts"],
    auth=Auth.REQUIRED,
)


class KevHuntsPerDay(BaseModel):
    per_day: int = Field(ge=0)


@router.get("/per-day", response_model=KevHuntsPerDay)
def read_per_day(
    _user: User = Depends(require_permission("platform.read")),
) -> KevHuntsPerDay:
    """KEV hunts per day. No row is 0, which is off."""
    return KevHuntsPerDay(per_day=per_day())


@router.put("/per-day", response_model=KevHuntsPerDay)
def write_per_day(
    body: KevHuntsPerDay,
    user: User = Depends(require_permission("platform.write")),
) -> KevHuntsPerDay:
    """Set how many KEV hunts the offer pass may launch in a day."""
    if not set_per_day(body.per_day, str(user.user_id)):
        raise HTTPException(status_code=500, detail="Could not save the setting.")
    return body
