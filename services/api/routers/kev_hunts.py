"""Read and set the "KEV hunts per day" setting.

``platform.write`` sets it, ``platform.read`` reads it. Any whole number from 0 up
saves; blocks are named by the offer pass, not refused here.
"""

from __future__ import annotations

import asyncio
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.auth.permissions import missing_permission, require_permission
from core.config import get_settings
from core.deps import provide_process_health
from core.integrations.readiness import DESKTOP_LINE
from core.platform.process_health import ProcessHealth
from core.reporting.kev_hunts import daemon_wait, per_day, set_per_day
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.storage.unit_of_work import unit_of_work

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/kev-hunts",
    tags=["kev-hunts"],
    auth=Auth.REQUIRED,
)


class KevHuntsPerDay(BaseModel):
    per_day: int = Field(ge=0)


class PanelLimits(BaseModel):
    iterations: int
    dollars: float
    seconds: int


class PanelHost(BaseModel):
    host: str
    sources: List[str]


class PanelCve(BaseModel):
    place: int
    cve: str
    host_count: int
    hosts: List[PanelHost]
    # "CISA KEV (2024-01-01), …"; null while CISA's is the only catalog held.
    listed_by: Optional[str] = None


class PanelPairs(BaseModel):
    covered: int
    total: int
    cves: List[PanelCve]
    more: int
    # Why no served pair is ranked, when none is.
    none: Optional[str] = None


class PanelPass(BaseModel):
    at: str
    offered: int
    block: Optional[str] = None


class KevHuntsPanel(BaseModel):
    """The setting and what bears on it. ``pairs`` carries CVE and host names, so it
    is null unless the reader holds ``findings.read``."""

    # Set on the desktop app, which has no background service: hunting is not offered.
    unavailable: Optional[str] = None
    per_day: int
    # The exact digits: a JSON number above 2^53 does not survive a browser.
    per_day_text: str
    set_by: Optional[str] = None
    set_at: Optional[str] = None
    limits: PanelLimits
    # How the investigation model is priced: exact, zero or unknown. Null: none assigned.
    pricing: Optional[str] = None
    worst_case_dollars: str
    launched_last_day: int
    last_pass: Optional[PanelPass] = None
    pairs: Optional[PanelPairs] = None
    # Why nothing is hunted now: the background service isn't running (or could not be
    # read). Set, the last pass is stale and the pairs are not due yet.
    waiting: Optional[str] = None


@router.get("/panel", response_model=KevHuntsPanel)
async def read_panel(
    user: User = Depends(require_permission("platform.read")),
    processes: ProcessHealth = Depends(provide_process_health),
) -> KevHuntsPanel:
    """The Day 1 Report's hunt panel: the setting, who set it and when, the
    per-investigation limits and the worst day, the last pass's block, and the
    pairs due now in offer order. The background service's state is read now."""
    from services.daemon.kev_hunts import panel

    def sees() -> bool:
        with unit_of_work() as session:
            return (
                missing_permission(str(user.user_id), "findings.read", session) is None
            )

    daemon = (await processes.read())["daemon"]
    body = await asyncio.to_thread(lambda: panel(sees()))
    if get_settings().vigil_desktop_app:
        body["unavailable"] = DESKTOP_LINE
    else:
        body["waiting"] = daemon_wait(daemon)
    return KevHuntsPanel.model_validate(body)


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
