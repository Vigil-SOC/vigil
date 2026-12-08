"""Vigil's copy of CISA's KEV catalog: status, upload, return to shipped, download switch (#5914).

Read under ``platform.read`` so the Settings card shows read-only to everyone
who sees Settings › Data & uploads. Every change is ``platform.write``, which
asks "Confirm it's you" by itself (``STEP_UP``).
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel

from core import kev
from core.auth.permissions import require_permission
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import User

router = APIRouter()

ROUTER_META = RouterMeta(prefix="/api/kev", tags=["kev"], auth=Auth.REQUIRED)


class KevDownload(BaseModel):
    enabled: bool = False
    set_by: Optional[str] = None
    set_at: Optional[str] = None
    # The last pass that fetched: replaced, current, refused or failed.
    checked_at: Optional[str] = None
    outcome: Optional[str] = None
    error: Optional[str] = None


class KevStatus(BaseModel):
    date_released: str
    count: int
    sha256: str
    # shipped, uploaded or downloaded
    arrived: str
    arrived_at: Optional[str] = None
    arrived_by: Optional[str] = None
    # Entries this copy removed against the copy before it.
    removed: Optional[int] = None
    age_days: int
    stale: bool
    stale_text: Optional[str] = None
    shipped_date_released: str
    download: KevDownload


class KevDownloadSwitch(BaseModel):
    enabled: bool


@router.get("", response_model=KevStatus)
def get_status(
    session: UnitOfWorkSession, _: User = Depends(require_permission("platform.read"))
):
    """The copy in effect: its release, size, how it arrived, its age and the download switch."""
    return kev.status(session)


@router.post("", response_model=KevStatus)
def upload(
    session: UnitOfWorkSession,
    file: UploadFile = File(...),
    user: User = Depends(require_permission("platform.write")),
):
    """Hold CISA's ``known_exploited_vulnerabilities.json`` when it is a newer release.

    Refused, with the reason, when it is the same release or older than the copy
    in effect, dated more than a day ahead, or malformed."""
    raw = file.file.read(kev.MAX_BYTES + 1)
    try:
        kev.replace(session, kev.parse(raw), kev.UPLOADED, user.principal_id)
    except kev.Refused as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return kev.status(session)


@router.delete("", response_model=KevStatus)
def return_to_shipped(
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("platform.write")),
):
    """Drop the held copy and use the one shipped with this release."""
    try:
        kev.return_to_shipped(session, user.principal_id)
    except kev.Refused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return kev.status(session)


@router.put("/download", response_model=KevStatus)
def set_download(
    body: KevDownloadSwitch,
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("platform.write")),
):
    """Switch the daily download from CISA's feed on or off."""
    kev.set_download(session, body.enabled, user.principal_id)
    return kev.status(session)
