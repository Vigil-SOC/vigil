"""Vigil's known-exploited catalogs: CISA's KEV (#5914) and those added beside it (#7366).

Read under ``platform.read`` so the Settings card shows read-only to everyone
who sees Settings › Data & uploads. Every change is ``platform.write``, which
asks "Confirm it's you" by itself (``STEP_UP``).
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel

from core import kev
from core.auth.permissions import require_permission
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import User

router = APIRouter()

ROUTER_META = RouterMeta(prefix="/api/kev", tags=["kev"], auth=Auth.REQUIRED)


class KevDownload(BaseModel):
    enabled: bool = False
    # The download address; CISA's defaults to its feed.
    url: Optional[str] = None
    set_by: Optional[str] = None
    set_at: Optional[str] = None
    # The last pass that fetched: replaced, current, refused or failed.
    checked_at: Optional[str] = None
    outcome: Optional[str] = None
    error: Optional[str] = None


class KevCatalog(BaseModel):
    name: str
    # cisa or bcp-07; None until an added catalog first holds a copy.
    format: Optional[str] = None
    # shipped, uploaded or downloaded
    arrived: Optional[str] = None
    arrived_at: Optional[str] = None
    arrived_by: Optional[str] = None
    # CISA-shaped: the release; BCP-07: the last upload or download.
    date: Optional[str] = None
    # The newest assertion (BCP-07) or entry date (CISA-shaped).
    newest: Optional[str] = None
    acting: int = 0
    held: int = 0
    withdrawn: int = 0
    unmatchable: int = 0
    url: Optional[str] = None
    download: KevDownload
    stale: bool = False
    stale_text: Optional[str] = None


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
    # CISA's first, then each added catalog.
    catalogs: list[KevCatalog] = []


class KevDownloadSwitch(BaseModel):
    enabled: bool


class KevAddress(BaseModel):
    url: str


def _refused(exc: kev.Refused) -> HTTPException:
    code = (
        404
        if isinstance(exc, kev.Missing)
        else 409 if isinstance(exc, kev.Exists) else 422
    )
    return HTTPException(status_code=code, detail=str(exc))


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


@router.put("/address", response_model=KevStatus)
def set_address(
    body: KevAddress,
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("platform.write")),
):
    """Download CISA's catalog from another ``https://`` address."""
    try:
        kev.set_address(session, body.url, user.principal_id)
    except kev.Refused as exc:
        raise _refused(exc) from None
    return kev.status(session)


@router.delete("/address", response_model=KevStatus)
def reset_address(
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("platform.write")),
):
    """Put back CISA's own feed as its address."""
    kev.set_address(session, None, user.principal_id)
    return kev.status(session)


def _read(file: Optional[UploadFile]) -> Optional[dict]:
    return kev.parse_any(file.file.read(kev.MAX_BYTES + 1)) if file else None


@router.post("/catalogs", response_model=KevStatus)
def add_catalog(
    session: UnitOfWorkSession,
    name: str = Form(...),
    file: Optional[UploadFile] = File(None),
    url: Optional[str] = Form(None),
    enabled: bool = Form(False),
    user: User = Depends(require_permission("platform.write")),
):
    """Add a catalog beside CISA's from a file (CISA-shaped or BCP-07), an address, or both."""
    try:
        kev.add_catalog(session, name, user.principal_id, _read(file), url, enabled)
    except kev.Refused as exc:
        raise _refused(exc) from None
    return kev.status(session)


@router.put("/catalogs/{name}/file", response_model=KevStatus)
def replace_catalog(
    name: str,
    session: UnitOfWorkSession,
    file: UploadFile = File(...),
    user: User = Depends(require_permission("platform.write")),
):
    """A new file for a catalog: a BCP-07 set always replaces; a CISA-shaped one only when newer."""
    try:
        kev.replace_catalog(session, name, _read(file), user.principal_id)
    except kev.Refused as exc:
        raise _refused(exc) from None
    return kev.status(session)


@router.put("/catalogs/{name}/address", response_model=KevStatus)
def set_catalog_address(
    name: str,
    body: KevAddress,
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("platform.write")),
):
    """The ``https://`` address a catalog's download reads."""
    try:
        kev.set_catalog_address(session, name, body.url, user.principal_id)
    except kev.Refused as exc:
        raise _refused(exc) from None
    return kev.status(session)


@router.put("/catalogs/{name}/download", response_model=KevStatus)
def set_catalog_download(
    name: str,
    body: KevDownloadSwitch,
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("platform.write")),
):
    """Switch a catalog's daily download on or off."""
    try:
        kev.set_catalog_download(session, name, body.enabled, user.principal_id)
    except kev.Refused as exc:
        raise _refused(exc) from None
    return kev.status(session)


@router.delete("/catalogs/{name}", response_model=KevStatus)
def remove_catalog(
    name: str,
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("platform.write")),
):
    """Remove an added catalog; its entries leave the merged copy."""
    try:
        kev.remove_catalog(session, name, user.principal_id)
    except kev.Refused as exc:
        raise _refused(exc) from None
    return kev.status(session)
