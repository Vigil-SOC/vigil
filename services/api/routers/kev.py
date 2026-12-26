"""Vigil's known-exploited catalogs: CISA's KEV (#5914) and those added beside it (#7366).

Read under ``platform.read`` so the Settings card shows read-only to everyone
who sees Settings › Data & uploads. Every change is ``platform.write``, which
asks "Confirm it's you" by itself (``STEP_UP``).

``This site``'s list (#7368) takes one CVE at a time under ``ai_chat.use``, the
permission a run needs, and anyone with that reads one CVE's state; host names
need ``findings.read`` as well.
"""

from __future__ import annotations

import asyncio
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from core import kev
from core.auth import principals
from core.auth.acting import principal_kind
from core.auth.permissions import missing_permission, require_permission
from core.deps import provide_process_health
from core.platform.process_health import ProcessHealth
from core.reporting import kev_cve
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import User
from core.storage.unit_of_work import unit_of_work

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
    # This site only: adds_by_people, adds_by_agents, removed.
    site: Optional[dict[str, int]] = None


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
    # CISA's first, then each added catalog, then This site.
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


# --- This site's list and one CVE's state (#7368) ---------------------------------


class SiteAdd(BaseModel):
    cve: str
    reason: str = Field(max_length=kev.MAX_REASON)
    # Where the information came from; an id, or the note's text.
    source_kind: Literal["case", "finding", "vulnerability record", "note"]
    source: str = Field(max_length=2000)


class SiteRemove(BaseModel):
    why: str = Field(max_length=kev.MAX_REASON)


def _kind(user: User, session) -> str:
    """A person's own sign-in or token is a person; an agent's or a service account's is not."""
    kind = principal_kind(user, session)
    return kev.PERSON if kind in (principals.PERSON, None) else kev.AGENT


@router.get("/site")
def site_list(
    session: UnitOfWorkSession, _: User = Depends(require_permission("platform.read"))
) -> list[dict[str, Any]]:
    """This site's entries, current and removed, newest add first: who added each
    (person or run) and why, and who removed it and why."""
    entries = sorted(
        kev.site_entries(kev._site(session)).items(),
        key=lambda item: item[1]["at"],
        reverse=True,
    )
    return [{"cve": cve, **kev._site_view(session, e)} for cve, e in entries]


@router.post("/site")
def add_to_site(
    body: SiteAdd,
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("ai_chat.use")),
) -> dict[str, Any]:
    """Put one CVE on This site's list with a reason and its source. The host read
    starts once it is saved; the answer does not wait for it."""
    try:
        return kev.site_add(
            session,
            body.cve,
            user.principal_id,
            body.reason,
            body.source_kind,
            body.source,
            _kind(user, session),
        )
    except kev.Refused as exc:
        raise _refused(exc) from None


@router.delete("/site/{cve}")
def remove_from_site(
    cve: str,
    body: SiteRemove,
    session: UnitOfWorkSession,
    user: User = Depends(require_permission("ai_chat.use")),
) -> dict[str, Any]:
    """Take one CVE off This site's list, with why. Refused for a run or an agent."""
    try:
        return kev.site_remove(
            session, cve, user.principal_id, body.why, _kind(user, session)
        )
    except kev.Refused as exc:
        raise _refused(exc) from None


def _cve_state(cve: str, user_id: str, daemon: Optional[str]) -> dict[str, Any]:
    with unit_of_work() as session:
        names = missing_permission(user_id, "findings.read", session) is None
        return kev_cve.state(session, cve, names, user_id, daemon)


@router.get("/cves/{cve}")
async def cve_state(
    cve: str,
    user: User = Depends(require_permission("ai_chat.use")),
    processes: ProcessHealth = Depends(provide_process_health),
) -> dict[str, Any]:
    """One CVE's state: the catalogs listing it, the hosts carrying it per source,
    whether a working rule names it, and its hunt. Host names need findings.read."""
    daemon = (await processes.read())["daemon"]
    try:
        return await asyncio.to_thread(_cve_state, cve, user.user_id, daemon)
    except kev.Refused as exc:
        raise _refused(exc) from None


# --- What each catalog is worth at this site (#7370) --------------------------------


class KevHunts(BaseModel):
    proven: int = 0
    disproven: int = 0
    handed_off: int = 0
    inconclusive: int = 0


class KevRules(BaseModel):
    drafted: int = 0
    live: int = 0


class KevSiteActs(BaseModel):
    adds_by_people: int = 0
    adds_by_agents: int = 0
    removals: int = 0


class KevCatalogWorth(BaseModel):
    name: str
    # False: removed, kept for its past hunts and rules.
    current: bool
    entries: int
    on_hosts: int
    # None on the desktop app, which runs no hunts or gaps run.
    hunts: Optional[KevHunts] = None
    rules: Optional[KevRules] = None
    # This site only.
    site: Optional[KevSiteActs] = None


class KevPerCatalog(BaseModel):
    catalogs: list[KevCatalogWorth]
    hunts_line: Optional[str] = None
    rules_line: Optional[str] = None


@router.get("/per-catalog", response_model=KevPerCatalog)
def per_catalog(
    session: UnitOfWorkSession, _: User = Depends(require_permission("platform.read"))
):
    """Per catalog, counted when read: entries and those found on a host, KEV hunts by
    how they ended, KEV rules drafted and live, and This site's adds and removals.
    Counts only: no CVE, host or Case."""
    from core.reporting.kev_follow import per_catalog as worth

    return worth(session)
