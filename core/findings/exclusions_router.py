"""Analyst exclusions (``/api/exclusions``).

Console-only, deliberately outside ``/api/v1``: the shape can move while the
feature settles. Exclusions are org-wide. Listing and previewing need
``findings.read``; adding or removing one needs ``findings.write``.
"""

from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from core.auth.current_user import get_current_user
from core.auth.permissions import permission_gate
from core.findings.exclusions import (
    MAX_ENTITY_KEYS,
    PREVIEW_DEFAULT_DAYS,
    PREVIEW_MAX_DAYS,
    PREVIEW_MIN_DAYS,
    ExclusionConflict,
    ExclusionError,
    create_exclusion,
    list_exclusions_with_total,
    preview_exclusion,
    remove_exclusion,
)
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import User

router = APIRouter()
router.dependencies.append(permission_gate("findings.read"))

_FINDINGS_WRITE = [permission_gate("findings.write")]

ROUTER_META = RouterMeta(
    prefix="/api/exclusions",
    tags=["exclusions"],
    auth=Auth.REQUIRED,
)


class ExclusionOut(BaseModel):
    exclusion_id: str
    entity_keys: List[str]
    ip: Optional[str] = None
    reason: str
    origin: str
    origin_ref: Optional[str] = None
    created_by: str
    created_at: Optional[str] = None
    expires_at: Optional[str] = None
    removed_at: Optional[str] = None
    removed_by: Optional[str] = None
    removal_reason: Optional[str] = None
    expired: bool = False
    active: bool
    hidden_findings: Optional[int] = Field(
        None, description="Stored findings matching this exclusion (active rows only)."
    )


class ExclusionListResponse(BaseModel):
    exclusions: List[ExclusionOut]
    total: int
    hidden_findings_total: int = Field(
        ..., description="Findings the queue hides, each counted once."
    )


class ExclusionCreate(BaseModel):
    entity_keys: Optional[List[str]] = Field(
        None,
        description=(
            f"Canonical type:value Entity Keys (1 ip: key or 2-{MAX_ENTITY_KEYS} "
            "distinct keys). Mutually exclusive with ip."
        ),
    )
    ip: Optional[str] = Field(
        None,
        max_length=64,
        description="Legacy single IPv4 or IPv6 address. Mutually exclusive with entity_keys.",
    )
    reason: str = Field(..., max_length=2000)
    origin: Literal["ad_hoc", "finding", "case", "run"] = "ad_hoc"
    origin_ref: Optional[str] = Field(
        None, max_length=100, description="The finding, case or run it was made from."
    )
    expires_at: Optional[str] = Field(
        None,
        max_length=64,
        description="Optional ISO-8601 datetime or YYYY-MM-DD (end of UTC day).",
    )


class ExclusionRemove(BaseModel):
    reason: Optional[str] = Field(None, max_length=2000)


class ExclusionPreviewRequest(BaseModel):
    entity_keys: Optional[List[str]] = Field(
        None,
        description="Entity Keys to preview. Mutually exclusive with ip.",
    )
    ip: Optional[str] = Field(
        None,
        max_length=64,
        description="Legacy single IPv4 or IPv6 address. Mutually exclusive with entity_keys.",
    )
    days: int = Field(
        PREVIEW_DEFAULT_DAYS, ge=PREVIEW_MIN_DAYS, le=PREVIEW_MAX_DAYS
    )


class ExclusionPreviewCase(BaseModel):
    case_id: str
    title: str
    closure_category: str


class ExclusionPreviewOut(BaseModel):
    entity_keys: List[str]
    days: int
    matching_findings: int
    confirmed_attack_case_count: int
    confirmed_attack_cases: List[ExclusionPreviewCase]


def _actor(user: User) -> str:
    return user.username or user.user_id


@router.get(
    "",
    response_model=ExclusionListResponse,
    dependencies=[permission_gate("findings.read")],
)
def get_exclusions(session: UnitOfWorkSession, include_removed: bool = False):
    """Active and ended exclusions, newest first; ``include_removed`` adds manual removals."""
    rows, hidden_total = list_exclusions_with_total(
        session, include_removed=include_removed
    )
    return {
        "exclusions": rows,
        "total": len(rows),
        "hidden_findings_total": hidden_total,
    }


@router.post(
    "/preview",
    response_model=ExclusionPreviewOut,
    dependencies=[permission_gate("findings.read")],
)
def preview(body: ExclusionPreviewRequest, session: UnitOfWorkSession):
    """Count recent findings and readable person-closed confirmed-attack cases
    an exclusion would match, without saving or refusing."""
    try:
        return preview_exclusion(
            session,
            entity_keys=body.entity_keys,
            ip=body.ip,
            days=body.days,
        )
    except ExclusionError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.post(
    "",
    response_model=ExclusionOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=_FINDINGS_WRITE,
)
def add_exclusion(
    body: ExclusionCreate,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
):
    """Exclude one IP or a conjunction of 2-8 entity keys. 409 when already active."""
    try:
        return create_exclusion(
            session,
            entity_keys=body.entity_keys,
            ip=body.ip,
            reason=body.reason,
            origin=body.origin,
            origin_ref=body.origin_ref,
            expires_at=body.expires_at,
            created_by=_actor(current_user),
            actor=current_user.principal_id,
        )
    except ExclusionConflict as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e))
    except ExclusionError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.post(
    "/{exclusion_id}/remove", response_model=ExclusionOut, dependencies=_FINDINGS_WRITE
)
def remove(
    exclusion_id: str,
    session: UnitOfWorkSession,
    body: Optional[ExclusionRemove] = None,
    current_user: User = Depends(get_current_user),
):
    """Stop excluding the entry. Already-removed and already-expired rows stay unchanged."""
    try:
        row = remove_exclusion(
            session,
            exclusion_id,
            removed_by=_actor(current_user),
            actor=current_user.principal_id,
            reason=body.reason if body else None,
        )
    except ExclusionError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    if row is None:
        raise HTTPException(status_code=404, detail="Exclusion not found")
    return row
