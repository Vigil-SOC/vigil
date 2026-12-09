"""Source profile — ``GET /api/v1/source-profile``.

What the connected sources send, by data presence over a window, so a client
shows what the data can fill (core/findings/source_profile.py). Gated by
``findings.read``, not ``integrations.read``: every finding reader needs it to
lay out the findings screens. Marked ``x-vigil-beta``: versioned, not yet in
the frozen contract snapshot.
"""

from __future__ import annotations

from typing import Dict, List, Literal, Optional

from fastapi import APIRouter, Query
from pydantic import BaseModel, Field

from core.auth.permissions import permission_gate
from core.findings.source_profile import DEFAULT_WINDOW, source_profile
from core.routing import Auth, RouterMeta

router = APIRouter()
router.dependencies.append(permission_gate("findings.read"))

ROUTER_META = RouterMeta(
    prefix="/api/v1/source-profile",
    tags=["source-profile"],
    auth=Auth.REQUIRED,
)

_BETA = {"openapi_extra": {"x-vigil-beta": True}}

ProfileWindow = Literal["24h", "7d", "30d", "90d", "all"]


class SourceProfileSource(BaseModel):
    data_source: str
    findings: int
    # ISO UTC of the newest finding in the window; null when it sent none.
    last_seen: Optional[str] = None
    # Share of its findings in the window with an anomaly score; null at zero.
    scored_share: Optional[float] = None
    enabled: bool


class SourceProfileCapabilities(BaseModel):
    anomaly_scores: bool = False
    host_entities: bool = False
    user_entities: bool = False
    ip_entities: bool = False
    mitre_techniques: bool = False
    source_evidence: bool = False
    rule_detections: bool = False


class SourceProfileResponse(BaseModel):
    window: ProfileWindow
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    sources: List[SourceProfileSource] = Field(default_factory=list)
    capabilities: SourceProfileCapabilities
    has_any_source: bool


# Plain def: the reads are synchronous, so FastAPI runs them in its threadpool.
@router.get("", response_model=SourceProfileResponse, **_BETA)
def get_source_profile(
    window: ProfileWindow = Query(
        DEFAULT_WINDOW,
        description="Findings created in the last 24h, 7d, 30d or 90d, or all.",
    ),
) -> Dict:
    """Sources with findings in the window, what kinds of data they carry, and
    whether any source is connected at all. ``probe`` and other sources that
    observe Vigil itself are left out."""
    return source_profile(window)
