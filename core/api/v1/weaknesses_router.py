"""Weaknesses — versioned contract surface (``/api/v1/weaknesses``, #7381).

What a ``weakness_test`` tool proved on a listed target, stored with each
state's time and source (``core/detections/weaknesses.py``). Read only, under
``findings.read``.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from core.auth.permissions import permission_gate
from core.detections import weaknesses
from core.routing import Auth, RouterMeta

router = APIRouter()
router.dependencies.append(permission_gate("findings.read"))

ROUTER_META = RouterMeta(
    prefix="/api/v1/weaknesses",
    tags=["weaknesses"],
    auth=Auth.REQUIRED,
)


class Weakness(BaseModel):
    id: str
    tool: str
    weakness_id: str
    # The listed test target: a hostname or an agent: Entity Key.
    target: str
    title: Optional[str] = None
    change: Optional[str] = None
    steps: List[Dict[str, Any]]
    # proven, blocked, fixed, closed, reopened or unknown.
    state: str
    # [{state, at, source}], oldest first; the source a run id or an act id.
    history: List[Dict[str, Any]]
    case_id: Optional[str] = None
    act_ids: List[str]
    engagement_id: Optional[str] = None
    first_proven_at: str
    last_tested_at: str


class WeaknessList(BaseModel):
    weaknesses: List[Weakness]
    count: int


@router.get("", response_model=WeaknessList)
def list_weaknesses(
    target: Optional[str] = Query(None, description="One listed target, ignoring case"),
    state: Optional[str] = Query(None, description="One state"),
    limit: int = Query(weaknesses.PAGE_DEFAULT, ge=1, le=weaknesses.PAGE_MAX),
):
    try:
        return weaknesses.list_weaknesses(target=target, state=state, limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
