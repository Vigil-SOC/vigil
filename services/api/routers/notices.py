"""The signed-in person's notices and live conditions, behind the console's bell."""

import asyncio
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from core.auth.permissions import HIDE_SCOPE_KEY, KNOWN_SCOPE_KEY, covered
from core.cases.case_access import readable
from core.cases.case_brief import case_values
from core.platform import notices
from core.routing import Auth, RouterMeta
from core.storage.models import User
from services.api.middleware.auth import get_current_active_user

router = APIRouter()

ROUTER_META = RouterMeta(prefix="/api/notices", tags=["notices"], auth=Auth.REQUIRED)


# The cases a hidden reader's bell names whose values are read, at most.
_KNOWN_CASES = 20


def _hidden(request: Request, listing: Dict[str, Any]) -> Dict[str, Any]:
    """A hidden reader's bell is hidden at the reply edge (#6999). A notice's
    prose may repeat its case's or alert's title, so the readable cases the
    notices link to are its known values too."""
    if request.scope.get(HIDE_SCOPE_KEY):
        cases = {
            case
            for n in [*listing.get("notices", []), *listing.get("earlier", [])]
            for case in parse_qs(urlparse(n.get("link") or "").query).get("case", [])
        }
        request.scope[KNOWN_SCOPE_KEY] = [
            value
            for case in sorted(cases)[:_KNOWN_CASES]
            if readable(case)
            for value in asyncio.run(case_values(case, run_content=False))
        ]
    return listing


class NoticesReadRequest(BaseModel):
    """Which notices to mark read: ``ids``, or all of the person's own."""

    ids: Optional[List[int]] = Field(default=None, max_length=1000)
    all: bool = False


# Built per reader: a hidden-identity person's bell is hidden at the reply edge.
@router.get("")
@covered(hides=True)
def get_notices(request: Request, user: User = Depends(get_current_active_user)):
    """This person's notices (unread first, a few read ones after) and the live conditions."""
    return _hidden(request, notices.listing(user))


@router.post("/read")
@covered(hides=True)
def read_notices(
    body: NoticesReadRequest,
    request: Request,
    user: User = Depends(get_current_active_user),
):
    """Marks this person's own notices read; returns the listing."""
    if body.all == (body.ids is not None):
        raise HTTPException(status_code=422, detail="Send ids or all, not both.")
    return _hidden(request, notices.mark_read(user, None if body.all else body.ids))
