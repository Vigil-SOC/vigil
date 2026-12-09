"""Overview read for the console: arrivals, outcomes, agents, and the feed."""

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from core.auth.current_user import get_current_user
from core.auth.permissions import missing_permission, permission_gate
from core.findings.overview import overview_alert, overview_payload
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.storage.score_floor import INCLUDE_UNSCORED_TEXT, SCORE_FLOOR_TEXT

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["overview"],
    auth=Auth.REQUIRED,
)


# Both handlers are plain def: their reads are synchronous SQLAlchemy, so FastAPI
# runs them in its threadpool. As async def every poll held the event loop, and
# every other request with it, for the length of the read.
@router.get("/overview")
def get_overview(
    range: Literal["today", "24h", "all"] = Query("today"),
    min_anomaly_score: Optional[float] = Query(None, description=SCORE_FLOOR_TEXT),
    include_unscored: bool = Query(True, description=INCLUDE_UNSCORED_TEXT),
    user: User = Depends(get_current_user),
):
    """Arrivals, outcome nodes, agent rows, and the latest findings. Polled.

    ``range`` bounds arrivals and outcomes to the UTC day, the last 24 hours
    (``window_start``/``window_end`` name it), or not at all. A score floor
    bounds the same counts and the feed.

    A missing read leaves that part empty and names the permission. The keys
    stay arrays: the console calls ``feed.find``.
    """
    payload = overview_payload(
        range=range,
        min_anomaly_score=min_anomaly_score,
        include_unscored=include_unscored,
    )
    missing = []
    if missing_permission(user.user_id, "findings.read"):
        payload["arrivals"] = []
        payload["outcomes"] = []
        payload["feed"] = []
        missing.append("findings.read")
    if missing_permission(user.user_id, "automation.read"):
        payload["agents"] = []
        missing.append("automation.read")
    if missing:
        payload["missing"] = missing
    return payload


@router.get(
    "/overview/alerts/{finding_id}",
    dependencies=[permission_gate("findings.read")],
)
def get_overview_alert(finding_id: str):
    """One alert in the feed item's shape, including noise-marked and older ones."""
    item = overview_alert(finding_id)
    if item is None:
        raise HTTPException(status_code=404, detail=f"Alert {finding_id} not found.")
    return item
