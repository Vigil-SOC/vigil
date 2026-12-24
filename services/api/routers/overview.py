"""Overview read for the console: arrivals, outcomes, agents, and the feed."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from core.auth.current_user import get_current_user
from core.auth.permissions import (
    HIDE_SCOPE_KEY,
    KNOWN_SCOPE_KEY,
    covered,
    missing_permission,
    permission_gate,
)
from core.findings.overview import alert_values, overview_alert, overview_payload
from core.routing import Auth, RouterMeta
from core.storage.models import User

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["overview"],
    auth=Auth.REQUIRED,
)


def _know_alerts(request: Request, finding_ids: list) -> None:
    """A hidden reader's feed titles name their alerts' values with no field beside them (#6998)."""
    if request.scope.get(HIDE_SCOPE_KEY):
        request.scope[KNOWN_SCOPE_KEY] = alert_values(finding_ids)


# Both handlers are plain def: their reads are synchronous SQLAlchemy, so FastAPI
# runs them in its threadpool. As async def every poll held the event loop, and
# every other request with it, for the length of the read.
@router.get("/overview")
@covered(hides=True)
def get_overview(
    request: Request,
    range: Literal["today", "24h", "all"] = Query("today"),
    user: User = Depends(get_current_user),
):
    """Arrivals, outcome nodes, agent rows, and the latest findings. Polled.

    ``range`` bounds arrivals and outcomes to the UTC day, the last 24 hours
    (``window_start``/``window_end`` name it), or not at all.

    A missing read leaves that part empty and names the permission. The keys
    stay arrays: the console calls ``feed.find``. The open-now line is not
    bounded by ``range``.
    """
    payload = overview_payload(range=range)
    missing = []
    line = payload.get("open_now")
    if missing_permission(user.user_id, "findings.read"):
        payload["arrivals"] = []
        payload["outcomes"] = []
        payload["feed"] = []
        if isinstance(line, dict):
            line["last_alert_at"] = None
            line["last_alert_denied"] = True
        missing.append("findings.read")
    if missing_permission(user.user_id, "automation.read"):
        payload["agents"] = []
        if isinstance(line, dict):
            line["last_run_ended_at"] = None
            line["last_run_denied"] = True
        missing.append("automation.read")
    # Agreement scores case closures: the same reads as the analytics agreement block.
    elif missing_permission(user.user_id, "cases.read") or missing_permission(
        user.user_id, "platform.read"
    ):
        for agent in payload["agents"]:
            agent["agreement"] = None
    if missing_permission(user.user_id, "ai_decisions.read"):
        if isinstance(line, dict):
            line["needs_you"] = None
            line["needs_you_denied"] = True
        missing.append("ai_decisions.read")
    if missing_permission(user.user_id, "cases.read"):
        if isinstance(line, dict):
            line["working"] = None
            line["idle"] = None
            line["restricted_not_counted"] = None
            line["cases_denied"] = True
        missing.append("cases.read")
    if missing:
        payload["missing"] = missing
    _know_alerts(request, [item.get("finding_id") for item in payload["feed"]])
    return payload


@router.get(
    "/overview/alerts/{finding_id}",
    dependencies=[permission_gate("findings.read")],
)
@covered(hides=True)
def get_overview_alert(request: Request, finding_id: str):
    """One alert in the feed item's shape, including noise-marked and older ones."""
    item = overview_alert(finding_id)
    if item is None:
        raise HTTPException(status_code=404, detail=f"Alert {finding_id} not found.")
    _know_alerts(request, [finding_id])
    return item
