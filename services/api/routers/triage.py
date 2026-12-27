"""Read-only Triage queue. Nothing on this router writes."""

from datetime import date
from typing import Any, Dict, Literal, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from core.auth.permissions import (
    HIDE_SCOPE_KEY,
    KNOWN_SCOPE_KEY,
    covered,
    permission_gate,
)
from core.findings.overview import alert_values
from core.reporting.analytics_service import get_finding_calls
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.site import UnknownZone
from services.api.triage_read import triage_payload

router = APIRouter()
router.dependencies.append(permission_gate("findings.read"))

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["triage"],
    auth=Auth.REQUIRED,
)


# Plain def: the read is synchronous, so FastAPI runs it in its threadpool
# instead of on the event loop.
@router.get("/triage")
@covered(hides=True)
def get_triage(
    request: Request,
    kind: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    range: Literal["today", "24h", "all"] = Query("today"),
    drawn: Optional[date] = Query(
        None,
        description="Only alerts whose dismissal was drawn for a check on this UTC day (#7061). Not bounded by when the alert arrived.",
    ),
    by: Optional[Literal["agents", "people"]] = Query(
        None,
        description="Only alerts now dismissed by agents (a run, or triage itself) or by people. `period` (or `range`, when no period is named) then bounds when they were dismissed, not when the alert arrived.",
    ),
    zone: Optional[str] = Query(
        None,
        description="Only alerts the declared site places in this zone (#7207). An undeclared zone answers 422.",
    ),
    overruled: bool = Query(
        False,
        description="Only alerts an agent dismissed (a run's noise mark, or triage itself) that a person then undid or rescued, read from the audit trail and kept whatever became of the alert since. Where the trail cannot say whose dismissal it was, there is no row; `overruled.history_starts` says where it begins. `period` then bounds when the person overruled it.",
    ),
    period: Optional[Literal["24h", "7d", "30d"]] = Query(
        None,
        description="With `by` or `overruled`: back from now, replacing `range` for that list. `since` and `until` (UTC dates) name two dates instead. None named: `range` bounds it as before.",
    ),
    since: Optional[date] = None,
    until: Optional[date] = None,
):
    """Intake rows, ranking inputs, and the strip. Polled.

    Reads the tables directly. ``_get_orchestrator()`` is a second process
    whose queue is never this one.
    """
    # Encoded here, in the threadpool: a returned dict goes through
    # jsonable_encoder on the event loop, which is slow at 200 rows.
    try:
        payload = triage_payload(
            kind=kind or None,
            source=source or None,
            state=state or None,
            range=range,
            drawn=drawn,
            by=by,
            zone=zone or None,
            overruled=overruled,
            period=period,
            since=since,
            until=until,
        )
    except UnknownZone as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    # Titles and descriptions name their alerts' values with no field beside them.
    if request.scope.get(HIDE_SCOPE_KEY):
        request.scope[KNOWN_SCOPE_KEY] = alert_values(
            [row.get("finding_id") for row in payload.get("rows") or []]
        )
    return JSONResponse(payload)


@router.get("/triage/{finding_id}/calls")
def get_triage_calls(
    finding_id: str,
    limit: int = Query(50, ge=1, le=200),
    *,
    db: UnitOfWorkSession,
) -> Dict[str, Any]:
    """Every model call triage made for one alert, newest first (#5906).

    Read when a row is expanded, never by the poll. The facts of each call and its
    error, and its masked input (kept 30 days, or ``input_gone`` saying why not);
    never its reply. An attempt that never reached a model has no
    row here and stays on the verdict as ``ai_triage_error``.
    """
    return get_finding_calls(db, finding_id, limit)
