"""
Analytics API - Provides SOC metrics and AI-driven insights

This module exposes analytics data including:
- Key SOC metrics (findings, cases, response times)
- Time series data for trends
- Severity distributions
- AI-powered insights and recommendations
"""

import asyncio
import logging
from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool

from core.auth.permissions import (
    missing_permission,
    permission_gate,
    require_permission,
)
from core.config import is_demo_mode
from core.findings.demo_reads import load_demo
from core.reporting.ai_insights_service import AIInsightsService
from core.reporting.analytics_service import (
    calculate_metrics,
    collect_insights_inputs,
    count_distinct_sources,
    get_affected_entities,
    get_agent_agreement,
    get_attack_time_heatmap,
    get_cost_breakdown,
    get_cost_calls,
    get_mitre_technique_distribution,
    get_severity_distribution,
    get_time_series_data,
    get_top_alert_sources,
)
from core.reporting.demo_analytics import demo_analytics
from core.routing import Auth, OptionalUnitOfWorkSession, RouterMeta, UnitOfWorkSession
from core.storage.models import User
from core.threat_intel.mitre_lookup import get_time_range

logger = logging.getLogger(__name__)

router = APIRouter()
# Gated route by route: GET /analytics reads findings (findings.read), and its
# case aggregates only for a caller who may read cases; the rest are
# platform.read.
PLATFORM_READ = [permission_gate("platform.read")]

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["analytics"],
    auth=Auth.REQUIRED,
)
ai_insights_service = AIInsightsService()


@router.get("/analytics/agreement", dependencies=PLATFORM_READ)
def get_analytics_agreement(
    time_range: str = Query("7d", pattern="^(24h|7d|30d|all)$"),
    *,
    db: UnitOfWorkSession,
) -> Dict[str, Any]:
    """The agent_agreement block of GET /analytics, alone.

    For the screens that read only this block, so they do not pay for the
    findings aggregations.
    """
    start_time, end_time = get_time_range(time_range)
    return get_agent_agreement(db, start_time, end_time)


@router.get("/analytics")
def get_analytics(
    time_range: str = Query("7d", pattern="^(24h|7d|30d|all)$"),
    *,
    db: OptionalUnitOfWorkSession,
    user: User = Depends(require_permission("findings.read")),
) -> Dict[str, Any]:
    """Findings analytics for the time range: totals, trend, severity, sources,
    entities, the day-and-hour heatmap and techniques.

    The case aggregates (``metrics.totalCases`` and the other case metrics,
    each bucket's ``cases``) need ``cases.read`` as well; ``agent_agreement``
    needs both ``cases.read`` and ``platform.read``. Without a permission, its
    fields are null and ``missing`` names the absent permissions. In demo mode
    the payload is worked out from the demo rows, with no database open.
    """
    cases_read = missing_permission(user.user_id, "cases.read", db) is None
    platform_read = missing_permission(user.user_id, "platform.read", db) is None
    agreement_read = cases_read and platform_read
    if is_demo_mode():
        findings, cases = load_demo()
        payload = demo_analytics(findings, cases, time_range, cases_read=cases_read)
    elif db is None:
        raise HTTPException(status_code=503, detail="The database is not open")
    else:
        payload = _analytics(db, time_range, cases_read, agreement_read)
    missing = []
    if not cases_read:
        missing.append("cases.read")
    if not platform_read:
        missing.append("platform.read")
    if missing:
        payload["missing"] = missing
    return payload


def _analytics(
    db, time_range: str, cases_read: bool, agreement_read: bool
) -> Dict[str, Any]:
    start_time, end_time = get_time_range(time_range)
    prev_start = start_time - (end_time - start_time)
    # NOTE: AI insights are intentionally NOT generated here — they are
    # served from an in-memory cache via GET /analytics/insights so this
    # endpoint returns fast and never blocks on the Claude API.
    return {
        "metrics": calculate_metrics(
            db, start_time, end_time, prev_start, start_time, cases=cases_read
        ),
        "timeSeriesData": get_time_series_data(
            db, start_time, end_time, time_range, cases=cases_read
        ),
        "severityDistribution": get_severity_distribution(db, start_time, end_time),
        "topSources": get_top_alert_sources(db, start_time, end_time),
        "distinctSources": count_distinct_sources(db, start_time, end_time),
        "affectedEntities": get_affected_entities(db, start_time, end_time),
        "attackHeatmap": get_attack_time_heatmap(db, start_time, end_time),
        "mitreTechniques": get_mitre_technique_distribution(db, start_time, end_time),
        # The investigation's verdict against the closure, for closures in the window
        "agent_agreement": (
            get_agent_agreement(db, start_time, end_time) if agreement_read else None
        ),
    }


# Time ranges whose insights inputs are being collected right now.
_COLLECTING: set[str] = set()


@router.get("/analytics/insights", dependencies=PLATFORM_READ)
async def get_analytics_insights(
    time_range: str = Query("7d", pattern="^(24h|7d|30d|all)$"),
    *,
    db: UnitOfWorkSession,
) -> Dict[str, Any]:
    """Return cached AI insights for the given time_range.

    Always returns immediately. If the cache is empty or stale, kicks off a
    background regeneration so the next poll will see fresh data. Callers
    should display ``insights`` as-is and show a staleness indicator when
    ``is_stale`` is true or ``generated_at`` is null.
    """
    cached = ai_insights_service.get_cached_insights(time_range)

    if time_range in _COLLECTING:
        cached["generating"] = True
    should_refresh = (
        cached["generated_at"] is None or cached["is_stale"]
    ) and not cached["generating"]

    if should_refresh:
        # The collection no longer holds the event loop, so a second request for
        # the range can arrive while it runs; without this it would collect too.
        _COLLECTING.add(time_range)
        try:
            metrics, time_series = await run_in_threadpool(
                collect_insights_inputs, db, time_range
            )
            asyncio.create_task(
                ai_insights_service.trigger_regeneration(
                    metrics=metrics,
                    time_series=time_series,
                    time_range=time_range,
                )
            )
            cached["generating"] = True
        except Exception as e:
            logger.warning(f"Could not schedule insights regeneration: {e}")
        finally:
            _COLLECTING.discard(time_range)

    return cached


# ---------------------------------------------------------------------------
# LLM cost analytics (GH #84 — Phase 1 Measurement)
# ---------------------------------------------------------------------------


@router.get("/analytics/cost", dependencies=PLATFORM_READ)
def get_cost_analytics(
    time_range: str = Query("7d", pattern="^(24h|7d|30d|all)$"),
    start: Optional[datetime] = Query(None),
    end: Optional[datetime] = Query(None),
    *,
    db: UnitOfWorkSession,
) -> Dict[str, Any]:
    """Spend over every model call in the window (#5905).

    Agent-run spend from the ledger plus the router's per-call rows: totals, by
    model, by caller, and cost, failed calls and per-request time over the window.
    ``start``/``end`` override ``time_range``.
    """
    return get_cost_breakdown(db, time_range, start, end)


@router.get("/analytics/cost/calls", dependencies=PLATFORM_READ)
def get_cost_calls_list(
    time_range: str = Query("7d", pattern="^(24h|7d|30d|all)$"),
    start: Optional[datetime] = Query(None),
    end: Optional[datetime] = Query(None),
    caller: Optional[str] = Query(None, max_length=120),
    source: Optional[str] = Query(None, pattern="^(run|call)$"),
    outcome: Optional[str] = Query(None, pattern="^(ok|failed|stopped|not_recorded)$"),
    model: Optional[str] = Query(None, max_length=200),
    limit: int = Query(50, ge=1, le=200),
    *,
    db: UnitOfWorkSession,
) -> Dict[str, Any]:
    """The newest model calls in the window: their facts, error and requests.

    No input or reply. ``source`` is ``run`` (the agent ledger) or ``call``.
    """
    return get_cost_calls(
        db, time_range, start, end, caller, source, outcome, model, limit
    )
