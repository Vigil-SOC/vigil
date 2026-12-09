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
from typing import Any, Dict, Optional, Tuple

from fastapi import APIRouter, HTTPException, Query
from fastapi.concurrency import run_in_threadpool

from core.auth.permissions import permission_gate
from core.reporting.ai_insights_service import AIInsightsService
from core.reporting.analytics_service import (
    analytics_window,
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
    time_series_key,
)
from core.reporting.score_analytics import score_analytics
from core.routing import Auth, RouterMeta, UnitOfWorkSession

logger = logging.getLogger(__name__)

router = APIRouter()
router.dependencies.append(permission_gate("platform.read"))

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["analytics"],
    auth=Auth.REQUIRED,
)
ai_insights_service = AIInsightsService()


_RANGE = "^(24h|7d|30d|90d|all)$"
_FROM = Query(None, alias="from", description="ISO start; overrides the range.")
_TO = Query(None, alias="to", description="ISO end; overrides the range.")


def _window(
    time_range: str, start: Optional[datetime], end: Optional[datetime]
) -> Tuple[datetime, datetime, str]:
    start_time, end_time, unit = analytics_window(time_range, start, end)
    if end_time <= start_time:
        raise HTTPException(status_code=422, detail="'from' must be before 'to'.")
    return start_time, end_time, unit


@router.get("/analytics/agreement")
def get_analytics_agreement(
    time_range: str = Query("7d", pattern=_RANGE),
    start: Optional[datetime] = _FROM,
    end: Optional[datetime] = _TO,
    *,
    db: UnitOfWorkSession,
) -> Dict[str, Any]:
    """The agent_agreement block of GET /analytics, alone.

    For the screens that read only this block, so they do not pay for the
    findings aggregations.
    """
    start_time, end_time, _ = _window(time_range, start, end)
    return get_agent_agreement(db, start_time, end_time)


@router.get("/analytics")
def get_analytics(
    time_range: str = Query("7d", pattern=_RANGE),
    start: Optional[datetime] = _FROM,
    end: Optional[datetime] = _TO,
    *,
    db: UnitOfWorkSession,
) -> Dict[str, Any]:
    """
    Get comprehensive analytics data for the specified time range.

    Args:
        time_range: Time range for analytics ('24h', '7d', '30d', '90d', 'all')
        start, end: ``from``/``to`` ISO timestamps; either overrides the range
        db: Database session

    Returns:
        Dictionary containing metrics, time series data, distributions, and AI insights
    """
    start_time, end_time, unit = _window(time_range, start, end)
    custom = start is not None or end is not None

    # Get previous period for comparison
    period_duration = end_time - start_time
    prev_start = start_time - period_duration

    # Calculate key metrics
    metrics = calculate_metrics(db, start_time, end_time, prev_start, start_time)

    # Get time series data
    time_series = get_time_series_data(
        db, start_time, end_time, time_series_key(time_range, unit, custom)
    )

    # Get severity distribution
    severity_dist = get_severity_distribution(db, start_time, end_time)

    # Get top sources, and how many sent findings at all
    top_sources = get_top_alert_sources(db, start_time, end_time)
    distinct_sources = count_distinct_sources(db, start_time, end_time)

    # Get affected entities/devices
    affected_entities = get_affected_entities(db, start_time, end_time)

    # Get attack time heatmap
    attack_heatmap = get_attack_time_heatmap(db, start_time, end_time)

    # Get MITRE technique distribution
    mitre_techniques = get_mitre_technique_distribution(db, start_time, end_time)

    # The investigation's verdict against the closure, for closures in the window
    agent_agreement = get_agent_agreement(db, start_time, end_time)

    # NOTE: AI insights are intentionally NOT generated here — they are
    # served from an in-memory cache via GET /analytics/insights so this
    # endpoint returns fast and never blocks on the Claude API.
    return {
        "range": time_range,
        "window_start": start_time.isoformat() + "Z",
        "window_end": end_time.isoformat() + "Z",
        "metrics": metrics,
        "timeSeriesData": time_series,
        "severityDistribution": severity_dist,
        "topSources": top_sources,
        "distinct_sources": distinct_sources,
        "affectedEntities": affected_entities,
        "attackHeatmap": attack_heatmap,
        "mitreTechniques": mitre_techniques,
        "agent_agreement": agent_agreement,
    }


@router.get("/analytics/scores", dependencies=[permission_gate("findings.read")])
def get_score_analytics(
    time_range: str = Query("7d", alias="range", pattern=_RANGE),
    data_source: Optional[str] = Query(None, max_length=50),
    start: Optional[datetime] = _FROM,
    end: Optional[datetime] = _TO,
    *,
    db: UnitOfWorkSession,
) -> Dict[str, Any]:
    """Anomaly scores of findings created in the window, from any scoring source.

    A 20-bin histogram, median and p99 per hour (windows up to two days) or
    day, the count and share of scored findings at or above each threshold
    0.05 … 0.95, and per source how many findings carry a score. Reads
    ``findings.read`` on top of the router's ``platform.read``: the figures
    describe findings.
    """
    start_time, end_time, unit = _window(time_range, start, end)
    return score_analytics(
        db,
        time_range=time_range,
        start=start_time,
        end=end_time,
        unit=unit,
        data_source=data_source or None,
    )


# Time ranges whose insights inputs are being collected right now.
_COLLECTING: set[str] = set()


@router.get("/analytics/insights")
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


@router.get("/analytics/cost")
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


@router.get("/analytics/cost/calls")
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
