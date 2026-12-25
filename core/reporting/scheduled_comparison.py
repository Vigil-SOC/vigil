"""Scheduled model comparisons (#6078).

In the site's daily window (``compare.window``, off by default), Vigil starts at
most one comparison: the investigation assignment at its saved effort as the
baseline, and up to three models from the comparison picker's list whose newest
succeeded result is missing, older than ``AGREEMENT_WINDOW`` or marked old. It
starts through the same ``begin`` and ``drive`` a person's start uses, named
Vigil, and stops through ``stop`` when the window ends. The daemon calls
:func:`tick` whether or not the supervisory model is on.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import httpx
from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from core.intent import COMPARE_STORE, parse_window
from core.llm.defaults import EFFORT_LEVELS
from core.reporting.investigation_replay import (
    LIVE,
    Candidate,
    _mark_old,
    _sweep,
    begin,
    drive,
    stop,
)
from core.response.ceiling import AGREEMENT_WINDOW
from core.storage.config_service import get_config_service
from core.storage.models import InvestigationReplay, LLMProviderConfig
from core.storage.unit_of_work import unit_of_work
from core.supervisory.store import VIGIL
from core.time import utcnow

logger = logging.getLogger(__name__)

# The last window's outcome, for the AI models panel. Written (and audited)
# once per window and outcome, so a quiet window does not fill the trail.
STATUS_STORE = "model_comparison.scheduled"
WINDOW_ENDED = "the scheduled window ended"
MAX_SCHEDULED = 3
STARTED, NOTHING_OLD, RUNNING = "started", "nothing_old", "running"

# After "nothing old", look again (a newly pulled model) no sooner than this.
REPLAN = timedelta(minutes=15)

# Drives this process started; held so the event loop does not drop them.
_drives: set[asyncio.Task] = set()


def read_window() -> Optional[tuple[int, int]]:
    """The stored window; raises when the store cannot be read."""
    stored = get_config_service().read_system_config(COMPARE_STORE) or {}
    return parse_window(stored.get("window"))


def opened(window: Optional[tuple[int, int]], now: datetime) -> Optional[datetime]:
    """When the window holding ``now`` opened, or None outside one. A window
    whose end is before its start crosses midnight."""
    if window is None:
        return None
    start, end = window
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    minute = now.hour * 60 + now.minute
    if start < end:
        inside = start <= minute < end
        return midnight + timedelta(minutes=start) if inside else None
    if minute >= start:
        return midnight + timedelta(minutes=start)
    if minute < end:
        return midnight - timedelta(days=1) + timedelta(minutes=start)
    return None


def _lock(db: Session) -> None:
    # begin's own lock; re-entrant within the transaction, so the check below
    # and the start are one step across replicas.
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('investigation_replay'))"))


def _iso(at: datetime) -> str:
    # Stamped UTC, so the console does not read it as local time.
    return at.replace(tzinfo=timezone.utc).isoformat()


# Each comparison Vigil started, at its begin: the earliest of its rows, since
# a candidate's row takes a later start when it is claimed.
_BEGUN = (
    select(
        InvestigationReplay.comparison_id,
        func.min(InvestigationReplay.started_at).label("begun"),
    )
    .where(InvestigationReplay.started_by == VIGIL)
    .group_by(InvestigationReplay.comparison_id)
)


def _started_since(db: Session, since: datetime) -> bool:
    """Vigil started a comparison in this window: read from the kept rows, so
    it holds across daemon restarts and replicas."""
    begun = _BEGUN.subquery()
    return (
        db.scalar(select(begun.c.comparison_id).where(begun.c.begun >= since).limit(1))
        is not None
    )


def _note(
    db: Session, since: datetime, outcome: str, comparison_id: Optional[str] = None
) -> None:
    """Record the window's outcome, once per window and outcome."""
    service = get_config_service(VIGIL)
    held = service.read_system_config(STATUS_STORE) or {}
    if held.get("window_opened") == _iso(since) and held.get("outcome") == outcome:
        return
    reason = {
        STARTED: f"Vigil started scheduled model comparison {comparison_id}",
        NOTHING_OLD: "Scheduled model comparison: no model's evidence is missing or old",
        RUNNING: "Scheduled model comparison: a comparison is already running",
    }[outcome]
    # The start's audit entry: one that is not written rolls the start back.
    if not service.set_system_config(
        key=STATUS_STORE,
        value={
            "window_opened": _iso(since),
            "at": _iso(utcnow()),
            "outcome": outcome,
            "comparison_id": comparison_id,
        },
        description="The last scheduled model comparison window's outcome",
        config_type="model_comparison",
        change_reason=reason,
        session=db,
    ):
        raise RuntimeError(f"{STATUS_STORE} not written")


def end_outside(since: Optional[datetime]) -> list[str]:
    """Stop Vigil's live comparisons the current window does not hold."""
    ended = []
    with unit_of_work() as db:
        live = db.execute(
            _BEGUN.having(func.bool_or(InvestigationReplay.status.in_(LIVE)).is_(True))
        ).all()
        for comparison_id, first in live:
            if since is None or first < since:
                stop(db, comparison_id, WINDOW_ENDED)
                ended.append(comparison_id)
    return ended


def _gate(since: datetime) -> Optional[str]:
    """None when a start may be tried; else why not."""
    held = get_config_service().read_system_config(STATUS_STORE) or {}
    if (
        held.get("window_opened") == _iso(since)
        and held.get("outcome") == NOTHING_OLD
        and datetime.fromisoformat(held["at"]).replace(tzinfo=None) > utcnow() - REPLAN
    ):
        return NOTHING_OLD
    with unit_of_work() as db:
        _lock(db)
        if _started_since(db, since):
            return "done"
        if _sweep(db, utcnow()):
            _note(db, since, RUNNING)
            return RUNNING
    return None


def _baseline() -> Optional[Candidate]:
    """The investigation assignment (its own row, else chat_default's) at its
    saved effort, as the panel preselects it; else the default provider's."""
    from core.llm.providers.registry import get_registry

    registry = get_registry()
    assignments = registry.get_all_assignments()
    row = assignments.get("investigation") or assignments.get("chat_default")
    if row is not None:
        effort = (row.settings or {}).get("effort")
        return Candidate(
            row.provider_id,
            row.model_id,
            effort if effort in EFFORT_LEVELS else None,
            baseline=True,
        )
    resolved = registry.resolve_model_for_component("investigation", assignments)
    return Candidate(*resolved, baseline=True) if resolved else None


def _evidence(pairs: set[tuple[str, str]], now: datetime) -> dict[tuple, Any]:
    """Per (provider, model): None when no succeeded result, else the newest's
    start when it is past the agreement window or marked old, else False."""
    with unit_of_work() as db:
        rows = (
            db.query(InvestigationReplay)
            .filter(
                InvestigationReplay.status == "succeeded",
                InvestigationReplay.model_id.in_({m for _, m in pairs}),
            )
            .order_by(InvestigationReplay.id.desc())
            .all()
        )
        newest: dict[tuple[str, str], InvestigationReplay] = {}
        for r in rows:
            newest.setdefault((r.provider_id, r.model_id), r)
        held = [
            {
                "id": r.id,
                "provider_id": r.provider_id,
                "model_id": r.model_id,
                "model_digest": r.model_digest,
                "vigil_version": r.vigil_version,
                "started_at": r.started_at,
            }
            for r in newest.values()
        ]
        _mark_old(db, held)
    out: dict[tuple, Any] = {pair: None for pair in pairs}
    for p in held:
        pair = (p["provider_id"], p["model_id"])
        if pair in out:
            aged = p["started_at"] < now - AGREEMENT_WINDOW
            out[pair] = p["started_at"] if aged or p["old"] else False
    return out


async def plan(now: datetime) -> Optional[list[Candidate]]:
    """Baseline first, then up to MAX_SCHEDULED candidates at the model's own
    effort, as the picker adds them; empty when nothing is missing or old, None
    when there is no active baseline. The models are the picker's
    (GET /api/ai/models) on active providers, at the baseline's class or nearer."""
    from core.llm import residency
    from core.llm.providers.registry import get_registry
    from core.supervisory.model_record import class_rank

    base = await asyncio.to_thread(_baseline)
    if base is None:
        return None
    models = await get_registry().list_available_models()
    try:
        gateway = await residency.gateway_residency()
    except Exception as exc:  # noqa: BLE001 -- gateway rows then read unknown
        logger.warning("gateway not read for scheduled comparisons: %s", exc)
        gateway = None

    def classes() -> dict[str, str]:
        with unit_of_work() as db:
            return {
                p.provider_id: residency.row_residency(p, gateway).cls
                for p in db.query(LLMProviderConfig).filter(
                    LLMProviderConfig.is_active.is_(True)
                )
            }

    cls = await asyncio.to_thread(classes)
    if base.provider_id not in cls:
        return None
    here = cls[base.provider_id]

    def near(provider_id: str) -> bool:
        # An unknown class is nothing to compare against: its own provider only.
        there = cls.get(provider_id)
        if there is None:
            return False
        if provider_id == base.provider_id:
            return True
        known = "unknown" not in (here, there)
        return known and class_rank(there) <= class_rank(here)

    pairs = {
        (m.provider_id, m.model_id)
        for m in models
        if not m.deprecated and near(m.provider_id)
    }
    mine = (base.provider_id, base.model_id)
    found = await asyncio.to_thread(_evidence, pairs | {mine}, now)
    # Missing evidence before old, then oldest first.
    need = sorted(
        (p for p in pairs - {mine} if found[p] is not False),
        key=lambda p: (found[p] is not None, found[p] or datetime.min, p),
    )[:MAX_SCHEDULED]
    if not need and found[mine] is False:
        return []
    return [base] + [Candidate(pid, mid) for pid, mid in need]


def _start(since: datetime, candidates: list[Candidate]) -> Optional[tuple]:
    with unit_of_work() as db:
        _lock(db)
        if _started_since(db, since):
            return None
        if not candidates:
            _note(db, since, NOTHING_OLD)
            return None
        try:
            public, cases, planned = begin(db, candidates, VIGIL)
        except HTTPException as exc:
            if exc.status_code != 409:
                raise
            _note(db, since, RUNNING)
            return None
        _note(db, since, STARTED, public["comparison_id"])
        return public["comparison_id"], cases, planned


async def _drive(comparison_id: str, cases: list, planned: list) -> None:
    # The daemon's own agent client, as the use case check drives.
    async with httpx.AsyncClient(timeout=None) as client:
        await drive(client, comparison_id, cases, planned)


async def tick() -> Optional[str]:
    """One scheduler pass: stop what the window no longer holds, then start at
    most one comparison per window. STARTED when it started one, else None;
    a window's other outcomes are in STATUS_STORE."""
    now = utcnow()
    since = opened(await asyncio.to_thread(read_window), now)
    ended = await asyncio.to_thread(end_outside, since)
    if ended:
        logger.info("Stopped scheduled model comparison(s) %s: %s", ended, WINDOW_ENDED)
    if since is None:
        return None
    if await asyncio.to_thread(_gate, since) is not None:
        return None
    candidates = await plan(now)
    if candidates is None:
        logger.warning("Scheduled model comparison: no active investigation model")
        return None
    started = await asyncio.to_thread(_start, since, candidates)
    if started is None:
        return None
    comparison_id, cases, planned = started
    task = asyncio.create_task(_drive(comparison_id, cases, planned))
    _drives.add(task)
    task.add_done_callback(_drives.discard)
    logger.info(
        "Vigil started scheduled model comparison %s: %s",
        comparison_id,
        ", ".join(f"{c.provider_id}/{c.model_id}" for c in candidates),
    )
    return STARTED


def status() -> dict[str, Any]:
    """The window, when Vigil last started one, and the last window's outcome."""
    service = get_config_service()
    stored = service.read_system_config(COMPARE_STORE) or {}
    held = service.read_system_config(STATUS_STORE) or {}
    with unit_of_work() as db:
        last = db.execute(
            _BEGUN.order_by(func.min(InvestigationReplay.started_at).desc()).limit(1)
        ).first()
    return {
        "window": stored.get("window") or "",
        "last_started_at": _iso(last[1]) if last else None,
        "last_comparison_id": last[0] if last else None,
        "last_window": (
            {
                "opened": held.get("window_opened"),
                "at": held.get("at"),
                "outcome": held.get("outcome"),
                "comparison_id": held.get("comparison_id"),
            }
            if held.get("outcome")
            else None
        ),
    }
