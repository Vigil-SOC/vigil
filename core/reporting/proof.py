"""The Proof Report: a third report on the one Report Record.

Two automatic runs per declared Production Start, trigger ``proof``, at the
first readiness tick at or after the start plus 7 days and plus 30 days. The
run row's ``edition`` (7 or 30) says which: a failed run has no record, and an
edition is "once" when a run row of it exists, finished or not. It is keyed on
the edition alone, so a start moved after the + 7 ran brings no second + 7.
When more than one edition is due on one sweep only the latest runs, and its
record names the skipped one. The + 7 edition waits for an unfrozen Parallel
Run (:func:`_waits`), and every record lists the runs frozen since the previous
one. ``proof_on_demand`` is a person's run, with or without a start. The sweep calls :func:`consider` under the same lock as Day 1.
"""

from __future__ import annotations

import threading
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

from core.config import is_demo_mode
from core.reporting import parallel_run, production
from core.reporting.checks import (
    DELIVERY,
    HISTORY_CAPPED,
    PAIRING,
    PROOF_30_ONLY,
    PROOF_MODULES,
    SPEND,
    TIME,
    TRACK_RECORD,
    TUNING_PROGRESS,
    VALUE,
)
from core.reporting.day1 import (
    LOCK,
    PREFACE,
    PROOF,
    PROOF_ON_DEMAND,
    _append_capped,
    _clear,
    _insert_record,
    _insert_start,
    _iso,
    _parse,
)
from core.reporting.day1 import abandon as day1_abandon
from core.reporting.day1 import producing_ids
from core.reporting.enablement import disabled_module_ids
from core.reporting.parallel_run_pull import SWEEP_SECONDS, UNFINISHED, pullable_sources
from core.reporting.production import Kind
from core.reporting.production_spend import spend as produce_spend
from core.reporting.production_time import report as time_report
from core.reporting.proof_delivery import delivery
from core.reporting.proof_pairing import produce as produce_pairing
from core.reporting.proof_track_record import track_record
from core.reporting.proof_tuning import produce as produce_tuning_progress
from core.reporting.proof_value import value
from core.storage.models import ParallelRun, ReportRecord, ReportRun
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

EDITIONS = (7, 30)
KIND = Kind(
    PROOF,
    PROOF_ON_DEMAND,
    "proof",
    "proof_report",
    "Proof Report",
    "A Proof Report is ready.",
)
_SKIPPED = (
    "The + {later} edition was also due on this sweep, so only it ran."
    " The start was declared or moved back, or the install was late."
)

_guard = threading.Lock()
# The facts a run was started with, kept until the record is written.
_pending: dict[str, dict[str, Any]] = {}


# The + 7 edition waits for a Parallel Run no longer than this after the start.
WAIT_DAYS = 8
_IN_PROGRESS = "in progress, not final"
_WAITING = "waiting for the analysts' tickets"


def _ran(session: Session) -> list[int]:
    return [
        edition
        for (edition,) in session.query(ReportRun.edition)
        .filter(ReportRun.trigger == PROOF, ReportRun.edition.isnot(None))
        .all()
    ]


def automatic_due() -> bool:
    """Whether an automatic edition is still to come for the declared start."""
    if _parse(production.read()["started_at"]) is None:
        return False
    with unit_of_work() as session:
        return max(_ran(session), default=0) < max(EDITIONS)


def _waits(session: Session, started: datetime, now: datetime) -> bool:
    """Whether the + 7 edition holds for a Parallel Run: an unfrozen run whose cut-off
    is by start + 8 days, until that cut-off has passed and every source that is pulled
    has been tried once. A pull still in flight (UNFINISHED and younger than one sweep
    interval, perhaps on another replica) is not yet tried. A source that arrives by
    upload is never waited for."""
    limit = started + timedelta(days=WAIT_DAYS)
    if now >= limit:
        return False
    for run in session.query(ParallelRun).filter(ParallelRun.frozen_at.is_(None)):
        if parallel_run.cutoff(run.planned_end) > limit:
            continue
        if now < parallel_run.cutoff(run.planned_end):
            return True
        in_flight = now - timedelta(seconds=SWEEP_SECONDS)
        tried = {
            p.source
            for p in run.pulls
            if not (p.failure == UNFINISHED and p.tried_at > in_flight)
        } | {a.source for a in run.arrivals}
        if any(s not in tried for s in pullable_sources(list(run.sources or []))):
            return True
    return False


def consider(
    session: Session, now: Optional[datetime] = None
) -> Optional[tuple[str, str]]:
    """Start the one automatic run this tick owes, or nothing.

    The caller holds the advisory lock and commits. Due editions are computed
    from the declared start in force. An edition at or before one that already
    has a run row is settled. Of the rest, only the latest runs.
    """
    now = now or utcnow()
    declared = production.read()
    started = _parse(declared["started_at"])
    if started is None:
        return None
    settled = max(_ran(session), default=0)
    due = [
        edition
        for edition in EDITIONS
        if edition > settled and now >= started + timedelta(days=edition)
    ]
    if not due:
        return None
    edition = max(due)
    if edition == 7 and _waits(session, started, now):
        return None
    skipped = [
        {
            "edition": earlier,
            "due_at": _iso(started + timedelta(days=earlier)),
            "reason": _SKIPPED.format(later=edition),
        }
        for earlier in due
        if earlier != edition
    ]
    run_id = _insert_start(session, PROOF, None, now, edition)
    _remember(
        run_id,
        {"started_at": declared["started_at"], "edition": edition, "skipped": skipped},
    )
    return run_id, PROOF


def begin_on_demand(actor_id: str) -> str:
    """Insert an on-demand start under the sweep's lock. The caller writes the record.

    With no start declared the run still happens; its sections read "not in
    production yet".
    """
    declared = production.read()
    now = utcnow()
    run_id: Optional[str] = None
    try:
        with unit_of_work() as session:
            session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": LOCK})
            run_id = _insert_start(session, PROOF_ON_DEMAND, actor_id, now)
            _remember(
                run_id,
                {"started_at": declared["started_at"], "edition": None, "skipped": []},
            )
        return run_id
    except Exception:
        if run_id is not None:
            abandon(run_id)
        raise


def abandon(run_id: str) -> None:
    """The start did not commit. It is not running."""
    _forget(run_id)
    day1_abandon(run_id)


def finish(run_id: str, trigger: str, actor_id: Optional[str]) -> str:
    """Build the record for a committed start and insert it."""
    try:
        facts = _forget(run_id)
        with unit_of_work() as session:
            run = session.get(ReportRun, run_id)
            window_end = run.started_at if run is not None else utcnow()
            edition = run.edition if run is not None else None
        # A restart between the start and the record loses the skipped note only.
        if facts is None:
            facts = {
                "started_at": production.read()["started_at"],
                "edition": edition,
                "skipped": [],
            }
        built = build(facts, window_end)
        return _insert_record(run_id, trigger, actor_id, built)
    finally:
        _clear(run_id)


def build(facts: dict[str, Any], window_end: datetime) -> dict[str, Any]:
    """The Proof set that is switched on. Each module covers the start in force to now."""
    started_at = facts["started_at"]
    end = _iso(window_end)
    runs = parallel_runs(window_end)
    evidence: dict[str, Any] = {
        "proof": {
            **facts,
            "window": {"start": started_at, "end": end},
            "parallel_runs": runs,
        }
    }
    disabled = disabled_module_ids()
    # The one list of runs, paired once, before the track record and value read it.
    pairing = None
    if PAIRING.id not in disabled:
        ids = [r["run_id"] for r in runs["frozen"]]
        if runs["not_final"] is not None:
            ids.append(runs["not_final"]["run_id"])
        pairing = produce_pairing(
            ids, window_end, None if runs["frozen"] else lambda: _last_shown(window_end)
        )
        _mark_before_start(pairing, started_at)
    modules: list[str] = []
    for module_id in PROOF_MODULES:
        if module_id in disabled:
            continue
        if module_id in PROOF_30_ONLY and facts.get("edition") == 7:
            continue
        if module_id == HISTORY_CAPPED.id:
            _append_capped(modules, evidence, disabled)
            continue
        modules.append(module_id)
        if module_id == TUNING_PROGRESS.id:
            evidence[module_id] = produce_tuning_progress(evidence)
        elif module_id == TIME.id:
            evidence[module_id] = time_report({"start": started_at, "end": end})
        elif module_id == SPEND.id:
            evidence[module_id] = produce_spend(started_at, window_end)
        elif module_id == DELIVERY.id:
            evidence[module_id] = delivery(window_end)
        elif module_id == TRACK_RECORD.id:
            evidence[module_id] = track_record(window_end, pairing)
        elif module_id == PAIRING.id:
            # Its own windows: each Parallel Run's, not the report's.
            evidence[module_id] = pairing
        elif module_id == VALUE.id:
            # Its own window: no start falls back to the latest frozen Parallel Run.
            evidence[module_id] = value(started_at, window_end, pairing)
    return {
        "modules": modules,
        "checks": [],
        "evidence": evidence,
        "preface": PREFACE if is_demo_mode() else None,
    }


def _mark_before_start(pairing: Any, started_at: Optional[str]) -> None:
    """Label each run that began before the start in force. Worked out per report, never stored on the run."""
    start = _parse(started_at)
    if start is None or not isinstance(pairing, dict):
        return
    for run in pairing.get("runs") or []:
        began = _parse((run.get("window") or {}).get("start"))
        if began is not None and began < start:
            run["before_start"] = _iso(start)


def _last_shown(window_end: datetime) -> Optional[dict[str, Any]]:
    """With no run frozen since the previous Proof run: the latest frozen run and the
    Proof record that first showed it. None when no run has frozen."""
    with unit_of_work() as session:
        run = (
            session.query(ParallelRun)
            .filter(
                ParallelRun.frozen_at.isnot(None), ParallelRun.frozen_at <= window_end
            )
            .order_by(ParallelRun.frozen_at.desc(), ParallelRun.started_at.desc())
            .first()
        )
        if run is None:
            return None
        shown = (
            session.query(ReportRecord.recorded_at)
            .join(ReportRun, ReportRecord.run_id == ReportRun.run_id)
            .filter(
                ReportRun.trigger.in_(KIND.triggers),
                ReportRun.started_at >= run.frozen_at,
                ReportRun.started_at < window_end,
            )
            .order_by(ReportRun.started_at)
            .first()
        )
        return {
            "run_id": run.run_id,
            "window": {"start": _iso(run.started_at), "end": _iso(run.planned_end)},
            "shown_at": _iso(shown[0]) if shown is not None else None,
        }


def _run_facts(run: ParallelRun) -> dict[str, Any]:
    """A run with its own window, for the record. Never pooled with another's."""
    return {
        "run_id": run.run_id,
        "window": {"start": _iso(run.started_at), "end": _iso(run.planned_end)},
        "cutoff": _iso(parallel_run.cutoff(run.planned_end)),
        "sources": list(run.sources or []),
        "arrived": sorted(a.source for a in run.arrivals),
        "frozen_at": _iso(run.frozen_at),
        "freeze_reason": run.freeze_reason,
    }


def parallel_runs(window_end: datetime) -> dict[str, Any]:
    """Every run frozen since the previous Proof run began, and the run not yet frozen.

    ``frozen`` is each with its own window. ``not_final`` is the unfrozen run, marked
    "in progress, not final" (open or in its grace period) or "waiting for the
    analysts' tickets"; the next report after its freeze lists it.
    """
    with unit_of_work() as session:
        previous = (
            session.query(ReportRun.started_at)
            .join(ReportRecord, ReportRecord.run_id == ReportRun.run_id)
            .filter(
                ReportRun.trigger.in_(KIND.triggers), ReportRun.started_at < window_end
            )
            .order_by(ReportRun.started_at.desc())
            .first()
        )
        frozen = session.query(ParallelRun).filter(
            ParallelRun.frozen_at.isnot(None), ParallelRun.frozen_at <= window_end
        )
        if previous is not None:
            frozen = frozen.filter(ParallelRun.frozen_at > previous[0])
        open_run = (
            session.query(ParallelRun)
            .filter(
                ParallelRun.frozen_at.is_(None), ParallelRun.started_at <= window_end
            )
            .first()
        )
        not_final = None
        if open_run is not None:
            waiting = (
                parallel_run.state_of(open_run, window_end) == parallel_run.WAITING
            )
            not_final = {
                **_run_facts(open_run),
                "label": _WAITING if waiting else _IN_PROGRESS,
            }
        return {
            "frozen": [_run_facts(r) for r in frozen.order_by(ParallelRun.started_at)],
            "not_final": not_final,
        }


def status() -> dict[str, Any]:
    """The Production line's shape, with a failed run cleared by a later record."""
    body = production.status(KIND)
    running = producing_ids()
    with unit_of_work() as session:
        latest = (
            session.query(ReportRecord.recorded_at)
            .filter(ReportRecord.trigger.in_(KIND.triggers))
            .order_by(ReportRecord.recorded_at.desc())
            .first()
        )
        open_runs = (
            session.query(ReportRun)
            .outerjoin(ReportRecord, ReportRecord.run_id == ReportRun.run_id)
            .filter(
                ReportRecord.record_id.is_(None),
                ReportRun.trigger.in_(KIND.triggers),
            )
            .order_by(ReportRun.started_at.desc())
            .all()
        )
        body["incomplete_since"] = next(
            (
                _iso(row.started_at)
                for row in open_runs
                if row.run_id not in running
                and (latest is None or row.started_at > latest[0])
            ),
            None,
        )
    return body


def _remember(run_id: str, facts: dict[str, Any]) -> None:
    with _guard:
        _pending[run_id] = facts


def _forget(run_id: str) -> Optional[dict[str, Any]]:
    with _guard:
        return _pending.pop(run_id, None)
