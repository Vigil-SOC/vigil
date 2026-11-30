"""The Proof Report: a third report on the one Report Record.

Two automatic runs per declared Production Start, trigger ``proof``, at the
first readiness tick at or after the start plus 7 days and plus 30 days. The
run row's ``edition`` (7 or 30) says which: a failed run has no record, and an
edition is "once" when a run row of it exists, finished or not. It is keyed on
the edition alone, so a start moved after the + 7 ran brings no second + 7.
When more than one edition is due on one sweep only the latest runs, and its
record names the skipped one. ``proof_on_demand`` is a person's run, with or
without a start. The sweep calls :func:`consider` under the same lock as Day 1.
"""

from __future__ import annotations

import threading
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

from core.config import is_demo_mode
from core.reporting import production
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
from core.reporting.production import Kind
from core.reporting.production_spend import spend as produce_spend
from core.reporting.production_time import report as time_report
from core.reporting.proof_delivery import delivery
from core.reporting.proof_pairing import produce as produce_pairing
from core.reporting.proof_track_record import track_record
from core.reporting.proof_tuning import produce as produce_tuning_progress
from core.reporting.proof_value import value
from core.storage.models import ReportRecord, ReportRun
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
    ran = [
        edition
        for (edition,) in session.query(ReportRun.edition)
        .filter(ReportRun.trigger == PROOF, ReportRun.edition.isnot(None))
        .all()
    ]
    settled = max(ran, default=0)
    due = [
        edition
        for edition in EDITIONS
        if edition > settled and now >= started + timedelta(days=edition)
    ]
    if not due:
        return None
    edition = max(due)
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
    evidence: dict[str, Any] = {
        "proof": {**facts, "window": {"start": started_at, "end": end}}
    }
    disabled = disabled_module_ids()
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
            evidence[module_id] = track_record(window_end)
        elif module_id == PAIRING.id:
            # Its own windows: each Parallel Run's, not the report's.
            evidence[module_id] = produce_pairing(window_end)
        elif module_id == VALUE.id:
            # Its own window: no start falls back to the latest frozen Parallel Run.
            evidence[module_id] = value(started_at, window_end)
    return {
        "modules": modules,
        "checks": [],
        "evidence": evidence,
        "preface": PREFACE if is_demo_mode() else None,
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
