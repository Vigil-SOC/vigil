"""Parallel Run: the record and its controls (#5465).

A run is the days in which Vigil works the live alerts beside the team's
analysts. Its row holds only times; ``state`` is worked out from them and
``now`` on every read, never stored:

- ``open``: before ``planned_end``;
- ``grace``: from ``planned_end`` to the cut-off, ``GRACE`` after it;
- ``waiting_for_tickets``: past the cut-off, not frozen;
- ``frozen``: ``frozen_at`` set.

One run may be unfrozen at a time (a partial unique index backs the check).
This module only freezes ``without_tickets``; ``tickets`` is set by the ticket
import. It shares no code with ``core.detections.engagements``.
"""

from __future__ import annotations

import logging
import math
import uuid
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy.exc import IntegrityError

from core.integrations import health
from core.integrations.readiness import _ALERT_KINDS
from core.reporting.day1 import PASS, _iso
from core.reporting.production import _service_check, _source_check, _triage_check
from core.storage.config_service import get_config_service
from core.storage.models import ParallelRun
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

GRACE = timedelta(hours=24)
MIN_DAYS, MAX_DAYS, DEFAULT_DAYS = 1, 60, 7
LENGTH_RULE = f"The length must be a whole number of days, {MIN_DAYS} to {MAX_DAYS}."
EXIT = "Freeze without the tickets"
_CONFIG_TYPE = "parallel_run"
_DAY = timedelta(days=1)

OPEN, GRACE_STATE, WAITING, FROZEN = "open", "grace", "waiting_for_tickets", "frozen"


class Rejected(Exception):
    """A control this server will not carry out. ``detail`` names the reason."""

    def __init__(self, detail: str, status: int = 400) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status = status


def cutoff(planned_end: datetime) -> datetime:
    return planned_end + GRACE


def state_of(row: ParallelRun, now: datetime) -> str:
    if row.frozen_at is not None:
        return FROZEN
    if now < row.planned_end:
        return OPEN
    return GRACE_STATE if now < cutoff(row.planned_end) else WAITING


def _view(row: ParallelRun, now: datetime) -> dict[str, Any]:
    return {
        "run_id": row.run_id,
        "state": state_of(row, now),
        "started_at": _iso(row.started_at),
        "planned_end": _iso(row.planned_end),
        "cutoff": _iso(cutoff(row.planned_end)),
        "length_days": row.length_days,
        "sources": list(row.sources or []),
        "started_by": row.started_by,
        "frozen_at": _iso(row.frozen_at),
        "freeze_reason": row.freeze_reason,
    }


def read(run_id: str) -> Optional[dict[str, Any]]:
    """One run with its derived state, or None."""
    now = utcnow()
    with unit_of_work() as session:
        row = session.get(ParallelRun, run_id)
        return _view(row, now) if row is not None else None


def unfrozen() -> Optional[dict[str, Any]]:
    """The run that is open, in grace or waiting for its tickets, or None."""
    now = utcnow()
    with unit_of_work() as session:
        row = session.query(ParallelRun).filter(ParallelRun.frozen_at.is_(None)).first()
        return _view(row, now) if row is not None else None


def latest() -> Optional[dict[str, Any]]:
    """The newest run of any state, or None."""
    now = utcnow()
    with unit_of_work() as session:
        row = session.query(ParallelRun).order_by(ParallelRun.started_at.desc()).first()
        return _view(row, now) if row is not None else None


def latest_frozen() -> Optional[dict[str, Any]]:
    """The newest frozen run, or None."""
    now = utcnow()
    with unit_of_work() as session:
        row = (
            session.query(ParallelRun)
            .filter(ParallelRun.frozen_at.isnot(None))
            .order_by(ParallelRun.started_at.desc())
            .first()
        )
        return _view(row, now) if row is not None else None


def start_refusal(state: dict) -> Optional[str]:
    """Why a run cannot start on this install, or None. Only a pass on all three allows it."""
    for check in (_service_check(state), _triage_check(), _source_check(state)):
        if check["outcome"] != PASS:
            return f"Not available: no live triage. Reason: {check['reason']}"
    return None


def alert_sources() -> list[str]:
    """The ids of the switched-on alert sources."""
    return [
        row["source_id"]
        for row in health.collect()
        if row["switched_on"] and row["kind"] in _ALERT_KINDS
    ]


def check_length(days: Any) -> int:
    if (
        isinstance(days, bool)
        or not isinstance(days, int)
        or not MIN_DAYS <= days <= MAX_DAYS
    ):
        raise Rejected(LENGTH_RULE)
    return days


def _say(when: Any) -> str:
    """A time for a sentence: ``30 Nov 18:55 UTC``. Takes a datetime or its ISO form."""
    if isinstance(when, str):
        when = datetime.fromisoformat(when.rstrip("Z"))
    return f"{when.day} {when:%b %H:%M} UTC"


def blocked(view: dict[str, Any]) -> Rejected:
    """The refusal for a start while ``view`` is not frozen."""
    when = {
        OPEN: f"is still open until {_say(view['planned_end'])}",
        GRACE_STATE: f"has ended and is in its grace period until {_say(view['cutoff'])}",
        WAITING: "is waiting for the analysts' tickets",
    }[view["state"]]
    exit_ = (
        f"{EXIT} to end it."
        if view["state"] == WAITING
        else f"End it early if needed, then {EXIT.lower()} once its cut-off ({_say(view['cutoff'])}) passes."
    )
    return Rejected(
        f"A Parallel Run that began {_say(view['started_at'])} {when} and is not frozen. {exit_}"
    )


def start(
    days: Any, sources: list[str], user_id: str, principal_id: str
) -> dict[str, Any]:
    """Start a run now. ``sources`` is the switched-on alert sources, read by the caller."""
    days = check_length(days)
    now = utcnow()
    try:
        with unit_of_work() as session:
            row = (
                session.query(ParallelRun)
                .filter(ParallelRun.frozen_at.is_(None))
                .first()
            )
            if row is not None:
                raise blocked(_view(row, now))
            row = ParallelRun(
                run_id=str(uuid.uuid4()),
                started_at=now,
                planned_end=now + days * _DAY,
                length_days=days,
                sources=sources,
                started_by=principal_id,
            )
            session.add(row)
            session.flush()
            view = _view(row, now)
    except IntegrityError:
        # A concurrent start won the one-unfrozen index.
        current = unfrozen()
        if current is None:
            raise
        raise blocked(current) from None
    _audit(user_id, "create", view["run_id"], None, view, "Parallel Run started")
    return view


def _locked(session: Any, run_id: str) -> ParallelRun:
    row = (
        session.query(ParallelRun)
        .filter(ParallelRun.run_id == run_id)
        .with_for_update()
        .one_or_none()
    )
    if row is None:
        raise Rejected("No such Parallel Run.", 404)
    return row


def end_early(run_id: str, user_id: str) -> dict[str, Any]:
    """End an open run now; its length and cut-off follow."""
    now = utcnow()
    with unit_of_work() as session:
        row = _locked(session, run_id)
        before = _view(row, now)
        if before["state"] != OPEN:
            raise Rejected("Only an open Parallel Run can end early.")
        if now <= row.started_at:
            raise Rejected("A Parallel Run cannot end at or before its start.")
        row.planned_end = now
        row.length_days = max(MIN_DAYS, math.ceil((now - row.started_at) / _DAY))
        after = _view(row, now)
    _audit(user_id, "update", run_id, before, after, "Parallel Run ended early")
    return after


def extend(run_id: str, days: Any, user_id: str) -> dict[str, Any]:
    """Set a longer total length, counted from the start. Only before the cut-off."""
    days = check_length(days)
    now = utcnow()
    with unit_of_work() as session:
        row = _locked(session, run_id)
        before = _view(row, now)
        if before["state"] not in (OPEN, GRACE_STATE):
            raise Rejected("A Parallel Run past its cut-off cannot be extended.")
        end = row.started_at + days * _DAY
        if end <= row.planned_end:
            raise Rejected(
                f"{days} day{'' if days == 1 else 's'} is not longer than its {row.length_days}. "
                "Use End early to shorten it."
            )
        row.planned_end = end
        row.length_days = days
        after = _view(row, now)
    _audit(user_id, "update", run_id, before, after, "Parallel Run extended")
    return after


def freeze_without_tickets(run_id: str, user_id: str) -> dict[str, Any]:
    """Freeze a run past its cut-off without the analysts' tickets."""
    now = utcnow()
    with unit_of_work() as session:
        row = _locked(session, run_id)
        before = _view(row, now)
        if before["state"] == FROZEN:
            raise Rejected("This Parallel Run is already frozen.")
        if before["state"] != WAITING:
            raise Rejected(
                f"It cannot be frozen before its cut-off ({_say(before['cutoff'])}), "
                "when Vigil's side is fixed."
            )
        row.frozen_at = now
        row.freeze_reason = "without_tickets"
        after = _view(row, now)
    _audit(
        user_id,
        "update",
        run_id,
        before,
        after,
        "Parallel Run frozen without the tickets",
    )
    return after


def _audit(
    user_id: str, action: str, run_id: str, old: Any, new: Any, reason: str
) -> None:
    """Record a control. Best-effort: the change is already stored."""
    try:
        get_config_service(user_id=user_id).record_audit(
            config_type=_CONFIG_TYPE,
            config_key=_CONFIG_TYPE,
            action=action,
            old_value=old,
            new_value=new,
            change_reason=reason,
        )
    except Exception:  # noqa: BLE001
        logger.warning(
            "Could not write the Parallel Run audit entry for %s", run_id, exc_info=True
        )
