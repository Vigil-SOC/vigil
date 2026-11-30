"""Parallel Run: the record and its controls (#5465).

A run is the days in which Vigil works the live alerts beside the team's
analysts. Its row holds only times; ``state`` is worked out from them and
``now`` on every read, never stored:

- ``open``: before ``planned_end``;
- ``grace``: from ``planned_end`` to the cut-off, ``GRACE`` after it;
- ``waiting_for_tickets``: past the cut-off, not frozen;
- ``frozen``: ``frozen_at`` set.

One run may be unfrozen at a time (a partial unique index backs the check).
A run freezes ``without_tickets`` on a control, or ``tickets`` when every one of
its sources has had its tickets arrive (``record_arrival``, called by the file
upload and by the connected pull). It shares no code with
``core.detections.engagements``.
"""

from __future__ import annotations

import logging
import math
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from core.integrations import health
from core.integrations.readiness import _ALERT_KINDS
from core.reporting.day1 import PASS, _iso
from core.reporting.production import _service_check, _source_check, _triage_check
from core.storage.config_service import get_config_service
from core.storage.models import ParallelRun, ParallelRunArrival, ParallelRunPull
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
        # The sources whose tickets have arrived.
        "arrived": sorted(a.source for a in row.arrivals),
        # The connected pull's tries; ``failure`` is None when the last one worked.
        "pulls": [
            {"source": p.source, "tried_at": _iso(p.tried_at), "failure": p.failure}
            for p in sorted(row.pulls, key=lambda p: p.source)
        ],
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
    notify_frozen(after)
    return after


def set_aside_reason(
    started_at: datetime, planned_end: datetime, created: Optional[datetime]
) -> Optional[str]:
    """Why a ticket made at ``created`` (vendor time) is outside the run, or None.

    The window is ``started_at`` to ``planned_end`` in UTC, ends included. Shared
    with the pairing (#5469).
    """
    if created is None:
        return "no_creation_time"
    return None if started_at <= naive_utc(created) <= planned_end else "outside_window"


def naive_utc(when: datetime) -> datetime:
    """UTC without a zone, as this schema stores times; a naive time is taken as UTC."""
    if when.tzinfo is None:
        return when
    return when.astimezone(timezone.utc).replace(tzinfo=None)


def upload_refusal(view: Optional[dict[str, Any]], source: str) -> Optional[str]:
    """Why tickets for ``source`` cannot arrive for this run now, or None."""
    if view is None:
        return "No such Parallel Run."
    if view["state"] == FROZEN:
        return (
            "This Parallel Run is already frozen; its tickets are no longer accepted."
        )
    if view["state"] != WAITING:
        return (
            f"The analysts' tickets are accepted once the run is past its cut-off, "
            f"{_say(view['cutoff'])}, when Vigil's side is fixed."
        )
    if source not in view["sources"]:
        picks = ", ".join(view["sources"]) or "none"
        return (
            f"'{source}' is not one of this run's sources. Pick one of: {picks}."
            if source
            else f"Name the source these tickets came from. Pick one of: {picks}."
        )
    return None


def record_arrival(
    run_id: str,
    source: str,
    user_id: str,
    store: Callable[[Session, ParallelRun], dict[str, Any]],
) -> dict[str, Any]:  # {"run": the run's view, "counts": what store returned}
    """Record that ``source``'s tickets arrived, and freeze if every source has.

    ``store`` writes the source's rows (replacing any from an earlier arrival) in
    this transaction and returns the counts to keep. The run row is locked, so two
    arrivals cannot both miss the last source. Used by the file upload and, later,
    the connected pull.
    """
    now = utcnow()
    with unit_of_work() as session:
        row = _locked(session, run_id)
        before = _view(row, now)
        refusal = upload_refusal(before, source)
        if refusal:
            raise Rejected(refusal)
        counts = store(session, row)
        arrival = session.get(ParallelRunArrival, (run_id, source))
        if arrival is None:
            session.add(
                ParallelRunArrival(
                    run_id=run_id, source=source, arrived_at=now, counts=counts
                )
            )
        else:
            arrival.arrived_at, arrival.counts = now, counts
        session.flush()
        session.expire(row, ["arrivals"])
        if set(row.sources or []) <= {a.source for a in row.arrivals}:
            row.frozen_at = now
            row.freeze_reason = "tickets"
        after = _view(row, now)
    if after["state"] == FROZEN:
        _audit(
            user_id,
            "update",
            run_id,
            before,
            after,
            "Parallel Run frozen with the tickets",
        )
        notify_frozen(after)
    return {"run": after, "counts": counts}


def notify_frozen(view: dict[str, Any]) -> None:
    """One link-only notice to ``platform.write`` holders that a run froze, unless an
    automatic Proof edition is still due: that report will include it. Best-effort."""
    from core.auth.permissions import holders
    from core.platform import notices
    from core.reporting import proof

    try:
        if proof.automatic_due():
            return
        message = (
            f"The Parallel Run of {_say(view['started_at'])} to {_say(view['planned_end'])}"
            " is frozen. Run the Proof Report to include it."
        )
        for principal in holders("platform.write"):
            notices.notify(
                principal,
                proof.KIND.notice_kind,
                "A Parallel Run is frozen",
                message,
                link="/report?kind=proof",
            )
    except Exception:  # noqa: BLE001 - the freeze is already stored
        logger.warning("The Parallel Run freeze notice was not sent", exc_info=True)


def delete_tickets(run_id: str, user_id: str) -> dict[str, Any]:
    """Remove a run's ticket rows. Unfrozen, the arrivals go too, so the freeze needs
    the upload again; frozen, only the arrival counts stay. Memory and history are not touched.
    """
    from core.storage.models import ParallelRunTicket

    now = utcnow()
    with unit_of_work() as session:
        row = _locked(session, run_id)
        removed = (
            session.query(ParallelRunTicket)
            .filter(ParallelRunTicket.run_id == run_id)
            .delete(synchronize_session=False)
        )
        if row.frozen_at is None:
            session.query(ParallelRunArrival).filter(
                ParallelRunArrival.run_id == run_id
            ).delete(synchronize_session=False)
            session.expire(row, ["arrivals"])
            # A pulled source is not pulled again on its own: offer the Retry.
            session.query(ParallelRunPull).filter(
                ParallelRunPull.run_id == run_id
            ).update({"failure": "The tickets were deleted."})
            session.expire(row, ["pulls"])
        view = _view(row, now)
    _audit(
        user_id,
        "delete",
        run_id,
        None,
        {"removed": removed},
        "Parallel Run tickets deleted",
    )
    return {"removed": removed, "run": view}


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
