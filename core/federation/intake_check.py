"""Intake check (#6748): did every upstream alert of a settled hour become a finding?

Each hourly run lists, per enabled federation source whose adapter has
``list_alert_ids`` (CrowdStrike, base and instances), every endpoint alert ID
created in each whole UTC hour that closed between 15 minutes and 24 hours ago.
An ID is received when a finding exists for ``(source data_source, ID)`` or the
source's dedup set marks it. An absent ID below the source's severity floor is
filtered; the rest are built with the adapter's own ``_alert_to_finding`` and
put on the processor queue, as the poller does. One that stores is recovered;
one that does not is missed, by name. One row per source and hour is upserted
into ``intake_checks``; rows are kept 7 days.

Coverage starts at the first hour checked for a source: with no kept rows only
the newest settled hour is checked, so enabling a source backfills nothing.

Read-only toward the vendor. It never writes the cursor, the source row, source
health or the dedup set: a recovered finding's row reads as received next time,
and the findings unique index stops a duplicate if the poller re-reads it.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import text

from core.time import utcnow

logger = logging.getLogger(__name__)

LOCK = 6748  # advisory lock: replicas take turns
HOUR = timedelta(hours=1)
SETTLE = timedelta(minutes=15)  # an hour is first checked this long after it closes
HORIZON = timedelta(hours=24)  # rechecked each run while it closed less than this ago
KEEP = timedelta(days=7)
OVERDUE = timedelta(hours=2)  # two ticks without a check
IDS_KEPT = 100  # per list on a row; the counts stay exact
LOOKUP_BATCH = 500
ACK_TIMEOUT_S = 300.0
BUDGET_S = 900.0  # the whole run; hours past it wait for the next run
GOOD = ("verified", "recovered")


# ---- Hours ------------------------------------------------------------------


def settled_hours(now: datetime) -> List[datetime]:
    """Starts of the whole UTC hours closed SETTLE to HORIZON ago, oldest first."""
    last_end = (now - SETTLE).replace(minute=0, second=0, microsecond=0)
    hours = []
    end = last_end
    while end > now - HORIZON:
        hours.append(end - HOUR)
        end -= HOUR
    return hours[::-1]


def _reason(status: Optional[int]) -> str:
    if status in (401, 403):
        return "auth_failed"
    if status == 429:
        return "rate_limited"
    return "upstream_error"


# ---- Store (blocking; called through asyncio.to_thread) ----------------------


def _kept(source_id: str) -> Tuple[Optional[datetime], Dict[datetime, Set[str]]]:
    """(the source's oldest kept hour, each kept hour's recovered IDs)."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        rows = session.execute(
            text(
                "SELECT window_start, recovered_ids FROM intake_checks "
                "WHERE source_id = :s"
            ),
            {"s": source_id},
        ).all()
    first = min((r.window_start for r in rows), default=None)
    return first, {r.window_start: set(r.recovered_ids or []) for r in rows}


def _stored(data_source: str, ids: List[str]) -> Set[str]:
    """The IDs a finding exists for under ``data_source``; never by ID alone."""
    from core.storage.unit_of_work import unit_of_work

    found: Set[str] = set()
    with unit_of_work() as session:
        for i in range(0, len(ids), LOOKUP_BATCH):
            found.update(
                session.execute(
                    text(
                        "SELECT external_id FROM findings WHERE data_source = :d "
                        "AND external_id = ANY(:ids)"
                    ),
                    {"d": data_source, "ids": ids[i : i + LOOKUP_BATCH]},
                ).scalars()
            )
    return found


def _write(row: Dict[str, Any]) -> None:
    from sqlalchemy.dialects.postgresql import insert

    from core.storage.models import IntakeCheck
    from core.storage.unit_of_work import unit_of_work

    stmt = insert(IntakeCheck).values(**row)
    stmt = stmt.on_conflict_do_update(
        index_elements=["source_id", "window_start"],
        set_={
            k: stmt.excluded[k] for k in row if k not in ("source_id", "window_start")
        },
    )
    with unit_of_work() as session:
        session.execute(stmt)


def expire() -> int:
    """Remove rows of hours older than KEEP; the rows removed."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        return (
            session.execute(
                text("DELETE FROM intake_checks WHERE window_start < :c"),
                {"c": utcnow() - KEEP},
            ).rowcount
            or 0
        )


def _try_lock():
    from core.storage.connection import get_db_manager

    engine = get_db_manager().engine
    if engine is None:
        return None
    conn = engine.connect()
    try:
        got = conn.execute(
            text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK}
        ).scalar()
        conn.commit()
    except Exception:
        conn.close()
        raise
    if got:
        return conn
    conn.close()
    return None


def _unlock(conn: Any) -> None:
    try:
        conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK})
        conn.commit()
    finally:
        conn.close()


def _sources() -> List[tuple]:
    """(adapter, row) per enabled, configured source whose adapter lists IDs."""
    from core.federation import registry, store

    if not store.read_global_settings().get("enabled", True):
        return []
    rows = {r["source_id"]: r for r in store.read_sources(with_health=False)}
    out = []
    for adapter in registry.list_adapters():
        row = rows.get(adapter.name)
        if not (row and row.get("enabled") and hasattr(adapter, "list_alert_ids")):
            continue
        try:
            if adapter.is_configured():
                out.append((adapter, row))
        except Exception:  # noqa: BLE001 - an unreadable config is not configured
            continue
    return out


# ---- One hour ---------------------------------------------------------------


async def _recover(
    adapter: Any, alerts: Iterable[Dict[str, Any]], queue: Optional[asyncio.Queue]
) -> Set[str]:
    """Put each alert's finding on the processor queue; the IDs that stored.

    No dedup set or key on the item: the check never marks one.
    """
    from core.ingestion.ack import new_ack, stored_keys
    from core.integrations.crowdstrike.adapter import _alert_to_finding

    if queue is None:
        return set()
    pending = []
    for alert in alerts:
        finding = _alert_to_finding(alert, getattr(adapter, "_instance", None))
        if finding is None:
            continue
        ack = new_ack()
        await queue.put(
            {
                "type": "finding",
                "source": adapter.name,
                "data": finding,
                "timestamp": utcnow().isoformat(),
                "ack": ack,
            }
        )
        pending.append((finding["external_id"], ack))
    if pending:
        # Not gathered: a timeout must not cancel acks the processor still settles.
        await asyncio.wait([ack for _, ack in pending], timeout=ACK_TIMEOUT_S)
    return set(stored_keys(pending))


async def check_hour(
    adapter: Any,
    row: Dict[str, Any],
    start: datetime,
    queue: Optional[asyncio.Queue],
    earlier: Set[str] = frozenset(),
) -> Dict[str, Any]:
    """Check one hour of one source and return its row (not yet written).

    ``earlier`` is the hour's recovered IDs from a previous check: one now
    stored stays recovered, so a recheck keeps the evidence of the defect.
    """
    from core.federation.adapters._base import severity_passes
    from core.ingestion.dedup import RedisDedupSet
    from core.integrations.crowdstrike.adapter import crowdstrike_severity

    floor = row.get("min_severity")
    out: Dict[str, Any] = {
        "source_id": adapter.name,
        "window_start": start,
        "min_severity": floor,
        "reason": None,
        "upstream": None,
        "stored": None,
        "filtered": None,
        "recovered": None,
        "missed": None,
        "missed_ids": None,
        "recovered_ids": None,
    }

    def cannot(reason: str) -> Dict[str, Any]:
        out["checked_at"] = utcnow()
        return {**out, "state": "could_not_check", "reason": reason}

    ids, complete, status = await adapter.list_alert_ids(start, start + HOUR)
    if ids is None:
        return cannot(_reason(status))
    if not complete:
        return cannot("listing_incomplete")

    received = await asyncio.to_thread(_stored, adapter.data_source, ids)
    absent = [i for i in ids if i not in received]
    if absent:
        dedup = RedisDedupSet(f"federation:{adapter.name}")
        try:
            received |= await dedup.are_processed(absent)  # read only
        finally:
            await dedup.close()
        absent = [i for i in ids if i not in received]

    filtered: Set[str] = set()
    recovered: Set[str] = set()
    if absent:
        alerts, status = await adapter.alert_details(absent)
        if alerts is None:
            return cannot(_reason(status))
        wanted = set(absent)
        eligible = []
        for alert in alerts:
            cid = str(alert.get("composite_id") or "")
            if cid not in wanted:
                continue
            wanted.discard(cid)  # one detail per ID
            if not severity_passes(crowdstrike_severity(alert), floor):
                filtered.add(cid)
            else:
                eligible.append(alert)
        recovered = await _recover(adapter, eligible, queue)
    # Withheld details, an unbuildable alert or a failed store: missed, by name.
    missed = [i for i in absent if i not in filtered and i not in recovered]
    recovered_ids = [
        i for i in ids if i in recovered or (i in earlier and i in received)
    ]
    out.update(
        state="missed" if missed else "recovered" if recovered_ids else "verified",
        checked_at=utcnow(),
        upstream=len(ids),
        stored=len(received - set(recovered_ids)),
        filtered=len(filtered),
        recovered=len(recovered_ids),
        missed=len(missed),
        missed_ids=missed[:IDS_KEPT],
        recovered_ids=recovered_ids[:IDS_KEPT],
    )
    return out


async def _check_source(
    adapter: Any,
    row: Dict[str, Any],
    hours: List[datetime],
    queue: Optional[asyncio.Queue],
    deadline: float,
) -> Dict[str, int]:
    first, earlier = await asyncio.to_thread(_kept, adapter.name)
    # Coverage starts at the first hour checked: the newest, with no rows yet.
    due = [h for h in hours if h >= first] if first else hours[-1:]
    tally: Dict[str, int] = {}
    for start in due:
        if time.monotonic() > deadline:
            break
        result = await check_hour(adapter, row, start, queue, earlier.get(start, set()))
        await asyncio.to_thread(_write, result)
        key = result["reason"] or result["state"]
        tally[key] = tally.get(key, 0) + 1
        if result["state"] == "missed":
            logger.warning(
                "Intake check %s %s: %d alert(s) missed",
                adapter.name,
                start.isoformat(),
                result["missed"],
            )
    return tally


async def run(queue: Optional[asyncio.Queue]) -> Optional[Dict[str, Dict[str, int]]]:
    """Check every due hour of every covered source, under the lock; per source,
    hours by outcome. None when nothing is covered or another replica holds it."""
    try:
        sources = await asyncio.to_thread(_sources)
    except Exception as exc:  # noqa: BLE001 - the next tick asks again
        logger.warning("Intake check not planned: %s", type(exc).__name__)
        return None
    if not sources:
        return None
    conn = await asyncio.to_thread(_try_lock)
    if conn is None:
        return None
    try:
        hours = settled_hours(utcnow())
        deadline = time.monotonic() + BUDGET_S
        # Side by side, so one slow source cannot spend the others' budget.
        results = await asyncio.gather(
            *(_check_source(a, r, hours, queue, deadline) for a, r in sources),
            return_exceptions=True,
        )
        out: Dict[str, Dict[str, int]] = {}
        for (adapter, _), result in zip(sources, results):
            if isinstance(result, BaseException):
                # One source failing does not stop the others; the type only.
                logger.warning(
                    "Intake check of %s failed: %s",
                    adapter.name,
                    type(result).__name__,
                )
                out[adapter.name] = {"error": 1}
            else:
                out[adapter.name] = result
        await asyncio.to_thread(expire)
        return out
    finally:
        await asyncio.to_thread(_unlock, conn)


# ---- Read (the API) -----------------------------------------------------------


def _row(r: Any) -> Dict[str, Any]:
    iso = lambda d: d.isoformat() + "Z" if d else None  # noqa: E731
    return {
        "window_start": iso(r.window_start),
        "window_end": iso(r.window_start + HOUR),
        "state": r.state,
        "reason": r.reason,
        "checked_at": iso(r.checked_at),
        "min_severity": r.min_severity,
        "upstream": r.upstream,
        "stored": r.stored,
        "filtered": r.filtered,
        "recovered": r.recovered,
        "missed": r.missed,
        "missed_ids": r.missed_ids,
        "recovered_ids": r.recovered_ids,
    }


def read_checks(source_id: Optional[str] = None) -> Dict[str, List[Dict[str, Any]]]:
    """Kept rows per source (all, or one), newest first."""
    from core.storage.models import IntakeCheck
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        q = session.query(IntakeCheck)
        if source_id is not None:
            q = q.filter(IntakeCheck.source_id == source_id)
        rows = q.order_by(IntakeCheck.window_start.desc()).all()
        out: Dict[str, List[Dict[str, Any]]] = {}
        for r in rows:
            out.setdefault(r.source_id, []).append(_row(r))
    return out


def summary(
    rows: List[Dict[str, Any]], now: datetime, active: bool = True
) -> Dict[str, Any]:
    """``checked_at``, ``verified_through``, ``overdue`` and the latest
    non-verified hour, from a source's rows newest first. ``active``: the source
    is collecting now; a paused one is not overdue."""
    through = None
    expect = None
    for r in reversed(rows):  # oldest first; stop at the first gap or bad hour
        if r["state"] not in GOOD or (expect and r["window_start"] != expect):
            break
        through = expect = r["window_end"]
    checked = max((r["checked_at"] for r in rows), default=None)
    latest = next((r for r in rows if r["state"] != "verified"), None)
    if latest:
        latest = {k: v for k, v in latest.items() if not k.endswith("_ids")}
    return {
        "checked_at": checked,
        "verified_through": through,
        "overdue": active
        and checked is not None
        and datetime.fromisoformat(checked.rstrip("Z")) < now - OVERDUE,
        "latest_unverified": latest,
    }
