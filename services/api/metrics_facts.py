"""Reads each metrics endpoint's listed metrics onto its Integration Health record.

One loop for the ``metrics-endpoint`` integration and every instance of it,
each with its own URL and interval. It wakes every 15 s, the shortest interval
allowed, and an instance is read when its last read, kept or failed, is at
least 0.9 intervals old. Runs on every replica. No transaction is open across a read:
per instance a short one takes a try-lock on it, re-checks it is due and stamps
the attempt, so another replica sees it as not due; the read then runs on its
own, up to four at a time, and the result is recorded after. A success writes
``facts`` as a lookup stamps one; a failed read leaves ``facts`` and adds one to
the failure run.
"""

from __future__ import annotations

import asyncio
import logging
import zlib
from datetime import datetime, timedelta
from typing import Any, Dict, Set

from sqlalchemy import text

from core.federation.error_kind import kind_of
from core.integrations._base.config import resolve
from core.integrations.integration_bridge_service import INSTANCE_OF, base_of
from core.integrations.metrics_endpoint import client
from core.integrations.metrics_endpoint.descriptor import METRICS_ENDPOINT
from core.storage import source_health
from core.storage.models import IntegrationConfig, SourceHealth
from core.storage.schemas.base import _iso_utc
from core.storage.source_health import _locked
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

BASE = METRICS_ENDPOINT.id
WAKE_SECONDS = client.MIN_INTERVAL
FIRST_READ_SECONDS = 20
CONCURRENCY = 4
# Advisory lock key, with a hash of the instance id. Distinct from 4874 and 5071.
LOCK = 5653


async def run() -> None:
    await asyncio.sleep(FIRST_READ_SECONDS)
    slots = asyncio.Semaphore(CONCURRENCY)
    reading: Set[str] = set()
    tasks: Set[asyncio.Task] = set()
    try:
        while True:
            try:
                configs = await asyncio.to_thread(_enabled)
            except Exception:  # noqa: BLE001 - the next pass tries again
                logger.exception("Metrics endpoint list failed to read")
                configs = {}
            for iid, config in configs.items():
                if iid in reading:
                    continue
                reading.add(iid)
                task = asyncio.create_task(_one(iid, config, slots))
                task.add_done_callback(
                    lambda t, i=iid: (tasks.discard(t), reading.discard(i))
                )
                tasks.add(task)
            await asyncio.sleep(WAKE_SECONDS)
    finally:
        for task in tasks:
            task.cancel()


def _enabled() -> Dict[str, Dict[str, Any]]:
    """Each switched-on, configured instance's resolved settings (a worker thread)."""
    with unit_of_work() as session:
        rows = session.query(
            IntegrationConfig.integration_id, IntegrationConfig.config
        ).filter(IntegrationConfig.enabled.is_(True))
        ids = [
            i
            for i, cfg in rows
            if i == BASE
            or (base_of(i) == BASE and (cfg or {}).get(INSTANCE_OF) == BASE)
        ]
    out = {}
    for iid in ids:
        config = resolve(METRICS_ENDPOINT, iid)
        # not configured yet: nothing to read, and not a failure
        if config.get("url") and config.get("metric_names"):
            out[iid] = config
    return out


async def _one(iid: str, config: Dict[str, Any], slots: asyncio.Semaphore) -> None:
    try:
        async with slots:
            # Before the claim: settings saved after this reset the record, and
            # a result of the old ones is then dropped.
            started = utcnow()
            if not await asyncio.to_thread(_claim, iid, client.interval_of(config)):
                return
            # Read after the claim, so a wait for a slot never reads old settings.
            config = await asyncio.to_thread(resolve, METRICS_ENDPOINT, iid)
            interval = client.interval_of(config)
            try:
                samples = await client.read(config)
            except Exception as exc:  # noqa: BLE001 - a failed read is the record's
                message = (
                    str(exc)
                    if isinstance(exc, client.MetricsError)
                    else f"the endpoint could not be read ({type(exc).__name__})"
                )
                await asyncio.to_thread(_failed, iid, message, kind_of(exc), started)
                return
            facts = {
                "collected_at": _iso_utc(started),
                "interval_seconds": interval,
                "samples": samples,
            }
            await asyncio.to_thread(_kept, iid, facts, started)
    except Exception:  # noqa: BLE001 - the next pass tries again
        logger.exception("Metrics endpoint read of %s failed to run", iid)


def _present(iid: str, started: datetime) -> bool:
    """False when the instance was removed, or its record reset, since the read
    started: the result is the old settings', and recording it would bring back
    a deleted record."""
    with unit_of_work() as session:
        if session.get(IntegrationConfig, iid) is None:
            return False
    reset_at = (source_health.read(iid) or {}).get("reset_at")
    return reset_at is None or reset_at < started


def _failed(iid: str, message: str, kind: str, started: datetime) -> None:
    if _present(iid, started):
        source_health.record_failed(iid, message, kind)


def _kept(iid: str, facts: Dict[str, Any], started: datetime) -> None:
    if not _present(iid, started):
        return
    source_health.record_facts(iid, facts, started=started)

    def anchor(row, now):
        # The next read is due an interval after this one began, not after it ended.
        if row.last_attempt_ok:
            row.last_attempt_at = started

    source_health._write(iid, anchor)


def _claim(iid: str, interval: int) -> bool:
    """Take this instance's read: its lock, still due, and the attempt stamped
    in a transaction that ends before the read starts."""
    # The second key is a signed 32-bit hash of the id.
    key = zlib.crc32(iid.encode()) - (
        1 << 32 if zlib.crc32(iid.encode()) >= 1 << 31 else 0
    )
    with unit_of_work() as session:
        if not session.execute(
            text("SELECT pg_try_advisory_xact_lock(:a, :b)"), {"a": LOCK, "b": key}
        ).scalar():
            return False
        config = session.get(IntegrationConfig, iid)
        if config is None or not config.enabled:
            return False  # removed or switched off since the list was read
        row = _locked(session, iid)
        if not _due(row, interval):
            return False
        # Never read: the stamp would read as a healthy attempt until the first
        # result. Another replica may then read once too, which does no harm.
        if row.last_attempt_ok is not None:
            now = utcnow()
            row.last_attempt_at = now
            row.updated_at = now
        return True


def _due(row: SourceHealth, interval: int) -> bool:
    reads = []
    if row.facts and row.facts.get("collected_at"):
        reads.append(
            datetime.fromisoformat(row.facts["collected_at"]).replace(tzinfo=None)
        )
    if row.last_attempt_at is not None:
        reads.append(row.last_attempt_at)
    return not reads or utcnow() - max(reads) >= timedelta(seconds=interval * 0.9)
