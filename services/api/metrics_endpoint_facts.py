"""Reads each switched-on metrics endpoint onto its Integration Health record (#5653).

The base ``metrics-endpoint`` row and every instance of it, each on its own
interval. Runs on every replica and wakes every 15 s, the shortest interval;
a read is due when the last one (kept or failed) is 0.9 of an interval old.
No transaction is open across a read: per due endpoint, a short transaction
takes a try-lock on this collector's key and the endpoint's id, re-checks it is
due and stamps the attempt, then commits; the read follows with nothing held.
At most four reads run at once, so a dead endpoint never holds the others.
A success writes ``facts`` (``collected_at``, ``interval_seconds``,
``samples``); a failure adds one to the failure run and keeps the facts.
``last_check_*`` is never touched.
"""

from __future__ import annotations

import asyncio
import logging
import zlib
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

from sqlalchemy import text

from core.federation.error_kind import kind_of
from core.storage import source_health
from core.storage.models import IntegrationConfig
from core.storage.schemas.base import _iso_utc
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

WAKE_SECONDS = 15  # the shortest interval an endpoint may have
# Advisory lock key, first half; the endpoint id's hash is the second.
LOCK = 5653
CONCURRENCY = 4

_running: Dict[str, asyncio.Task] = {}
_slots: Optional[asyncio.Semaphore] = None


async def run() -> None:
    global _slots
    _slots = asyncio.Semaphore(CONCURRENCY)
    await asyncio.sleep(WAKE_SECONDS)
    while True:
        try:
            await tick()
        except Exception:  # noqa: BLE001 - the next pass tries again
            logger.exception("Metrics endpoint reads failed to run")
        await asyncio.sleep(WAKE_SECONDS)


async def tick() -> None:
    """Start a read task for each switched-on endpoint not already being read here."""
    for iid in await asyncio.to_thread(_targets):
        if iid not in _running:
            task = asyncio.create_task(_one(iid))
            _running[iid] = task
            task.add_done_callback(lambda _t, iid=iid: _running.pop(iid, None))


def _targets() -> List[str]:
    from core.config import load_integrations_config
    from core.integrations.integration_bridge_service import instances
    from core.integrations.metrics_endpoint.descriptor import METRICS_ENDPOINT

    state = load_integrations_config()
    rows, enabled = state["integrations"], set(state["enabled_integrations"])
    ids = [METRICS_ENDPOINT.id] if METRICS_ENDPOINT.id in rows else []
    ids += [i for i, base in instances(rows).items() if base == METRICS_ENDPOINT.id]
    return [i for i in ids if i in enabled]


def _lock_pair(iid: str) -> Tuple[int, int]:
    h = zlib.crc32(iid.encode())
    return LOCK, h - (1 << 32) if h >= 1 << 31 else h  # int4, signed


def _claim(iid: str) -> Optional[Tuple[dict, int]]:
    """The endpoint's config and interval when this replica claimed its read."""
    from core.integrations._base.config import resolve
    from core.integrations.metrics_endpoint.client import interval_of
    from core.integrations.metrics_endpoint.descriptor import METRICS_ENDPOINT

    config = resolve(METRICS_ENDPOINT, iid)
    interval = interval_of(config)
    a, b = _lock_pair(iid)
    with unit_of_work() as session:
        locked = session.execute(
            text("SELECT pg_try_advisory_xact_lock(:a, :b)"), {"a": a, "b": b}
        ).scalar()
        if (
            not locked
            or session.get(IntegrationConfig, iid) is None  # removed since the tick
            or not source_health.claim_read(
                session, iid, utcnow(), timedelta(seconds=interval * 0.9)
            )
        ):
            return None
    return config, interval


def _saved(iid: str) -> bool:
    # A read that outlived its instance's removal must not bring its record back.
    with unit_of_work() as session:
        return session.get(IntegrationConfig, iid) is not None


async def _one(iid: str) -> None:
    from core.integrations.metrics_endpoint.client import MetricsReadError, read

    assert _slots is not None
    async with _slots:
        try:
            claimed = await asyncio.to_thread(_claim, iid)
        except Exception:  # noqa: BLE001 - tried again next pass
            logger.exception("Metrics endpoint %s not claimed", iid)
            return
        if claimed is None:
            return
        config, interval = claimed
        started = utcnow()
        try:
            samples = await read(config)
        except MetricsReadError as exc:
            await asyncio.to_thread(_failed, iid, str(exc), kind_of(exc), started)
            return
        except Exception as exc:  # noqa: BLE001 - recorded, never raised
            logger.warning("Metrics endpoint %s read failed", iid, exc_info=True)
            await asyncio.to_thread(
                _failed,
                iid,
                f"the read failed ({type(exc).__name__})",
                "unknown",
                started,
            )
            return
        facts = {
            "collected_at": _iso_utc(utcnow()),
            "interval_seconds": interval,
            "samples": samples,
        }
        await asyncio.to_thread(_record, iid, facts, started)


def _record(iid: str, facts: dict, started: datetime) -> None:
    if _saved(iid):
        source_health.record_facts(iid, facts, started=started)


def _failed(iid: str, error: str, kind: str, started: datetime) -> None:
    # Settings saved mid-read reset the record: this failure is the old settings'.
    reset_at = (source_health.read(iid) or {}).get("reset_at")
    if _saved(iid) and (reset_at is None or reset_at < started):
        source_health.record_failed(iid, error, kind)
