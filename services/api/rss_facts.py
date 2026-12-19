"""Reads each RSS feed into ``rss_entries`` and its Integration Health record.

One loop for the ``rss`` integration and every instance of it, each with its
own URL and interval, modeled on ``services/api/metrics_facts.py``. It wakes
every minute; a feed is read when its last read, kept or failed, is at least
0.9 intervals old, longer after failures (doubling, up to 8x) or while a
Retry-After holds. Runs on every replica. Per feed a short transaction takes a
try-lock, re-checks it is due and stamps the attempt; the read runs outside any
transaction, up to four at a time; the result is committed in one transaction
that locks the health record and drops the result if the feed was removed or
its settings changed since the read began.

The record's ``facts`` keep the validators (ETag, Last-Modified), the last check
time and any Retry-After; never feed text. Every pass also prunes the cache to
500 entries per feed and 90 days from first seen.
"""

from __future__ import annotations

import asyncio
import logging
import zlib
from datetime import datetime, timedelta
from typing import Any, Dict, Optional, Set

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert

from core.federation.error_kind import kind_of
from core.integrations._base.config import resolve
from core.integrations.rss import client
from core.integrations.rss.descriptor import RSS
from core.integrations.rss.entries import feed_ids
from core.storage import source_health
from core.storage.models import IntegrationConfig, RssEntry, SourceHealth
from core.storage.schemas.base import _iso_utc
from core.storage.source_health import _locked
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

BASE = RSS.id
WAKE_SECONDS = 60
FIRST_READ_SECONDS = 25
CONCURRENCY = 4
MAX_BACKOFF = 8
KEEP_PER_FEED = client.MAX_ENTRIES
KEEP_DAYS = 90
# Advisory lock key, with a hash of the instance id. Distinct from 4874, 5071, 5653.
LOCK = 6553


async def run() -> None:
    await asyncio.sleep(FIRST_READ_SECONDS)
    slots = asyncio.Semaphore(CONCURRENCY)
    reading: Set[str] = set()
    tasks: Set[asyncio.Task] = set()
    try:
        while True:
            try:
                await asyncio.to_thread(prune)
            except Exception:  # noqa: BLE001 - the next pass prunes again
                logger.exception("RSS cache prune failed")
            try:
                configs = await asyncio.to_thread(_enabled)
            except Exception:  # noqa: BLE001 - the next pass tries again
                logger.exception("RSS feed list failed to read")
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
    """Each switched-on, configured feed's resolved settings (a worker thread)."""
    with unit_of_work() as session:
        ids = feed_ids(session)
    out = {}
    for iid in ids:
        config = resolve(RSS, iid)
        if config.get("url"):  # not configured yet: nothing to read, not a failure
            out[iid] = config
    return out


def prune() -> None:
    """The cache's bounds, on every pass whatever the reads did."""
    with unit_of_work() as session:
        session.execute(
            text("DELETE FROM rss_entries WHERE first_seen_at < :cut"),
            {"cut": utcnow() - timedelta(days=KEEP_DAYS)},
        )
        session.execute(
            text(
                "DELETE FROM rss_entries WHERE id IN (SELECT id FROM (SELECT id, "
                "row_number() OVER (PARTITION BY feed_id ORDER BY first_seen_at "
                "DESC, id DESC) AS n FROM rss_entries) ranked WHERE n > :keep)"
            ),
            {"keep": KEEP_PER_FEED},
        )


async def _one(iid: str, config: Dict[str, Any], slots: asyncio.Semaphore) -> None:
    try:
        async with slots:
            # Before the claim: settings saved after this reset the record, and
            # a result of the old ones is then dropped.
            started = utcnow()
            facts = await asyncio.to_thread(_claim, iid, client.interval_of(config))
            if facts is None:
                return
            # Read after the claim, so a wait for a slot never reads old settings.
            config = await asyncio.to_thread(resolve, RSS, iid)
            if not config.get("url"):
                return  # switched off or cleared since the claim: not a failure
            try:
                feed = await client.read(
                    config, facts.get("etag"), facts.get("last_modified")
                )
            except Exception as exc:  # noqa: BLE001 - a failed read is the record's
                message = (
                    str(exc)
                    if isinstance(exc, client.RssError)
                    else f"the feed could not be read ({type(exc).__name__})"
                )
                wait = getattr(exc, "retry_after", 0)
                await asyncio.to_thread(
                    _failed, iid, message, kind_of(exc), started, wait
                )
                return
            await asyncio.to_thread(
                _kept, iid, feed, facts, client.interval_of(config), started
            )
    except Exception:  # noqa: BLE001 - the next pass tries again
        logger.exception("RSS read of %s failed to run", iid)


def _current(session, iid: str, started: datetime) -> Optional[SourceHealth]:
    """The feed's record, locked, when a result read since ``started`` may still
    be kept; None when the feed was removed or its record reset since (the
    result is the old settings', and keeping it would bring back a deleted feed
    or fill a new URL's cache with the old one's entries). The config row is
    held FOR SHARE first, so a removal or a settings save waits for this
    transaction, and this one sees what they committed."""
    config = session.get(IntegrationConfig, iid, with_for_update={"read": True})
    if config is None:
        return None
    row = _locked(session, iid)
    return row if row.reset_at is None or row.reset_at < started else None


def _failed(iid: str, message: str, kind: str, started: datetime, wait: int) -> None:
    """A failed or malformed read: no entries, the validators kept."""
    with unit_of_work() as session:
        row = _current(session, iid, started)
        if row is None:
            return
        now = utcnow()
        source_health._attempt(row, now, False, message, kind)
        row.consecutive_failures = (row.consecutive_failures or 0) + 1
        if wait:
            row.facts = {
                **(row.facts or {}),
                "retry_until": _iso_utc(now + timedelta(seconds=wait)),
            }
        row.updated_at = now


def _kept(
    iid: str,
    feed: Optional[client.Feed],
    facts: Dict[str, Any],
    interval: int,
    started: datetime,
) -> None:
    """A read that answered: its entries upserted (none on a 304), its validators
    and a success on the record, in one transaction under the record's lock."""
    with unit_of_work() as session:
        now = utcnow()
        row = _current(session, iid, started)
        if row is None:
            return
        kept = dict(facts)
        kept.pop("retry_until", None)
        kept.update(checked_at=_iso_utc(started), interval_seconds=interval)
        if feed is None:
            kept["not_modified"] = True
        else:
            kept.update(
                not_modified=False,
                format=feed.format,
                entries_read=len(feed.entries),
                etag=feed.etag,
                last_modified=feed.last_modified,
            )
            # Not an entry older than the cache keeps: once pruned it would come
            # back as first seen today. Reversed, so the feed's newest entry (listed
            # first) gets the highest id and reads first among equal first_seen_at.
            cut = now - timedelta(days=KEEP_DAYS)
            rows = [
                {"feed_id": iid, "first_seen_at": now, **e}
                for e in reversed(feed.entries)
                if e["published_at"] is None or e["published_at"] >= cut
            ]
            if rows:
                stmt = insert(RssEntry).values(rows)
                # An edit updates the text; first_seen_at stays as first stored.
                session.execute(
                    stmt.on_conflict_do_update(
                        constraint="uq_rss_entries_feed_key",
                        set_={
                            c: stmt.excluded[c]
                            for c in ("title", "link", "summary", "published_at")
                        },
                    )
                )
        row.facts = kept
        row.last_attempt_ok, row.last_error, row.last_error_kind = True, None, None
        # The next read is due an interval after this one began, not after it ended.
        row.last_attempt_at = started
        row.last_success_at = now
        row.consecutive_failures = 0
        row.updated_at = now


def _claim(iid: str, interval: int) -> Optional[Dict[str, Any]]:
    """Take this feed's read: its lock, still due, and the attempt stamped in a
    transaction that ends before the read starts. Returns the record's facts
    (for the validators), or None when the read is not this replica's to make."""
    crc = zlib.crc32(iid.encode())
    key = crc - (1 << 32 if crc >= 1 << 31 else 0)  # signed 32-bit
    with unit_of_work() as session:
        if not session.execute(
            text("SELECT pg_try_advisory_xact_lock(:a, :b)"), {"a": LOCK, "b": key}
        ).scalar():
            return None
        config = session.get(IntegrationConfig, iid)
        if config is None or not config.enabled:
            return None  # removed or switched off since the list was read
        row = _locked(session, iid)
        if not _due(row, interval):
            return None
        # Stamped in facts, not last_attempt_at: Test writes that one too, and a
        # Test must not move the next read.
        row.facts = {**(row.facts or {}), "attempted_at": _iso_utc(utcnow())}
        return dict(row.facts)


def _due(row: SourceHealth, interval: int) -> bool:
    """Due an interval after the last read began; longer after failures, and
    never while a Retry-After holds. Test, which reads nothing into the cache,
    does not count."""
    facts = row.facts or {}
    now = utcnow()
    if facts.get("retry_until") and now < _naive(facts["retry_until"]):
        return False
    reads = [_naive(facts[k]) for k in ("checked_at", "attempted_at") if facts.get(k)]
    backoff = min(2 ** max((row.consecutive_failures or 0) - 1, 0), MAX_BACKOFF)
    return not reads or now - max(reads) >= timedelta(seconds=interval * 0.9 * backoff)


def _naive(iso: str) -> datetime:
    return datetime.fromisoformat(iso).replace(tzinfo=None)
