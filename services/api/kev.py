"""The KEV catalogs' background pass: the opt-in daily downloads (#5914, #7366), then
the KEV results refresh (#5915), then the identity counts refresh (#6168).

Runs on every replica; a transaction advisory lock held for the whole pass, and
the last check read under it, make one replica fetch per interval. With the
download switched off the pass returns before any network call. The refresh
takes its own lock (``kev_hosts.LOCK``) and reads a source only when it is due,
so one replica reads it per interval too.
"""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import timedelta

from sqlalchemy import text

from core import kev
from core.reporting import identity_counts, kev_hosts
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

# Overridable for a live check.
INTERVAL_SECONDS = int(os.getenv("KEV_SECONDS", str(24 * 3600)))
FIRST_PASS_SECONDS = 60
# Advisory lock key. Distinct from 4175, 4874 and 5071.
LOCK = 5914


async def run() -> None:
    await asyncio.sleep(FIRST_PASS_SECONDS)
    while True:
        try:
            await asyncio.to_thread(tick)
        except Exception:  # noqa: BLE001 - the next pass tries again
            logger.exception("KEV pass failed to run")
        # Wake at least hourly, so a restart never stretches the gap to two intervals.
        await asyncio.sleep(min(INTERVAL_SECONDS, 3600))


def tick() -> None:
    with unit_of_work() as session:
        session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": LOCK})
        # 0.9: a pass that ran a little early still counts for this interval.
        interval = timedelta(seconds=INTERVAL_SECONDS * 0.9)
        # Every fetch before any copy lock is taken; each added catalog then on its own savepoint (#7366).
        fetched = kev.fetch_catalogs(session, interval)
        if kev.download_due(session, interval):
            logger.info("KEV download: %s", kev.download(session))
        for name, outcome in kev.take_catalogs(session, fetched).items():
            logger.info("KEV download of %s: %s", name, outcome)
    kev_hosts.refresh(timedelta(seconds=INTERVAL_SECONDS))
    # The identity pass can run an hour: its own thread, so this task never waits on it.
    identity_counts.start(timedelta(seconds=INTERVAL_SECONDS))
