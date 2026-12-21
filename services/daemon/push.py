"""Declared push sources (``http-push``) on the daemon's webhook server.

``POST /ingest/<source-id>`` with ``Authorization: Bearer <secret>``, or
``POST /ingest/<source-id>/<secret>`` for tools that cannot send a header.
The body is the tool's own JSON (an object or a list); the source's field map
turns each post into a finding (``core.integrations.http_push.mapping``). Every
post ends as a stored finding, a counted drop or a recorded rejection on that
source's own Integration Health record.

Every post is answered within ``DEADLINE`` seconds of arrival (EventBridge
stops waiting at 5). A post not stored in that time, or whose source could not
be read, gets ``503 not stored; retry``; the retry finds a late store through
the ``(data_source, external_id)`` row check.

The path can carry the secret, so nothing here logs or counts by path: the
rejection endpoint is fixed and only a known source id goes in ``detail``.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import time
from collections import Counter
from typing import Any, Callable, Dict, Optional, Tuple

from aiohttp import web

from core.federation.adapters._base import severity_passes
from core.ingestion.ack import Pending, new_ack, stored_keys, wait_all
from core.ingestion.dedup import RedisDedupSet
from core.storage.push_health import note_dropped, note_failure, note_success
from core.time import utcnow
from core.webhook_rejections import (
    BAD_TOKEN,
    DISABLED,
    NO_SECRET,
    UNKNOWN_SOURCE,
    record_rejection,
)

logger = logging.getLogger(__name__)

ENDPOINT = "daemon/ingest-push"
DEFAULT_CAP = 60
DEADLINE = 4.0  # seconds from arrival to answer
NOT_STORED = "not stored; retry"


def _lookup(source: str) -> Optional[Tuple[bool, Dict[str, Any]]]:
    """(enabled, resolved settings) of a saved push source; None when not saved.

    Raises when the database cannot be read, so that is a 503 and not a 404.
    """
    from core.integrations._base.config import resolve
    from core.integrations.http_push.descriptor import HTTP_PUSH
    from core.storage.config_service import ConfigService, get_config_service

    # Unwrapped: @default_on_error would read a database error as "not saved".
    read = ConfigService.get_integration_config.__wrapped__
    row = read(get_config_service(), source)
    if not row:
        return None
    return bool(row.get("enabled")), resolve(HTTP_PUSH, source)


class PushIntake:
    def __init__(
        self,
        queue: Callable[[], Optional[asyncio.Queue]],
        on_reject: Callable[[], None] = lambda: None,
    ) -> None:
        self._queue = queue
        self._on_reject = on_reject  # refreshes the daemon's rejection stats
        self._dedup: Dict[str, RedisDedupSet] = {}
        # source -> (hour, posts let through that hour): the cap, in memory.
        self._hour: Dict[str, Tuple[int, int]] = {}
        self._tasks: set = set()  # bookkeeping left running after a 503

    def _under_cap(self, source: str, n: int, cap: int) -> int:
        """How many of ``n`` posts fit under this hour's cap, taken from it."""
        hour = int(time.time() // 3600)
        at, used = self._hour.get(source, (hour, 0))
        used = used if at == hour else 0
        fit = max(0, min(n, cap - used))
        self._hour[source] = (hour, used + fit)
        return fit

    def _refund(self, source: str, n: int) -> None:
        """Give back cap taken by posts not stored, so the sender's retry fits."""
        hour, used = self._hour.get(source, (0, 0))
        self._hour[source] = (hour, max(used - n, 0))

    def _reject(
        self, request: web.Request, reason: str, detail: Optional[str] = None
    ) -> None:
        record_rejection(ENDPOINT, reason, request.remote, detail=detail)
        self._on_reject()

    async def _enqueue(
        self, finding: Dict[str, Any], source: str, dedup: RedisDedupSet, key: str
    ) -> Optional["asyncio.Future[bool]"]:
        """As the federation runner enqueues: the item carries a stored-ack."""
        queue = self._queue()
        if queue is None:
            return None
        ack = new_ack()
        await queue.put(
            {
                "type": "finding",
                "source": source,
                "data": finding,
                "timestamp": utcnow().isoformat(),
                "dedup": dedup,
                "dedup_key": key,
                "ack": ack,
            }
        )
        return ack

    @staticmethod
    async def _count(source: str, drops: Counter, stored: int = 0) -> None:
        if stored:
            await asyncio.to_thread(note_success, source, received=stored)
        for label, n in drops.items():
            await asyncio.to_thread(note_dropped, source, n, labels=[label])

    async def _not_stored(
        self, source: str, dedup: RedisDedupSet, stored: list, drops: Counter, why: str
    ) -> None:
        try:
            await dedup.mark_many(stored)
            await asyncio.to_thread(
                note_failure, source, why, "upstream", received=len(stored)
            )
            await self._count(source, drops)
        except Exception as e:  # noqa: BLE001 - bookkeeping after the answer
            logger.warning(
                "Push bookkeeping for %s failed: %s", source, type(e).__name__
            )

    async def handle(self, request: web.Request) -> web.Response:
        try:
            return await self._handle(request)
        except web.HTTPException:
            raise  # aiohttp's own answers, such as 413 for a body over 1 MB
        except Exception as e:  # noqa: BLE001 - never echo the path or body
            logger.error("Push intake error: %s", type(e).__name__)
            return web.json_response({"error": "not accepted"}, status=500)

    async def _handle(self, request: web.Request) -> web.Response:
        from core.integrations.http_push.descriptor import HTTP_PUSH, is_push_source
        from core.integrations.http_push.mapping import to_finding

        # One deadline from arrival bounds the lookup, the queueing and the ack wait.
        deadline = asyncio.get_running_loop().time() + DEADLINE
        source = request.match_info["source"]
        try:
            async with asyncio.timeout_at(deadline):
                found = (
                    await asyncio.to_thread(_lookup, source)
                    if is_push_source(source)
                    else None
                )
        except Exception as e:  # noqa: BLE001 - the database, not the sender
            logger.warning("Push source read failed: %s", type(e).__name__)
            return web.json_response({"error": NOT_STORED}, status=503)
        if found is None:
            # Sender-chosen text: neither logged nor counted by name.
            self._reject(request, UNKNOWN_SOURCE)
            return web.json_response({"error": "not found"}, status=404)
        enabled, config = found
        secret = config.get("token")
        if not enabled or not secret:
            reason = NO_SECRET if enabled else DISABLED
            self._reject(request, reason, f"source={source}")
            await self._count(source, Counter({reason: 1}))
            return web.json_response({"error": "not accepted"}, status=503)
        presented = request.match_info.get("secret") or (
            request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        )
        # surrogatepass: invalid UTF-8 arrives as lone surrogates, which a strict
        # encode raises on (a 500, uncounted) rather than refusing.
        if not hmac.compare_digest(
            presented.encode("utf-8", "surrogatepass"), str(secret).encode()
        ):
            self._reject(request, BAD_TOKEN, f"source={source}")
            await self._count(source, Counter({BAD_TOKEN: 1}))
            return web.json_response({"error": "unauthorized"}, status=401)

        try:
            body = await request.json()
        except ValueError:
            await self._count(source, Counter({"unreadable": 1}))
            return web.json_response({"error": "body is not JSON"}, status=400)
        posts = body if isinstance(body, list) else [body]
        retries = bool(config.get("sender_retries"))
        drops: Counter = Counter()
        fit = self._under_cap(
            source, len(posts), int(config.get("max_per_hour") or DEFAULT_CAP)
        )
        if retries and len(posts) > fit:
            # A retrying sender gets 429 for the whole body, which takes none of the cap.
            self._refund(source, fit)
            await self._count(source, Counter({"over_cap": len(posts)}))
            left = 3600 - int(time.time()) % 3600
            return web.json_response(
                {"error": "over the hourly cap; retry"},
                status=429,
                headers={"Retry-After": str(left)},
            )
        if len(posts) > fit:
            drops["over_cap"] = len(posts) - fit
            if not fit:
                # 2xx, never 4xx/5xx: the tools switch off or retry on those.
                await self._count(source, drops)
                return web.json_response({"accepted": False}, status=202)

        received_at = utcnow()
        instance = None if source == HTTP_PUSH.id else source
        candidates = []
        for post in posts[:fit]:
            try:
                finding = to_finding(post, config, instance, source, received_at)
            except Exception:  # noqa: BLE001 - one bad post never fails the others
                drops["unmapped"] += 1
                continue
            if not severity_passes(finding.get("severity"), config.get("min_severity")):
                drops["below_floor"] += 1
                continue
            candidates.append((finding, finding["external_id"]))
        if retries and drops["unmapped"]:
            # 400 sends the body to the sender's dead-letter queue; none of it is queued.
            self._refund(source, fit)
            await self._count(source, drops)
            return web.json_response(
                {"error": "unmapped", "unmapped": drops["unmapped"]}, status=400
            )

        # Marked processed only once the processor reports the row stored.
        dedup = self._dedup.setdefault(source, RedisDedupSet(f"push:{source}"))
        pending: Pending = []
        duplicate, refused, waited, stored = 0, False, False, []
        if candidates:
            try:
                async with asyncio.timeout_at(deadline):
                    seen = await dedup.are_processed(ext for _, ext in candidates)
                    for finding, ext in candidates:
                        if ext in seen:
                            duplicate += 1
                            continue
                        ack = await self._enqueue(finding, source, dedup, ext)
                        if ack is None:
                            refused = True
                            break
                        seen.add(ext)
                        pending.append((ext, ack))
                    await wait_all(pending)
                    waited = True
            except TimeoutError:
                pass
            stored = stored_keys(pending)
            if not waited or refused or len(stored) < len(pending):
                # Not stored: the sender's retry dedupes what was, and finds its cap.
                self._refund(source, len(candidates) - duplicate - len(stored))
                why = "queue refused the finding" if refused else "store not confirmed"
                # Answered now; the marks and health writes follow off the clock.
                task = asyncio.create_task(
                    self._not_stored(source, dedup, stored, drops, why)
                )
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
                return web.json_response({"error": NOT_STORED}, status=503)
            await dedup.mark_many(stored)
        await self._count(source, drops, len(stored))
        return web.json_response(
            {
                "accepted": True,
                "stored": len(stored),
                "duplicate": duplicate,
                "dropped": sum(drops.values()),
            }
        )
