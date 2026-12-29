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
from typing import Any, Callable, Dict, List, Optional, Tuple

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
# Past the cap, each declared decoy's first few readers in an hour are still
# stored (#7593); the reads past that are counted, written at most this often.
ALLOWANCE = 5
UNREAD_EVERY = 60.0
PAST_CAP_WAIT = 30.0  # seconds to map, tie and store them, after the answer
PAST_CAP_TASKS = 16  # at most this many at once; more are dropped as before
DECOY_SOURCE_TTL = 60.0  # how long "not a decoy source" is believed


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
        # decoy -> (hour, its first readers that hour), at most MAX_DECOYS decoys.
        self._readers: Dict[str, Tuple[int, List[str]]] = {}
        # decoy -> {reads, first, last} past the cap and the allowance, unwritten.
        self._unread: Dict[str, Dict[str, Any]] = {}
        self._unread_at = 0.0
        self._unread_task: Optional[asyncio.Task] = None
        self._past_cap_tasks: set = set()
        # source -> when it was last found not on the decoy lead list.
        self._not_decoy: Dict[str, float] = {}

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

    def _allowed(self, decoy: str, reader: str) -> bool:
        """Whether ``reader`` is one of ``decoy``'s first ``ALLOWANCE`` readers
        this hour, taken as one when there is room."""
        from core.decoys import MAX_DECOYS

        hour = int(time.time() // 3600)
        if decoy not in self._readers and len(self._readers) >= MAX_DECOYS:
            self._readers = {d: v for d, v in self._readers.items() if v[0] == hour}
            if len(self._readers) >= MAX_DECOYS:
                return False
        at, readers = self._readers.get(decoy, (hour, []))
        readers = readers if at == hour else []
        if reader not in readers:
            if len(readers) >= ALLOWANCE:
                return False
            readers = [*readers, reader]
        self._readers[decoy] = (hour, readers)
        return True

    def _count_unread(
        self, decoy: str, reads: int, first: str, last: str, write: bool = True
    ) -> None:
        from core.decoys import MAX_DECOYS

        c = self._unread.get(decoy)
        if c is None:
            if len(self._unread) >= MAX_DECOYS:
                return
            c = self._unread[decoy] = {"reads": 0, "first": first, "last": last}
        c["reads"] += reads
        c["first"], c["last"] = min(c["first"], first), max(c["last"], last)
        if write and (self._unread_task is None or self._unread_task.done()):
            self._unread_task = asyncio.create_task(self._write_unread())

    async def _write_unread(self) -> None:
        """Add the counts held to ``decoys.unread``, at most once a minute."""
        from core.decoys import note_unread

        await asyncio.sleep(max(0.0, self._unread_at + UNREAD_EVERY - time.monotonic()))
        counts, self._unread = self._unread, {}
        self._unread_at = time.monotonic()
        try:
            await asyncio.to_thread(note_unread, counts)
        except Exception as e:  # noqa: BLE001 - kept for the next write
            logger.warning("decoys.unread not written: %s", type(e).__name__)
            for decoy, c in counts.items():
                self._count_unread(decoy, c["reads"], c["first"], c["last"], False)
        self._unread_task = None
        if self._unread:  # counted during the write, or put back after a failure
            self._unread_task = asyncio.create_task(self._write_unread())

    @staticmethod
    def _tied(
        source: str,
        posts: List[Any],
        fit: int,
        config: Dict[str, Any],
        instance: Any,
        at: Any,
    ) -> Optional[List[Tuple[Dict[str, Any], str, str, bool]]]:
        """``(finding, decoy, reader, under the cap)`` for each post that is a
        read of one declared decoy on this source's decoy lead entry, the
        first ``fit`` being under the cap; reader is "" when the read names
        none. None for a source not on the decoy lead list, or with no declared
        decoys."""
        from core.decoys import applied_decoys, tie
        from core.integrations.http_push.mapping import to_finding
        from core.workflows.insider_lead import (
            LIST_KEYS,
            decoy_subjects,
            lead_entry,
            leads,
        )

        rows = {kind: leads(kind) for kind in LIST_KEYS}
        if source not in rows["decoy"]["sources"] or not applied_decoys().get("decoys"):
            return None
        out = []
        for i, post in enumerate(posts):
            try:
                finding = to_finding(post, config, instance, source, at)
            except Exception:  # noqa: BLE001 - the handler counts it
                continue
            entry = lead_entry(finding, rows)
            if entry is None or entry["kind"] != "decoy":
                continue
            if not (decoy := tie(finding, entry)):
                continue
            if not severity_passes(finding.get("severity"), config.get("min_severity")):
                continue
            keys = decoy_subjects(finding, None, decoy)
            out.append((finding, decoy, ", ".join(sorted(keys)), i < fit))
        return out

    async def _past_cap(
        self,
        source: str,
        posts: List[Any],
        fit: int,
        config: Dict[str, Any],
        instance: Any,
        at: Any,
        dedup: RedisDedupSet,
    ) -> None:
        """Note each decoy's first ``ALLOWANCE`` readers this hour from the
        ``fit`` posts under the cap (stored by the handler), store their reads
        from the posts over it, and count the other reads of a declared decoy
        (#7593). Never raises: the sender's answer does not depend on it."""
        from core.decoys import stamp as decoy_stamp

        try:
            async with asyncio.timeout(PAST_CAP_WAIT):
                tied = await asyncio.to_thread(
                    self._tied, source, posts, fit, config, instance, at
                )
                if tied is None:
                    self._not_decoy[source] = time.monotonic()
                    return
                self._not_decoy.pop(source, None)
                stamp = decoy_stamp(at)
                # A post already stored (a resend) is neither stored nor counted again.
                seen = await dedup.are_processed(
                    f["external_id"] for f, _, _, under in tied if not under
                )
                keep = []
                for finding, decoy, reader, under in tied:
                    if under:
                        if reader:
                            self._allowed(decoy, reader)
                    elif finding["external_id"] in seen:
                        continue
                    elif reader and self._allowed(decoy, reader):
                        keep.append((finding, finding["external_id"]))
                    else:
                        self._count_unread(decoy, 1, stamp, stamp)
                if not keep:
                    return
                pending: Pending = []
                for finding, ext in keep:
                    if ext in seen:
                        continue
                    ack = await self._enqueue(finding, source, dedup, ext)
                    if ack is None:
                        break
                    seen.add(ext)
                    pending.append((ext, ack))
                await wait_all(pending)
            stored = stored_keys(pending)
            await dedup.mark_many(stored)
            await self._count(source, Counter(), len(stored))
        except Exception as e:  # noqa: BLE001 - TimeoutError included
            logger.warning(
                "Push reads past the cap for %s not all stored: %s",
                source,
                type(e).__name__,
            )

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
        received_at = utcnow()
        instance = None if source == HTTP_PUSH.id else source
        dedup = self._dedup.setdefault(source, RedisDedupSet(f"push:{source}"))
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
        # A decoy's first readers this hour are noted, and past the cap still
        # get through, off the clock: the answer is as before.
        checked = self._not_decoy.get(source)
        if (
            (checked is None or time.monotonic() - checked > DECOY_SOURCE_TTL)
            and len(self._past_cap_tasks) < PAST_CAP_TASKS
            and not retries
        ):
            task = asyncio.create_task(
                self._past_cap(source, posts, fit, config, instance, received_at, dedup)
            )
            self._past_cap_tasks.add(task)
            task.add_done_callback(self._past_cap_tasks.discard)
        if len(posts) > fit:
            drops["over_cap"] = len(posts) - fit
            if not fit:
                # 2xx, never 4xx/5xx: the tools switch off or retry on those.
                await self._count(source, drops)
                return web.json_response({"accepted": False}, status=202)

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
