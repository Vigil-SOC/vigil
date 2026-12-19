"""SQS webhook relay sources (``sqs-relay``): one long-polling consumer per enabled instance.

Each message is a relay envelope (``core.integrations.sqs_relay.envelope``).
A message is deleted only once its finding is confirmed in the database: the
processor's stored-ack resolved True (stored, or the row already there), or a
``(data_source, delivery_id)`` lookup found the row before enqueueing. Anything
else stays on the queue: an unconfirmed store comes back after the visibility
timeout, and a malformed or unmappable envelope reaches the queue's DLQ through
its redrive policy. Disabling an instance stops polling; nothing is purged.

Payloads, message bodies and credentials are never logged.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from core.federation.adapters._base import severity_passes
from core.federation.error_kind import classify_failure
from core.ingestion.ack import Pending, new_ack, stored_keys, wait_all
from core.storage.push_health import note_dropped, note_failure, note_success
from core.time import utcnow

logger = logging.getLogger(__name__)

WAIT_SECONDS = 20  # SQS long poll, its maximum
BATCH = 10  # SQS receive maximum
ACK_TIMEOUT = 300  # past this a batch's unconfirmed messages are left to redeliver
BACKOFF_MIN, BACKOFF_MAX = 5, 300


def _enabled_sources() -> Dict[str, Dict[str, Any]]:
    """Id -> settings of each enabled ``sqs-relay`` row. A store error raises:
    the config service's reads turn one into "no rows", which would stop polling."""
    from core.integrations.sqs_relay.descriptor import SQS_RELAY, is_relay_source
    from core.storage.connection import get_db_manager
    from core.storage.models import IntegrationConfig

    with get_db_manager().session_scope() as session:
        rows = session.query(
            IntegrationConfig.integration_id, IntegrationConfig.config
        ).filter(IntegrationConfig.enabled.is_(True))
        return {
            iid: {
                f.name: f.coerce((config or {}).get(f.name) or None)
                for f in SQS_RELAY.fields
            }
            for iid, config in rows
            if is_relay_source(iid)
        }


def _db_ready() -> bool:
    from core.storage.connection import get_db_manager

    return bool(get_db_manager().health_check())


def _already_stored(source: str, external_ids: Set[str]) -> Set[str]:
    """The delivery ids whose finding is already committed under ``source``."""
    from core.storage.service import DatabaseService

    db = DatabaseService()
    return {e for e in external_ids if db.get_finding_by_external_id(source, e)}


class RelayConsumer:
    """Long-polls one queue and feeds the finding processor."""

    def __init__(self, source: str, config: Dict[str, Any], queue: asyncio.Queue):
        from core.integrations.sqs_relay.descriptor import SQS_RELAY

        self.source = source
        self.config = config
        self.instance = None if source == SQS_RELAY.id else source
        self._queue = queue
        self._client = None
        self._visibility = 30
        self._stop = asyncio.Event()
        self.stats: Dict[str, Any] = {
            "queue_url": config.get("queue_url"),
            "polls": 0,
            "received": 0,
            "stored": 0,
            "duplicates": 0,
            "filtered": 0,
            "unmapped": 0,
            "not_stored": 0,
            "aws_errors": 0,
            "config_error": None,
            "last_poll_at": None,
            "last_stored_at": None,
        }

    def _connect(self) -> None:
        """Build the client and read the queue's visibility timeout (blocking)."""
        import boto3
        from botocore.config import Config

        from core.integrations.sqs_relay.fields import queue_region
        from core.platform.url_safety import refuse_destination

        endpoint = (self.config.get("endpoint_url") or "").strip() or None
        if endpoint:
            refuse_destination(endpoint)  # checked again at connect, as on save
        region = (self.config.get("region") or "").strip() or queue_region(
            self.config["queue_url"]
        )
        # A session per consumer: boto3's default session is not thread-safe.
        self._client = boto3.session.Session().client(
            "sqs",
            region_name=region,
            endpoint_url=endpoint,
            config=Config(
                connect_timeout=10,
                read_timeout=WAIT_SECONDS + 10,
                retries={"max_attempts": 3, "mode": "standard"},
            ),
        )
        attrs = self._client.get_queue_attributes(
            QueueUrl=self.config["queue_url"], AttributeNames=["VisibilityTimeout"]
        )["Attributes"]
        self._visibility = int(attrs.get("VisibilityTimeout") or 30)

    async def _sleep(self, stop: asyncio.Event, seconds: float) -> None:
        try:
            await asyncio.wait_for(stop.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass

    async def _aws_failed(self, what: str, exc: BaseException) -> None:
        self.stats["aws_errors"] += 1
        resp = getattr(exc, "response", None)
        code = (resp.get("Error") or {}).get("Code") if isinstance(resp, dict) else None
        code = code or type(exc).__name__
        logger.warning("SQS relay %s: %s failed (%s)", self.source, what, code)
        await asyncio.to_thread(
            note_failure,
            self.source,
            f"SQS {what} failed: {code}",
            classify_failure(exc),
        )

    async def run(self, stop: asyncio.Event) -> None:
        from core.integrations.sqs_relay.fields import config_refusal

        self._stop = stop
        if why := config_refusal(self.config):
            self.stats["config_error"] = why
            logger.warning("SQS relay %s not polled: %s", self.source, why)
            await asyncio.to_thread(note_failure, self.source, why, "config")
            await stop.wait()  # a changed config restarts the consumer
            return

        backoff = 0.0
        store_failing = False
        while not stop.is_set():
            if backoff:
                await self._sleep(stop, backoff)
                if stop.is_set():
                    break
            if store_failing:
                # Receive nothing until the database answers: each receive
                # spends one of a message's tries before the DLQ takes it.
                try:
                    ready = await asyncio.to_thread(_db_ready)
                except Exception:  # noqa: BLE001
                    ready = False
                if not ready:  # a cheap check: retried at most a minute apart
                    backoff = min(max(backoff * 2, BACKOFF_MIN), 60)
                    continue
                backoff, store_failing = 0.0, False
            if self._client is None:
                try:
                    await asyncio.to_thread(self._connect)
                # A missing queue, no credentials, a refused endpoint.
                except Exception as e:  # noqa: BLE001
                    self._client = None
                    await self._aws_failed("connect", e)
                    backoff = min(max(backoff * 2, BACKOFF_MIN), BACKOFF_MAX)
                    continue
            try:
                resp = await asyncio.to_thread(
                    self._client.receive_message,
                    QueueUrl=self.config["queue_url"],
                    MaxNumberOfMessages=BATCH,
                    WaitTimeSeconds=WAIT_SECONDS,
                )
            except Exception as e:  # noqa: BLE001
                await self._aws_failed("receive", e)
                backoff = min(max(backoff * 2, BACKOFF_MIN), BACKOFF_MAX)
                continue
            messages = resp.get("Messages") or []
            self.stats["polls"] += 1
            self.stats["last_poll_at"] = utcnow().isoformat()
            if stop.is_set():
                await self._release(messages)  # visible again at once
                break
            if not messages:
                # A poll that worked is a success; the stored count stays apart.
                await asyncio.to_thread(note_success, self.source)
                backoff = 0.0
                continue
            self.stats["received"] += len(messages)
            store_failing = not await self._handle(messages)
            backoff = BACKOFF_MIN if store_failing else 0.0

    async def _handle(self, messages: List[Dict[str, Any]]) -> bool:
        """Map, store and delete one batch. False when a store went unconfirmed."""
        from core.integrations.http_push.mapping import Unmapped
        from core.integrations.sqs_relay.envelope import to_relay_finding

        done: List[Dict[str, Any]] = []  # confirmed: delete
        by_ext: Dict[str, Tuple[Dict[str, Any], List[Dict[str, Any]]]] = {}
        unmapped: Dict[str, int] = {}
        filtered = 0
        for msg in messages:
            try:
                finding = to_relay_finding(
                    msg.get("Body"), self.config, self.instance, self.source
                )
            except (
                Exception
            ) as e:  # noqa: BLE001 - one bad message never fails the batch
                why = str(e) if isinstance(e, Unmapped) else type(e).__name__
                unmapped[why] = unmapped.get(why, 0) + 1
                continue
            if not severity_passes(
                finding.get("severity"), self.config.get("min_severity")
            ):
                filtered += 1
                done.append(msg)
                continue
            # Copies of one delivery in a batch store once and delete together.
            by_ext.setdefault(finding["external_id"], (finding, []))[1].append(msg)

        duplicates: Set[str] = set()
        if by_ext:
            try:
                duplicates = await asyncio.to_thread(
                    _already_stored, self.source, set(by_ext)
                )
            except Exception as e:  # noqa: BLE001 - the processor's store decides
                logger.debug(
                    "SQS relay %s: lookup failed (%s)", self.source, type(e).__name__
                )
        for ext in duplicates:
            done.extend(by_ext[ext][1])
        await self._delete(done)  # confirmed already: not held while others store
        todo = {e: v for e, v in by_ext.items() if e not in duplicates}
        pending: Pending = []

        async def store() -> None:
            for ext, (finding, _) in todo.items():
                ack = new_ack()
                await self._queue.put(  # blocks under processor backpressure
                    {
                        "type": "finding",
                        "source": self.source,
                        "data": finding,
                        "timestamp": utcnow().isoformat(),
                        "ack": ack,
                    }
                )
                pending.append((ext, ack))
            await wait_all(pending)

        if todo:
            await self._wait(store(), [m for _, ms in todo.values() for m in ms])
        stored = set(stored_keys(pending))
        await self._delete([m for e in stored for m in todo[e][1]])
        not_stored = len(todo) - len(stored)

        dup_msgs = sum(len(by_ext[e][1]) for e in duplicates) + sum(
            len(by_ext[e][1]) - 1 for e in stored
        )
        s = self.stats
        s["stored"] += len(stored)
        s["duplicates"] += dup_msgs
        s["filtered"] += filtered
        s["unmapped"] += sum(unmapped.values())
        s["not_stored"] += not_stored
        if stored:
            s["last_stored_at"] = utcnow().isoformat()
        await asyncio.to_thread(
            note_success,
            self.source,
            received=len(stored),
            labels=["duplicate"] if dup_msgs else None,
        )
        if filtered:
            await asyncio.to_thread(
                note_dropped, self.source, filtered, labels=["below_floor"]
            )
        for why, n in unmapped.items():
            # Left on the queue: its redrive policy moves it to the DLQ.
            logger.warning(
                "SQS relay %s: %d message(s) not mapped: %s", self.source, n, why
            )
            await asyncio.to_thread(
                note_dropped, self.source, n, labels=[f"unmapped: {why}"]
            )
        if not_stored:
            await asyncio.to_thread(
                note_failure,
                self.source,
                f"{not_stored} finding(s) not confirmed stored; left on the queue",
                "upstream",
            )
        return not_stored == 0

    async def _wait(self, work, inflight: List[Dict[str, Any]]) -> None:
        """Run ``work`` (enqueue and wait for the acks), keeping the in-flight
        messages invisible meanwhile; give up on stop or after ACK_TIMEOUT."""
        waiter = asyncio.ensure_future(work)
        stopped = asyncio.ensure_future(self._stop.wait())
        started = time.monotonic()
        step = max(self._visibility / 3, 1)
        try:
            while True:
                done, _ = await asyncio.wait(
                    {waiter, stopped}, timeout=step, return_when=asyncio.FIRST_COMPLETED
                )
                if waiter in done or stopped in done:
                    return
                if time.monotonic() - started >= ACK_TIMEOUT:
                    return
                await self._visibility_batch(inflight, self._visibility)
        finally:
            for task in (waiter, stopped):
                if not task.done():
                    task.cancel()  # unsettled acks read as not stored
            await asyncio.wait({waiter, stopped})

    async def _visibility_batch(
        self, messages: List[Dict[str, Any]], seconds: int
    ) -> None:
        for i in range(0, len(messages), BATCH):
            entries = [
                {
                    "Id": str(n),
                    "ReceiptHandle": m["ReceiptHandle"],
                    "VisibilityTimeout": seconds,
                }
                for n, m in enumerate(messages[i : i + BATCH])
            ]
            try:
                await asyncio.to_thread(
                    self._client.change_message_visibility_batch,
                    QueueUrl=self.config["queue_url"],
                    Entries=entries,
                )
            except Exception as e:  # noqa: BLE001 - redelivery dedupes
                await self._aws_failed("change visibility", e)

    async def _release(self, messages: List[Dict[str, Any]]) -> None:
        if messages:
            await self._visibility_batch(messages, 0)

    async def _delete(self, messages: List[Dict[str, Any]]) -> None:
        for i in range(0, len(messages), BATCH):
            entries = [
                {"Id": str(n), "ReceiptHandle": m["ReceiptHandle"]}
                for n, m in enumerate(messages[i : i + BATCH])
            ]
            try:
                resp = await asyncio.to_thread(
                    self._client.delete_message_batch,
                    QueueUrl=self.config["queue_url"],
                    Entries=entries,
                )
            except (
                Exception
            ) as e:  # noqa: BLE001 - redelivered, then a confirmed duplicate
                await self._aws_failed("delete", e)
                continue
            if failed := resp.get("Failed"):
                logger.warning(
                    "SQS relay %s: %d delete(s) failed (%s)",
                    self.source,
                    len(failed),
                    failed[0].get("Code"),
                )


class SqsRelayIngestor:
    """Starts, stops and restarts one :class:`RelayConsumer` per enabled instance."""

    SYNC_INTERVAL_SECONDS = 5

    def __init__(self) -> None:
        self._output_queue: Optional[asyncio.Queue] = None
        # source -> (config it runs with, consumer, its stop event, its task)
        self._running: Dict[
            str, Tuple[Dict[str, Any], RelayConsumer, asyncio.Event, asyncio.Task]
        ] = {}
        self._sync_failing = False

    @property
    def stats(self) -> Dict[str, Any]:
        return {source: dict(c.stats) for source, (_, c, _, _) in self._running.items()}

    def set_output_queue(self, queue: asyncio.Queue) -> None:
        self._output_queue = queue

    async def run(self, shutdown_event: asyncio.Event) -> None:
        if self._output_queue is None:
            logger.error("SqsRelayIngestor: output queue not set, exiting")
            return
        while not shutdown_event.is_set():
            try:
                wanted = await asyncio.to_thread(_enabled_sources)
                if self._sync_failing:
                    self._sync_failing = False
                    logger.info("SQS relay config read recovered")
            except Exception as e:  # noqa: BLE001 - keep what runs until it reads again
                wanted = None
                if not self._sync_failing:
                    self._sync_failing = True
                    logger.error("SQS relay config read failed: %s", type(e).__name__)
            for source, (_, _, _, task) in list(self._running.items()):
                if task.done():  # died: started again below
                    self._running.pop(source)
                    if not task.cancelled() and task.exception():
                        logger.error(
                            "SQS relay %s consumer failed: %s",
                            source,
                            type(task.exception()).__name__,
                        )
            if wanted is not None:
                for source in list(self._running):
                    if self._running[source][0] != wanted.get(source):
                        logger.info("SQS relay %s: stopping consumer", source)
                        await self._stop(source)
                for source, config in wanted.items():
                    if source not in self._running:
                        logger.info("SQS relay %s: starting consumer", source)
                        consumer = RelayConsumer(source, config, self._output_queue)
                        stop = asyncio.Event()
                        task = asyncio.create_task(
                            consumer.run(stop), name=f"sqs:{source}"
                        )
                        self._running[source] = (config, consumer, stop, task)
            try:
                await asyncio.wait_for(
                    shutdown_event.wait(), timeout=self.SYNC_INTERVAL_SECONDS
                )
            except asyncio.TimeoutError:
                pass
        # Signal every consumer first, then wait for them together.
        for _, _, stop, _ in self._running.values():
            stop.set()
        await asyncio.gather(*(self._stop(s) for s in list(self._running)))

    async def _stop(self, source: str) -> None:
        _, _, stop, task = self._running.pop(source)
        stop.set()
        try:
            # A long poll in flight returns within WAIT_SECONDS.
            await asyncio.wait_for(task, timeout=WAIT_SECONDS + 15)
        except asyncio.TimeoutError:
            logger.warning("SQS relay %s did not stop in time, cancelling", source)
            task.cancel()
            await asyncio.wait({task})
        except Exception as e:  # noqa: BLE001
            logger.warning("SQS relay %s stop error: %s", source, type(e).__name__)
