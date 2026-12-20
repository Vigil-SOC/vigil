"""Alert intake for the SOC daemon.

Sources are polled by the federation runner
(:class:`core.federation.runner.FederationRunner`), which this class spawns: a
stored cursor per source, one loop per source and instance, settings from the
``federation_sources`` rows. This module adds the push side, ``POST /ingest``,
and hands both to the processor's queue.
"""

import asyncio
import hmac
import logging
from typing import Any, Callable, Dict, Optional

from core.config import get_settings
from core.daemon_config import PollingConfig
from core.federation.runner import FederationRunner
from core.ingestion.dedup import RedisDedupSet
from core.storage.push_health import DAEMON_SOURCE, note_dropped, note_success
from core.storage.service import _mitre_prediction_items
from core.time import utcnow
from core.webhook_rejections import (
    BAD_TOKEN,
    DISABLED,
    NO_SECRET,
    PUSH_SOURCE,
    record_rejection,
    rejection_counts,
)
from services.daemon.push import PushIntake

logger = logging.getLogger(__name__)


def normalize_mitre_predictions(
    raw: Any,
    finding_id: str,
    data_source: Optional[str] = None,
) -> Dict[str, Optional[float]]:
    """Coerce a webhook ``mitre_predictions`` value to ``{technique_id: score}``.

    Accepted: a dict, a list or tuple of technique ids, a list of
    ``{"technique"|"id": ..., "confidence"|"score": ...}`` dicts, a single id
    string, or None. A missing score is null. Numbers and numeric strings keep
    their value; a bool or other string is null. Any other raw type, or a list
    entry with no technique id, raises ValueError so the request fails with a
    400 rather than the field being silently emptied downstream.
    """
    if raw is None:
        return {}
    if isinstance(raw, dict):
        shaped = raw
    else:
        if isinstance(raw, str):
            entries: list = [raw]
        elif isinstance(raw, (list, tuple)):
            entries = list(raw)
        else:
            raise ValueError(
                f"finding {finding_id}: mitre_predictions must be a dict, list or "
                f"string, got {type(raw).__name__}"
            )
        shaped = {}
        for item in entries:
            score: Any = None
            if isinstance(item, dict):
                # `or` rather than .get(default): a present-but-null key falls through.
                technique = item.get("technique") or item.get("id")
                score = item.get("confidence")
                if score is None:
                    score = item.get("score")
            else:
                technique = item
            if not isinstance(technique, str) or not technique.strip():
                raise ValueError(
                    f"finding {finding_id}: mitre_predictions entry {item!r} has no "
                    "technique id"
                )
            shaped[technique.strip()] = score
    return dict(
        _mitre_prediction_items(shaped, finding_id=finding_id, data_source=data_source)
    )


class DataPoller:
    """Polls various data sources for new security findings."""

    def __init__(self, config: PollingConfig):
        self.config = config
        self._output_queue: Optional[asyncio.Queue] = None

        # Federation runner: pulls every source. Always constructed; it idles
        # while the global federation.settings switch is off.
        self._federation = FederationRunner(output_queue=None)

        self._webhook_dedup = RedisDedupSet("poller:webhook")
        # Set by the daemon via set_pass_ticker. The federation runner shares it.
        self._note_pass: Optional[Callable[[], None]] = None

        self.stats = {
            "webhook_findings": 0,
            "webhook_rejections": {},
            # Pushes refused per data_source while its integration is off,
            # since the daemon started; read by the LogLM status (#6089).
            "disabled_pushes": {},
        }

    def set_loop_watcher(self, watch: Callable[..., None]) -> None:
        self._federation.watch_loop = watch

    def set_pass_ticker(self, tick: Callable[[], None]) -> None:
        """Count poll-loop passes and the webhook heartbeat on /health."""
        self._note_pass = tick
        self._federation.note_pass = tick

    def set_output_queue(self, queue: asyncio.Queue):
        """Set the output queue for processed findings."""
        self._output_queue = queue
        self._federation.set_output_queue(queue)

    async def run(self, shutdown_event: asyncio.Event):
        """Run the polling loop."""
        logger.info("Data poller starting...")

        tasks = [asyncio.create_task(self._federation.run(shutdown_event))]

        if self.config.webhook_enabled:
            tasks.append(asyncio.create_task(self._run_webhook_server(shutdown_event)))

        # Wait for all tasks or shutdown
        try:
            await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            logger.info("Polling tasks cancelled")

    async def _run_webhook_server(self, shutdown_event: asyncio.Event):
        """Run a simple webhook server for external ingestion."""
        from aiohttp import web

        def reject(request: web.Request, reason: str, detail: Optional[str] = None):
            record_rejection(
                f"daemon{request.path}", reason, request.remote, detail=detail
            )
            self.stats["webhook_rejections"] = rejection_counts("daemon/")

        async def handle_webhook(request: web.Request) -> web.Response:
            """Handle incoming webhook data."""
            # Fail closed: no token configured => ingestion is disabled, and every
            # request must present a matching bearer (constant-time compare).
            token = self.config.webhook_token
            if not token:
                reject(request, NO_SECRET, "DAEMON_WEBHOOK_TOKEN is not set")
                return web.json_response(
                    {"error": "ingest disabled: server missing DAEMON_WEBHOOK_TOKEN"},
                    status=503,
                )
            presented = (
                request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            )
            # Bytes: a str compare raises on non-ASCII; surrogatepass never raises on
            # the lone surrogates aiohttp leaves for invalid UTF-8.
            if not hmac.compare_digest(
                presented.encode("utf-8", "surrogatepass"), token.encode()
            ):
                reject(request, BAD_TOKEN)
                return web.json_response({"error": "unauthorized"}, status=401)
            try:
                data = await request.json()

                # Support batch or single finding
                findings = data if isinstance(data, list) else [data]

                # A push source's or SQS relay's name is Vigil's to set (#5877): the
                # shared token must not post as one. 400: a retry cannot pass.
                from core.integrations.http_push.descriptor import is_push_source
                from core.integrations.sqs_relay.descriptor import is_relay_source

                forged = {
                    s
                    for f in findings
                    if isinstance(s := f.get("data_source"), str)
                    and (is_push_source(s) or is_relay_source(s))
                }
                if forged:
                    reject(request, PUSH_SOURCE, f"sources={sorted(forged)[:10]}")
                    return web.json_response(
                        {
                            "error": "data_source names a push source; post to "
                            f"/ingest/<source-id> instead: {sorted(forged)[:10]}"
                        },
                        status=400,
                    )

                # Block pushes for a disabled integration: 503 the whole batch so
                # the connector holds its cursor and retries (nothing dropped; feed
                # resumes on re-enable). Only registered-but-disabled sources are
                # blocked, so generic 'webhook'/'flow' pushes are unaffected.
                from core.storage.config_service import get_config_service

                # Run the sync SQLAlchemy lookup off the event loop so a slow or
                # locked DB can't freeze the whole daemon on the ingest hot path.
                disabled = await asyncio.to_thread(
                    lambda: get_config_service().get_disabled_integration_ids()
                )
                blocked = {
                    s for f in findings if (s := f.get("data_source")) in disabled
                }
                if blocked:
                    refused = self.stats["disabled_pushes"]
                    for s in blocked:
                        refused[s] = refused.get(s, 0) + 1
                    reject(
                        request,
                        DISABLED,
                        f"sources={sorted(blocked)[:10]}",
                    )
                    return web.json_response(
                        {
                            "error": f"ingestion disabled for source(s): {sorted(blocked)}"
                        },
                        status=503,
                    )

                for finding_data in findings:
                    finding_id = finding_data.get("finding_id")
                    if not finding_id:
                        import uuid

                        finding_id = f"webhook-{uuid.uuid4().hex[:16]}"
                        finding_data["finding_id"] = finding_id

                # Untrusted payload: coerce to {technique: score or null} once
                # here, before anything is enqueued, so a bad entry 400s the
                # whole batch (via the except below) instead of breaking triage.
                for finding_data in findings:
                    finding_data["mitre_predictions"] = normalize_mitre_predictions(
                        finding_data.get("mitre_predictions"),
                        finding_data["finding_id"],
                        data_source=finding_data.get("data_source"),
                    )

                count = 0
                for finding_data in findings:
                    finding_id = finding_data["finding_id"]
                    if not await self._webhook_dedup.is_processed(finding_id):
                        finding_data["data_source"] = finding_data.get(
                            "data_source", "webhook"
                        )
                        if await self._enqueue_finding(
                            finding_data,
                            "webhook",
                            self._webhook_dedup,
                            finding_id,
                        ):
                            await self._webhook_dedup.mark_processed(finding_id)
                            count += 1
                        else:
                            # Refused (no queue): 503 so the sender retries; what
                            # was accepted before it is deduped on the retry.
                            self.stats["webhook_findings"] += count
                            return web.json_response(
                                {"error": "ingest unavailable: no processing queue"},
                                status=503,
                            )

                self.stats["webhook_findings"] += count
                labels = []
                for finding_data in findings:
                    source = finding_data.get("data_source")
                    labels.append(
                        source.strip()
                        if isinstance(source, str) and source.strip()
                        else "webhook"
                    )
                await asyncio.to_thread(
                    note_success,
                    DAEMON_SOURCE,
                    received=count,
                    labels=labels,
                )
                return web.json_response({"status": "ok", "ingested": count})

            except Exception as e:
                logger.error(f"Webhook error: {e}")
                await asyncio.to_thread(note_dropped, DAEMON_SOURCE)
                return web.json_response({"error": str(e)}, status=400)

        async def health_check(request: web.Request) -> web.Response:
            """Health check endpoint."""
            return web.json_response({"status": "healthy"})

        app = web.Application()
        app.router.add_post("/ingest", handle_webhook)
        app.router.add_post("/webhook", handle_webhook)
        app.router.add_get("/health", health_check)
        # Declared push sources (services/daemon/push.py). The second form
        # carries the secret in the path, so this server keeps no access log.
        push = PushIntake(
            lambda: self._output_queue,
            on_reject=lambda: self.stats.update(
                webhook_rejections=rejection_counts("daemon/")
            ),
        )
        app.router.add_post("/ingest/{source}", push.handle)
        app.router.add_post("/ingest/{source}/{secret}", push.handle)

        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        site = web.TCPSite(
            runner, get_settings().daemon_webhook_bind_host, self.config.webhook_port
        )

        logger.info(f"Webhook server starting on port {self.config.webhook_port}")
        try:
            await site.start()
        except OSError as e:
            # Don't re-raise: the other polling tasks must keep running.
            logger.error(
                "Webhook server failed to bind port %s: %s", self.config.webhook_port, e
            )
            await runner.cleanup()
            return

        # Heartbeat while this task is serving. A failed bind returned above
        # and did not tick. About a second, inside this task.
        while not shutdown_event.is_set():
            if self._note_pass is not None:
                self._note_pass()
            try:
                await asyncio.wait_for(shutdown_event.wait(), timeout=1.0)
                break
            except asyncio.TimeoutError:
                pass

        await runner.cleanup()
        logger.info("Webhook server stopped")

    async def _enqueue_finding(
        self,
        finding: Dict[str, Any],
        source: str,
        dedup: Optional[RedisDedupSet] = None,
        dedup_key: Optional[str] = None,
    ) -> bool:
        """Hand a finding off for processing. True if it was accepted.

        Callers must not mark a finding processed unless this returns True:
        the dedup key is what makes a retry possible, so marking a finding that
        was never stored drops it permanently.

        The item carries the dedup set and the exact key about to be marked.
        If the processor gives up on the store, it forgets that key on this same
        instance. The queue is still in-process, so a daemon stop between put
        and the store drops the finding. A durable queue is a separate change.
        With no queue the finding is refused: storing it directly would skip
        triage and the response gate.
        """
        if self._output_queue is None:
            logger.error(
                "Refusing finding %s from %s: no output queue",
                finding.get("finding_id"),
                source,
            )
            return False
        await self._output_queue.put(
            {
                "type": "finding",
                "source": source,
                "data": finding,
                "timestamp": utcnow().isoformat(),
                "dedup": dedup,
                "dedup_key": dedup_key,
            }
        )
        logger.debug(f"Enqueued finding {finding.get('finding_id')} from {source}")
        return True
