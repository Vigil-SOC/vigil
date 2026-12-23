"""LLM Gateway -- enqueues stateless completions onto the ARQ ``arq:llm`` queue.

The daemon's triage and the AI-insights refresh call through here; the
llm-worker drains the queue under a shared cap on calls in flight, with ARQ's
job persistence and retries. A job no worker has started within its timeout is
dropped by the worker, not run late: ``submit`` sets the job's expiry to it. A
job a worker has started is waited for up to ``LLM_JOB_TIMEOUT`` (the worker's
own limit on one call); ``LLMJobTimeout`` says that limit was the one hit.
"""

import asyncio
import json
import logging
from typing import Any, Dict, Optional

from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from arq.jobs import DeserializationError, JobStatus
from arq.worker import JobExecutionFailed

from core.config import get_settings
from core.llm.security import redact_credentials
from core.redis_client import arq_redis_settings

logger = logging.getLogger(__name__)

QUEUE_NAME = "arq:llm"


class LLMJobTimeout(asyncio.TimeoutError):
    """A worker started the call and it did not finish within LLM_JOB_TIMEOUT.

    A plain ``asyncio.TimeoutError`` from ``submit`` means no worker started
    the job within ``timeout``.
    """


# Jobs and results on the queue are JSON, so ``redis-cli GET arq:result:<id> | jq``
# reads them and nothing is unpickled from Redis. arq turns a result it cannot
# serialize into a string and ``Job.result()`` into a SerializationError, which
# would hide a worker timeout, an expired job and spent retries from callers; so
# an exception is stored as a tagged dict and rebuilt from a fixed set of types.
_EXC_TAG = "__exception__"


def _encode_default(obj: Any) -> Dict[str, str]:
    if isinstance(obj, Exception):
        return {_EXC_TAG: type(obj).__name__, "message": str(obj)}
    raise TypeError(f"{type(obj).__name__} is not JSON serializable")


def _decode_hook(d: Dict[str, Any]) -> Any:
    name = d.get(_EXC_TAG)
    if name is None:
        return d
    message = d.get("message", "")
    if name == "TimeoutError":
        return asyncio.TimeoutError(message)
    if name == "JobExecutionFailed":
        return JobExecutionFailed(message)
    return RuntimeError(f"{name}: {message}")


def job_serializer(data: Dict[str, Any]) -> bytes:
    return json.dumps(data, default=_encode_default).encode()


def job_deserializer(raw: bytes) -> Dict[str, Any]:
    if raw[:1] == b"\x80":  # pickle protocol marker: written before the JSON format
        logger.error(
            "arq:llm payload is in the old pickle format and is not read; "
            "it was written by a build from before the JSON queue format"
        )
        raise ValueError("payload is in the old pickle format")
    return json.loads(raw, object_hook=_decode_hook)


def redis_settings() -> RedisSettings:
    """ARQ connection settings for the gateway and the llm-worker.

    Public: the llm-worker builds its WorkerSettings from the same values, so
    the queue it drains is the one the gateway enqueues onto. Parsing, password
    decoding and the slow-start retries live in ``core.redis_client``.
    """
    return arq_redis_settings()


# ---------------------------------------------------------------------------
# Gateway -- singleton entry point used by all callers
# ---------------------------------------------------------------------------


class LLMGateway:
    """Enqueues LLM requests onto the ARQ queue.

    Usage::

        gateway = await LLMGateway.create()
        result = await gateway.submit("Analyze this finding ...", model=model)
    """

    def __init__(self, redis_pool: ArqRedis):
        self._pool = redis_pool

    @classmethod
    async def create(cls, settings: Optional[RedisSettings] = None) -> "LLMGateway":
        settings = settings or redis_settings()
        pool = await create_pool(
            settings, job_serializer=job_serializer, job_deserializer=job_deserializer
        )

        # Instrument the underlying Redis client with OTEL tracing
        try:
            from opentelemetry.instrumentation.redis import RedisInstrumentor

            RedisInstrumentor().instrument()
            logger.debug("Redis OTEL instrumentation enabled")
        except Exception as _inst_err:
            logger.debug("Redis OTEL instrumentation skipped: %s", _inst_err)

        return cls(pool)

    async def close(self):
        if self._pool:
            await self._pool.aclose()

    # -- Trace context helpers -----------------------------------------------

    @staticmethod
    def _get_traceparent() -> str:
        """Capture the current W3C traceparent for ARQ job propagation."""
        try:
            from core.telemetry import inject_traceparent

            carrier: Dict[str, str] = {}
            inject_traceparent(carrier)
            return carrier.get("traceparent", "")
        except Exception:
            return ""

    async def submit(
        self,
        prompt: str,
        *,
        model: str,
        max_tokens: int = 2048,
        temperature: Optional[float] = None,
        timeout: int = 90,
        provider_id: Optional[str] = None,
        caller: str = "gateway",
        served: Optional[str] = None,
        fallback: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Enqueue one stateless completion and wait for its result.

        ``caller`` and ``served`` (e.g. ``finding:<id>``) go on the call's
        ``llm_interaction_logs`` row. ``fallback`` is the component's
        ``target.fallback_route``, for the gateway to try when the call fails.

        The job expires after ``timeout`` seconds. A worker that picks it up
        later skips it without a model call, so a caller that gave up leaves
        no stale work behind. A job a worker has already started runs to the
        end whether anyone waits or not, so its result is waited for, up to
        ``llm_job_timeout`` (LLM_JOB_TIMEOUT, also the worker's limit on one
        call), instead of being thrown away; running past it raises
        ``LLMJobTimeout``. A local model can spend most of ``timeout`` loading
        before it answers.

        Sign-in values in ``prompt`` are masked first, so the Redis job, its
        retries and every path the worker takes hold only masked text.
        """
        prompt = redact_credentials(prompt)
        job = await self._pool.enqueue_job(
            "llm_call",
            prompt=prompt,
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            provider_id=provider_id,
            caller=caller,
            served=served,
            # Only when set, so a worker older than the field still takes the job.
            **({"fallback": fallback} if fallback else {}),
            traceparent=self._get_traceparent(),
            _queue_name=QUEUE_NAME,
            _expires=timeout,
        )
        try:
            try:
                return await job.result(timeout=timeout)
            except asyncio.TimeoutError:
                # Either the first wait ran out, or the worker's own timeout came
                # back as the stored result; both mean the call had started.
                if await job.status() not in (
                    JobStatus.in_progress,
                    JobStatus.complete,
                ):
                    raise
                limit = get_settings().llm_job_timeout
                try:
                    return await job.result(timeout=limit)
                except asyncio.TimeoutError as exc:
                    raise LLMJobTimeout(f"call exceeded {limit}s") from exc
        except DeserializationError as exc:
            logger.error(
                "arq job result deserialization failed (unreadable or old-format "
                "result in Redis): %s",
                exc,
            )
            raise RuntimeError(f"LLM job result deserialization failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_gateway: Optional[LLMGateway] = None
_gateway_lock = asyncio.Lock()


async def get_llm_gateway() -> LLMGateway:
    """Return (or create) the module-level LLMGateway singleton."""
    global _gateway
    if _gateway is not None:
        return _gateway
    async with _gateway_lock:
        if _gateway is not None:
            return _gateway
        _gateway = await LLMGateway.create()
        logger.info("LLMGateway initialized (connected to Redis)")
        return _gateway


async def close_llm_gateway():
    """Shut down the gateway (call on app shutdown)."""
    global _gateway
    if _gateway:
        await _gateway.close()
        _gateway = None
        logger.info("LLMGateway closed")
