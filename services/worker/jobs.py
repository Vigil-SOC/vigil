# The ARQ jobs behind LLMGateway, run by `python -m services.worker`. Every call
# passes the rate-limiter semaphore, so concurrent callers cannot exceed the cap.

import asyncio
import contextlib
import logging
import socket
from typing import Any, Dict, Optional

from core.config import get_settings
from core.llm.bifrost.admin import refresh_gateway_rates, run_gateway_rates_refresher
from core.llm.cost.budget import BudgetExceeded
from core.llm.gateway.gateway import (
    QUEUE_NAME,
    job_deserializer,
    job_serializer,
)
from core.llm.gateway.gateway import redis_settings as gateway_redis_settings
from core.llm.outage import report_outage, report_recovered
from core.storage.connection import MissingPostgresPasswordError
from core.telemetry import configure_logging, init_telemetry

logger = logging.getLogger(__name__)

# One outage key per tier. A later successful router call clears each of them.
_BUDGET_TIERS = ("virtual_key", "team", "customer")

MAX_CONCURRENT_LLM_CALLS = get_settings().llm_max_concurrent
LLM_JOB_TIMEOUT = get_settings().llm_job_timeout


async def llm_call(
    ctx: Dict[str, Any],
    prompt: str,
    model: str,
    max_tokens: int,
    temperature: Optional[float],
    traceparent: str = "",
    provider_id: Optional[str] = None,
    caller: str = "gateway",
    served: Optional[str] = None,
    fallback: Optional[str] = None,
) -> Dict[str, Any]:
    # One stateless completion through LLMRouter.dispatch, which writes the
    # call's llm_interaction_logs row. Failures come back as an error dict.
    worker_span = None
    try:
        from opentelemetry.trace import SpanKind

        from core.telemetry import extract_traceparent, get_tracer

        parent_ctx = extract_traceparent({"traceparent": traceparent})
        worker_span = get_tracer("vigil.services.worker.jobs").start_span(
            "llm_worker.execute", context=parent_ctx, kind=SpanKind.CONSUMER
        )
        worker_span.set_attribute("gen_ai.request.model", model)
    except Exception:
        worker_span = None

    from core.llm.router.router import end_span

    error: Optional[str] = None
    try:
        spec = _provider_spec(ctx, provider_id)
        if isinstance(spec, str):
            error = spec
            return {"content": "", "type": "error", "error": error}
        scope = contextlib.nullcontext()
        if worker_span is not None:
            from opentelemetry import trace

            worker_span.set_attribute("gen_ai.system", spec.provider_type)
            # Current for the dispatch, so the router doesn't open a second span.
            scope = trace.use_span(worker_span, end_on_exit=False)
        with scope:
            return await _dispatch(
                ctx,
                spec,
                prompt,
                model,
                max_tokens,
                temperature,
                caller,
                served,
                fallback,
            )
    except BudgetExceeded as exc:
        report_outage(
            logger,
            f"llm-budget-{exc.tier}",
            "LLM budget spent (%s tier); AI calls are refused until it resets",
            exc.tier,
        )
        error = f"{type(exc).__name__}: {exc}"
        return {"content": "", "type": "error", "error": error}
    except asyncio.CancelledError:
        error = "cancelled (job timeout)"
        raise
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        logger.error(
            "llm_call failed (returning error dict): %s",
            error,
            exc_info=True,
        )
        return {"content": "", "type": "error", "error": error}
    finally:
        end_span(worker_span, error)


def _provider_spec(ctx: Dict[str, Any], provider_id: Optional[str]):
    """The provider to dispatch to, or the reason the call can't be made.

    There is no fallback: a job naming no provider, or one that is gone or
    inactive, fails with that reason."""
    if ctx.get("llm_router") is None:
        return "LLM router is not initialized in the worker"
    spec = None
    if provider_id:
        from core.llm.router.router import get_provider_spec

        try:
            spec = get_provider_spec(provider_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to resolve provider %s: %s", provider_id, exc)
            return f"provider {provider_id} could not be read: {exc}"
    if spec is None:
        # Medic's llm.model-substituted rule watches this line.
        logger.warning(
            "llm_call refused: provider %s is missing or inactive", provider_id
        )
        return f"provider {provider_id} is missing or inactive"
    return spec


async def _dispatch(
    ctx: Dict[str, Any],
    spec,
    prompt: str,
    model: str,
    max_tokens: int,
    temperature: Optional[float],
    caller: str,
    served: Optional[str],
    fallback: Optional[str] = None,
) -> Dict[str, Any]:
    in_flight: asyncio.Semaphore = ctx["in_flight"]
    await in_flight.acquire()
    try:
        result = await ctx["llm_router"].dispatch(
            provider=spec,
            messages=[{"role": "user", "content": prompt}],
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            caller=caller,
            served=served,
            fallback=fallback,
        )
    finally:
        in_flight.release()
    for tier in _BUDGET_TIERS:
        report_recovered(
            logger,
            f"llm-budget-{tier}",
            "LLM budget available (%s tier)",
            tier,
        )
    return result


async def on_startup(ctx: Dict[str, Any]):
    configure_logging("INFO")
    try:
        init_telemetry("vigil-llm-worker")
    except Exception as _tel_err:
        logger.warning("Telemetry init failed (non-fatal): %s", _tel_err)

    # Initialize the SQLAlchemy DB manager so downstream code (interaction-log
    # persistence, provider-key resolution) can query the DB. The backend process does this in its FastAPI startup
    # hook; the worker is a separate process and must do it itself.
    try:
        from core.storage.connection import get_db_manager

        db_manager = get_db_manager()
        if db_manager._engine is None:
            db_manager.initialize()
            logger.info("LLM worker: DB manager initialized")
    except MissingPostgresPasswordError:
        raise  # fail closed rather than run without database credentials
    except Exception as _db_err:
        logger.warning(
            "LLM worker DB init failed (interaction logging will be disabled): %s",
            _db_err,
        )

    # This process prices every call it makes, from its own copy of the
    # gateway's rates; without it each one would record as unpriced.
    await refresh_gateway_rates()
    ctx["rates_refresher"] = asyncio.create_task(run_gateway_rates_refresher())
    # A cap on calls in flight, not a rate limit: the rate is Bifrost's, and
    # how a client answers its refusals is core.llm.gateway_retry's.
    ctx["in_flight"] = asyncio.Semaphore(MAX_CONCURRENT_LLM_CALLS)

    # Every call goes through the router; without it each job fails with that
    # reason rather than the worker refusing to start.
    try:
        from core.llm.router.router import LLMRouter

        ctx["llm_router"] = LLMRouter()
        logger.info(
            "LLM router initialized (Bifrost URL=%s)", ctx["llm_router"].bifrost_url
        )
    except Exception as _router_err:
        ctx["llm_router"] = None
        logger.warning("LLM router init skipped (non-fatal): %s", _router_err)

    logger.info(f"LLM worker started (max_concurrent={MAX_CONCURRENT_LLM_CALLS})")


async def on_shutdown(ctx: Dict[str, Any]):
    logger.info("LLM worker shutting down")
    refresher = ctx.get("rates_refresher")
    if refresher is not None:
        refresher.cancel()


class WorkerSettings:
    functions = [llm_call]
    # ARQ reads this attribute by name; alias the import so the class
    # attribute does not shadow the function producing it.
    redis_settings = gateway_redis_settings()
    queue_name = QUEUE_NAME
    # The same JSON pair the gateway enqueues and reads results with.
    job_serializer = staticmethod(job_serializer)
    job_deserializer = staticmethod(job_deserializer)
    max_jobs = MAX_CONCURRENT_LLM_CALLS
    job_timeout = LLM_JOB_TIMEOUT
    retry_jobs = True
    max_tries = 3
    on_startup = on_startup
    on_shutdown = on_shutdown
    # The Helm liveness probe runs `arq --check` against this key. ARQ's default
    # interval is 3600 s, which would leave a wedged worker undetected for an
    # hour; the key now lives health_check_interval + 1 s and is rewritten from
    # the poll loop, so it lapses ~31 s after the loop stops turning.
    health_check_interval = 30
    # Per pod, not ARQ's per-queue default: replicas share the queue, so with a
    # shared key one healthy replica would vouch for a wedged one, and any
    # replica's clean shutdown (Worker.close deletes the key) would fail every
    # other replica's probe. The probe execs in the same container, so it
    # resolves the same hostname.
    health_check_key = f"{QUEUE_NAME}:health-check:{socket.gethostname()}"
