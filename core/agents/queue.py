# Enqueue agent runs onto the queue the TypeScript agent layer consumes. The
# backend enqueues plain JSON and never writes agent_events.

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from weakref import WeakKeyDictionary

from bullmq import Queue

from core.redis_client import effective_redis_url, open_async_redis
from core.shared_facts import RUN_KIND_PROPS
from core.telemetry import get_meter, inject_traceparent
from core.workflows.hypothesis_subjects import check_subjects

logger = logging.getLogger(__name__)

# No colon: the Node library refuses a queue name containing one, while the
# Python library accepts it and writes the keys anyway. Keys are bull:agent-runs:*.
RUN_QUEUE = "agent-runs"

JOB_SCHEMA_VERSION = 1

# The kinds a run may be enqueued as: tally and subagent are never queued (facts.json).
RUN_KINDS = tuple(kind for kind, props in RUN_KIND_PROPS.items() if props["queueable"])

# BullMQ defaults to one attempt, so a job that throws is permanently failed and
# nothing rescues it: the watchdog sweeps lapsed lease rows, and a job that died on
# its way into leases.claim never wrote one. On a dev box a transient Postgres or
# Redis failure is rare; under Kubernetes -- rolling upgrades, evictions, failover --
# it is routine, and the run would be lost with nothing reaching the console.
#
# Retrying is safe rather than merely tolerable: advance() checks terminal first and
# leases.claim is a conditional UPDATE, so a second attempt takes exactly the path a
# watchdog resume takes -- reachable because a failed attempt hands its lease back
# (services/agent/worker.ts::forget).
#
# The consumer reads these off the job, so the Node worker honours what is set here.
RUN_ATTEMPTS = 3
RUN_BACKOFF = {"type": "exponential", "delay": 5000}


def _redis_url() -> str:
    return effective_redis_url()


# The reason="start" arm of the RunJob union in the agent layer's job contract.
def build_start_job(
    run_id: str,
    run_kind: str,
    request: Dict[str, Any],
    enqueued_by: str,
    principal: Optional[str] = None,
    *,
    actor: Optional[str] = None,
    origin: Optional[str] = None,
    case_id: Optional[str] = None,
) -> Dict[str, Any]:
    # Every start passes here, so a caller that skipped its own early refusal still
    # cannot queue a subject that would stop the hunt at huntSpec. Raises
    # SubjectsRefused: the caller finalises the row it already made.
    check_subjects(request.get("hypothesis_subjects"))
    job = {
        "schema_version": JOB_SCHEMA_VERSION,
        "run_id": run_id,
        "run_kind": run_kind,
        "enqueued_at": datetime.now(timezone.utc).isoformat(),
        "enqueued_by": enqueued_by,
        "reason": "start",
        "request": request,
    }
    # Omitted when there is no person. An empty field would read as one.
    if principal:
        job["principal"] = principal
    # In the clear: the agent service carries the token and does not read it.
    if actor:
        job["actor"] = actor
    if origin:
        job["origin"] = origin
    # Only the case a run was started on; the worker puts it on the run's span.
    if case_id:
        job["case_id"] = str(case_id)
    return job


# A resume carries no request: the ledger holds the spec, and what unblocks the
# run is the decision the agent layer reads back, not anything said here.
def build_resume_job(
    run_id: str,
    run_kind: str,
    enqueued_by: str,
) -> Dict[str, Any]:
    return {
        "schema_version": JOB_SCHEMA_VERSION,
        "run_id": run_id,
        "run_kind": run_kind,
        "enqueued_at": datetime.now(timezone.utc).isoformat(),
        "enqueued_by": enqueued_by,
        "reason": "resume",
    }


_queues: "WeakKeyDictionary[asyncio.AbstractEventLoop, Queue]" = WeakKeyDictionary()

_runs_started: Any = None


# Lazy, not at import: get_meter before init_telemetry hands back a permanent no-op.
def _runs_started_counter() -> Any:
    global _runs_started
    if _runs_started is None:
        _runs_started = get_meter("vigil.agents.queue").create_counter(
            "vigil.runs.started",
            description="Agent runs enqueued to start, by run_kind",
            unit="1",
        )
    return _runs_started


# One per event loop, not per call: a Queue per enqueue costs a Redis connection.
# Keyed by loop because its connection is bound to the one that made it.
def _run_queue() -> Queue:
    loop = asyncio.get_running_loop()
    queue = _queues.get(loop)
    if queue is None:
        queue = Queue(RUN_QUEUE, {"connection": _redis_url()})
        _queues[loop] = queue
    return queue


# Called on shutdown, so the connection does not outlive the loop that made it.
async def close_run_queue() -> None:
    queue = _queues.pop(asyncio.get_running_loop(), None)
    if queue is not None:
        await queue.close()


# ``lifo`` puts the job at the end of bull:agent-runs:wait a worker takes next: an
# alert goes ahead of queued hunts. Never ``priority``, which moves jobs out of the
# wait list the autoscaler counts.
async def enqueue_run(
    job: Dict[str, Any], job_id: Optional[str] = None, *, lifo: bool = False
) -> str:
    # Rides the job so the agent worker's spans continue this request's trace.
    # Absent when tracing is off, and then the job carries nothing.
    traceparent = inject_traceparent().get("traceparent")
    if traceparent:
        job = {**job, "traceparent": traceparent}
    queue = _run_queue()
    try:
        # jobId is the run id for a start, so a double POST dedupes in BullMQ. A
        # resume takes a fresh id: any derived one repeats, and the queue drops it.
        enqueued = await queue.add(
            "run",
            job,
            {
                "jobId": job_id or _default_job_id(job),
                "attempts": RUN_ATTEMPTS,
                "backoff": RUN_BACKOFF,
                **({"lifo": True} if lifo else {}),
            },
        )
        logger.info("enqueued agent run %s (%s)", job["run_id"], job["run_kind"])
        # A resume re-enters a run that was already counted when it started.
        if job.get("reason") == "start":
            _runs_started_counter().add(1, {"run_kind": job["run_kind"]})
        return str(enqueued.id)
    except Exception:
        # A queue that failed is not reused: the next call builds a fresh one
        # rather than inheriting a connection that may already be gone.
        await close_run_queue()
        raise


# Each worker's sweeper tick sets vigil:agent-workers:<name> with a TTL of about a
# lease (services/agent/worker.ts), so a key is a worker that ticked recently. Read
# with SCAN, which never blocks Redis. None is "could not read", which is not "no
# workers": the caller must not act on it.
WORKER_KEY_PREFIX = "vigil:agent-workers:"
WORKERS_READ_TIMEOUT_S = 5


async def workers_running() -> Optional[int]:
    client = open_async_redis(_redis_url())
    try:

        async def count() -> int:
            return sum(
                [1 async for _ in client.scan_iter(f"{WORKER_KEY_PREFIX}*", count=100)]
            )

        return await asyncio.wait_for(count(), WORKERS_READ_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 - an unreadable count is unknown
        logger.warning("could not count running workers: %s", exc)
        return None
    finally:
        try:
            await client.aclose()
        except Exception:  # noqa: BLE001
            pass


async def workers_capacity() -> Optional[Dict[str, int]]:
    """Summed capacity the running workers announce in their presence keys.

    Each value is {"runs": N, "llm": M} (services/agent/worker.ts). A key still
    holding "1", from a worker not yet upgraded, or one that does not read, counts
    in ``unknown`` rather than being guessed at. None is "could not read".
    """
    client = open_async_redis(_redis_url())
    try:

        async def read() -> Dict[str, int]:
            # SCAN may return a key twice; a doubled worker is doubled capacity.
            keys = list(
                {k async for k in client.scan_iter(f"{WORKER_KEY_PREFIX}*", count=100)}
            )
            totals = {"workers": len(keys), "runs": 0, "llm": 0, "unknown": 0}
            values = await client.mget(keys) if keys else []
            for raw in values:
                try:
                    held = json.loads(raw)
                    runs, llm = held["runs"], held["llm"]
                    if not all(type(v) is int and v > 0 for v in (runs, llm)):
                        raise ValueError(raw)
                except (TypeError, ValueError, KeyError):
                    # Old "1", a key that lapsed between SCAN and MGET, or junk.
                    totals["unknown"] += 1
                    continue
                totals["runs"] += runs
                totals["llm"] += llm
            return totals

        return await asyncio.wait_for(read(), WORKERS_READ_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 - an unreadable capacity is unknown
        logger.warning("could not read worker capacity: %s", exc)
        return None
    finally:
        try:
            await client.aclose()
        except Exception:  # noqa: BLE001
            pass


# A start job still in the queue: not taken yet, or between retries (RUN_BACKOFF).
QUEUED_JOB_STATES = ("waiting", "prioritized", "delayed", "paused")


# The BullMQ state of a job ("waiting", "active", "unknown" for no job, ...). None is
# "could not read", which, as for workers_running, the caller must not act on.
async def job_state(job_id: str) -> Optional[str]:
    try:
        state = await asyncio.wait_for(
            _run_queue().getJobState(job_id), WORKERS_READ_TIMEOUT_S
        )
        return state.decode() if isinstance(state, bytes) else str(state)
    except Exception as exc:  # noqa: BLE001 - an unreadable state is unknown
        logger.warning("could not read the state of job %s: %s", job_id, exc)
        try:
            await close_run_queue()  # the next call builds a fresh connection
        except Exception:  # noqa: BLE001
            pass
        return None


# Jobs no worker has taken yet. None is "could not read", never 0.
async def jobs_queued() -> Optional[int]:
    try:
        counts = await asyncio.wait_for(
            _run_queue().getJobCounts(*QUEUED_JOB_STATES), WORKERS_READ_TIMEOUT_S
        )
        return sum(int(n) for n in counts.values())
    except Exception as exc:  # noqa: BLE001 - an unreadable count is unknown
        logger.warning("could not count queued jobs: %s", exc)
        try:
            await close_run_queue()
        except Exception:  # noqa: BLE001
            pass
        return None


def _default_job_id(job: Dict[str, Any]) -> str:
    if job.get("reason") == "start":
        return str(job["run_id"])
    return f"{job['run_id']}:{uuid.uuid4()}"


def new_run_id() -> str:
    return str(uuid.uuid4())
