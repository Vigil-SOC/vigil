"""Is this container's llm-worker polling? Exit 0 yes, 1 no.

``python -m services.worker.health`` is the Helm probes' and Compose's health
check. It reads the key the worker's poll loop rewrites every 30 s, as
``arq --check`` does, without importing the worker: ``arq --check`` loads
``services.worker.jobs`` and everything behind it on each call, which outlasts a
10 s probe on half a CPU. It also ends itself, because kubelet leaves an exec
probe that timed out running beside the next one.
"""

import signal
import socket
import sys

# The probes' timeoutSeconds and Compose's healthcheck timeout.
DEADLINE_S = 10


def health_check_key() -> str:
    """Per container, not ARQ's per-queue default: replicas share the queue, so
    with a shared key one healthy replica would vouch for a wedged one, and any
    replica's clean shutdown (Worker.close deletes the key) would fail every
    other replica's probe. The probe execs in the worker's own container, so both
    resolve the same hostname."""
    from core.llm.gateway.gateway import QUEUE_NAME

    return f"{QUEUE_NAME}:health-check:{socket.gethostname()}"


def main() -> int:
    from redis import RedisError

    from core.redis_client import open_sync_redis, redact_logged_text

    try:
        with open_sync_redis(socket_connect_timeout=3, socket_timeout=3) as redis:
            if redis.exists(health_check_key()):
                return 0
    except (RedisError, OSError) as exc:
        print(f"Redis did not answer: {redact_logged_text(str(exc))}", file=sys.stderr)
        return 1
    print("no health key: the worker has not polled in 31 s", file=sys.stderr)
    return 1


if __name__ == "__main__":
    signal.alarm(DEADLINE_S)  # default action: end the process
    sys.exit(main())
