# How a client answers the gateway, in one place. Bifrost owns the limits; what
# both processes need is the same reading of its refusals.
#
# 402 is terminal: the budget is gone and waiting will not bring it back.
# 429 is not: it means slow down, and a client that reports it as a budget
# failure turns a two-second wait into a failed run.
#
# The agent worker applies this in services/agent/core/limiter.ts. This is the
# Python half, and the two must not drift.

from __future__ import annotations

import asyncio
import logging
import random
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, TypeVar

logger = logging.getLogger(__name__)

T = TypeVar("T")

ATTEMPTS = 3
BASE_BACKOFF_S = 0.5
JITTER_S = 0.25

# Transient: the gateway or the provider behind it could not take the call now.
RETRYABLE = frozenset({429, 500, 502, 503})

# A ceiling was reached rather than a server stumbling. These answer the same way every
# attempt, so they get one more try and not three, each of which bills tokens the
# gateway discards. A failure with no status (a dead socket) shares that one extra
# try. Mirrored in the agent layer's limiter.ts.
CEILING = frozenset({408, 504})

# The budget is spent. Retrying spends nothing and answers nothing.
EXHAUSTED = 402


def status_of(error: BaseException) -> Optional[int]:
    status = getattr(error, "status_code", None)
    return status if isinstance(status, int) else None


def retry_after_s(error: BaseException) -> Optional[float]:
    headers = getattr(getattr(error, "response", None), "headers", None) or getattr(
        error, "headers", None
    )
    if not headers:
        return None
    try:
        raw = headers.get("retry-after")
    except AttributeError:
        return None
    try:
        return float(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None


def _body_of(error: BaseException) -> str:
    for attr in ("message", "body"):
        value = getattr(error, attr, None)
        if value:
            return str(value)
    response = getattr(error, "response", None)
    return getattr(response, "text", "") or "" if response is not None else ""


# Jittered, so callers that hit a 429 together do not come back in step.
def backoff_s(attempt: int, error: BaseException) -> float:
    stated = retry_after_s(error)
    base = stated if stated is not None else BASE_BACKOFF_S * (2**attempt)
    return base + random.random() * JITTER_S  # noqa: S311 — spacing retries, not crypto


async def through_gateway(
    call: Callable[[], Awaitable[T]],
    *,
    attempts: int = ATTEMPTS,
    log: Optional[List[Dict[str, Any]]] = None,
) -> T:
    """Run an upstream call, retrying what the gateway says is transient.

    Raises ``BudgetExceeded`` on 402 and nothing else: a 429 that survives every
    attempt is re-raised as itself, so it reads as the rate limit it was. Each
    request is appended to ``log`` in the agent layer's ``ModelAttempt`` shape
    (services/agent/contracts/budget.ts).
    """
    from core.llm.cost.budget import BudgetExceeded

    last: BaseException
    blind = 0
    for attempt in range(attempts):
        started = time.monotonic()
        try:
            result = await call()
        except asyncio.CancelledError:
            # The request was sent: a stopped call still shows it.
            if log is not None:
                log.append(_attempt(attempt, started, "cancelled", None))
            raise
        except Exception as error:  # noqa: BLE001 — re-raised below unless retryable
            status = status_of(error)
            if log is not None:
                log.append(
                    _attempt(
                        attempt, started, f"{type(error).__name__}: {error}", status
                    )
                )
            if status == EXHAUSTED:
                body = _body_of(error)
                raise BudgetExceeded(
                    tier=_tier_of(body),
                    message=body or "Bifrost reported the budget is spent",
                    status_code=status,
                ) from error
            # No status is retried only when nothing came back (a dead socket, a
            # timeout); an error raised over a reply would bill the retry again.
            if status is None and not _transport_error(error):
                raise
            if status is None or status in CEILING:
                blind += 1
                if blind > 1:
                    raise
            elif status not in RETRYABLE:
                raise
            last = error
            if attempt == attempts - 1:
                logger.warning(
                    "gateway retries exhausted: last status %s after %d attempts",
                    status,
                    attempt + 1,
                )
                break
            wait = backoff_s(attempt, error)
            logger.info(
                "gateway returned %s; retrying in %.2fs (attempt %d/%d)",
                status,
                wait,
                attempt + 1,
                attempts,
            )
            await asyncio.sleep(wait)
        else:
            if log is not None:
                entry = _attempt(attempt, started, None, None)
                log.append({**entry, "outcome": "ok"})
            return result
    raise last


def _attempt(
    attempt: int, started: float, message: Optional[str], status: Optional[int]
) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "attempt": attempt + 1,
        "outcome": "failed",
        "duration_ms": int((time.monotonic() - started) * 1000),
    }
    if message is not None:
        entry["message"] = message[:500]
    if status is not None:
        entry["status"] = status
    return entry


# The SDK's and httpx's names for a request that got no answer, matched by name
# so this module needs neither import.
_TRANSPORT = frozenset({"APIConnectionError", "APITimeoutError", "TransportError"})


def _transport_error(error: BaseException) -> bool:
    if isinstance(error, (OSError, TimeoutError, asyncio.TimeoutError)):
        return True
    return any(cls.__name__ in _TRANSPORT for cls in type(error).__mro__)


# Which budget ran out, when the gateway says so in the body. Only reached on a
# 402, so there is no rate-limit tier: that is not a budget.
def _tier_of(body: str) -> str:
    lowered = (body or "").lower()
    for tier in ("team", "customer"):
        if tier in lowered:
            return tier
    return "virtual_key"


# For a call that already happened -- a stream that died partway -- where there
# is nothing left to retry. Same reading of the status, no second attempt.
def translate(error: BaseException) -> BaseException:
    from core.llm.cost.budget import BudgetExceeded

    if status_of(error) != EXHAUSTED:
        return error
    body = _body_of(error)
    return BudgetExceeded(
        tier=_tier_of(body),
        message=body or "Bifrost reported the budget is spent",
        status_code=EXHAUSTED,
    )
