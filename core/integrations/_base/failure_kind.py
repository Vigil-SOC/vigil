"""The MCP failure kind of a SIEM request that failed, from typed evidence.

Builds on ``core.federation.error_kind.kind_of`` (never message text) and maps
its buckets to the kinds ``run_tool`` carries (#6340). None means nothing typed
the failure, so the caller leaves the kind off and it reads as ``undetermined``.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import httpx

from core.federation.error_kind import kind_of

_BUCKETS = {
    "network": "unavailable",  # connect failures; a timeout is split out below
    "auth": "unavailable",  # the credential was refused
    "config": "unavailable",
    "quota": "backend_error",
    "upstream": "backend_error",
}
_TIMEOUT_NAMES = {"ConnectTimeoutError", "ReadTimeoutError"}  # botocore
_NO_CREDENTIALS = {"NoCredentialsError", "PartialCredentialsError"}  # botocore


def _chain(exc: Optional[BaseException]):
    seen = set()
    stack = [exc]
    while stack:
        cur = stack.pop(0)
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        yield cur
        stack += [cur.__cause__, cur.__context__]


def _status(exc: Optional[BaseException], status: Optional[int]) -> Optional[int]:
    if status is not None:
        return status
    for cur in _chain(exc):
        response = getattr(cur, "response", None)
        code = getattr(response, "status_code", None) or getattr(
            cur, "status_code", None
        )
        if isinstance(code, int):
            return code
    return None


def failure_kind(
    exc: Optional[BaseException] = None, status: Optional[int] = None
) -> Optional[str]:
    """``timeout``, ``unavailable``, ``backend_error`` or ``invalid_args``, else None."""
    for cur in _chain(exc):
        if isinstance(cur, (httpx.TimeoutException, TimeoutError)) or (
            {c.__name__ for c in type(cur).__mro__} & _TIMEOUT_NAMES
        ):
            return "timeout"
    if any(
        {c.__name__ for c in type(cur).__mro__} & _NO_CREDENTIALS for cur in _chain(exc)
    ):
        return "unavailable"
    status = _status(exc, status)
    # A 400 is the backend saying the request itself is malformed.
    if status == 400:
        return "invalid_args"
    return _BUCKETS.get(kind_of(exc, status))


def typed_error(
    message: str, exc: Optional[BaseException] = None, status: Optional[int] = None
) -> Dict[str, Any]:
    """``{"error", "kind"}`` for ``run_tool``; the kind is left off when untyped."""
    kind = failure_kind(exc, status)
    return {"error": message, **({"kind": kind} if kind else {})}
