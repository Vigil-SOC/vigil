"""The reply edge for hidden identities (#6994).

The hidden-identity gate marks a request whose reply is to be hidden: a route
covered with ``hides=True``, a caller without ``entities.clear``. Here the
finished body of such a reply is held, rewritten once by
``core.auth.hidden_identities.hide`` and sent, with any extra known values the
handler put under ``KNOWN_SCOPE_KEY`` (a chat history's run, #6999) and, on a
``/{case_id}`` route, the case's linked alerts (#6997). It fails closed: a body that is
not JSON, or any error while hiding, is answered 500 "hidden: couldn't be
checked" and the original body is never sent.
"""

import json
import logging
from typing import Optional

from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from core.auth.hidden_identities import UNCHECKED, hide
from core.auth.permissions import (
    DISPLAY_SCOPE_KEY,
    HIDE_SCOPE_KEY,
    KNOWN_SCOPE_KEY,
    REPORT_SCOPE_KEY,
)
from core.cases.case_brief import linked_values

logger = logging.getLogger(__name__)

HIDDEN_HEADER = b"X-Vigil-Identities-Hidden"


def _hidden_body(
    body: bytes,
    content_type: str,
    known: list,
    case_id: Optional[str],
    display: bool = False,
    report: Optional[dict] = None,
) -> bytes:
    if "json" not in content_type:
        raise ValueError(f"not JSON: {content_type or 'no content type'}")
    # A case route's prose names its alerts' values with no field beside them:
    # those alerts' entity fields are known values too (#6997).
    if case_id:
        known = [*known, *linked_values([case_id])]
    # A per-report export hides under its own salt (#7120). A wall display's
    # reply always hides every address (#7119); otherwise the report or the
    # install setting decides.
    options: dict = {}
    if report:
        options["salt"] = report["salt"]
        options["all_ips"] = True if display else report["all_ips"]
    elif display:
        options["all_ips"] = True
    hidden = hide(json.loads(body), known, **options)
    return json.dumps(hidden, separators=(",", ":")).encode()


class HiddenIdentitiesMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start: Message = {}
        chunks: list[bytes] = []

        async def edge(message: Message) -> None:
            nonlocal start
            # The gate has run by the time a reply starts.
            if not scope.get(HIDE_SCOPE_KEY):
                await send(message)
                return
            if message["type"] == "http.response.start":
                start = message
                return
            if message["type"] != "http.response.body":
                return
            chunks.append(message.get("body", b""))
            if message.get("more_body"):
                return
            headers = [
                (k, v)
                for k, v in start.get("headers", [])
                if k.lower() != b"content-length"
            ]
            content_type = next(
                (
                    v.decode("latin-1")
                    for k, v in headers
                    if k.lower() == b"content-type"
                ),
                "",
            )
            status = start.get("status", 200)
            try:
                body = await run_in_threadpool(
                    _hidden_body,
                    b"".join(chunks),
                    content_type,
                    # The handler's extra known values, if it set any (#6999).
                    scope.get(KNOWN_SCOPE_KEY) or [],
                    # Only a reply the handler answered: an error names no case.
                    (
                        (scope.get("path_params") or {}).get("case_id")
                        if status < 300
                        else None
                    ),
                    bool(scope.get(DISPLAY_SCOPE_KEY)),
                    scope.get(REPORT_SCOPE_KEY),
                )
            except Exception as exc:  # noqa: BLE001 - fail closed, whatever it was
                logger.error("hidden identities: reply refused: %s", type(exc).__name__)
                status, body = 500, json.dumps({"detail": UNCHECKED}).encode()
                headers = [(k, v) for k, v in headers if k.lower() != b"content-type"]
                headers.append((b"content-type", b"application/json"))
            # An integration can tell from the reply that it holds pseudonyms.
            headers.append((HIDDEN_HEADER, b"true"))
            headers.append((b"content-length", str(len(body)).encode()))
            await send({**start, "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": body})

        await self.app(scope, receive, edge)
