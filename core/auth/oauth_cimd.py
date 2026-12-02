"""Client ID metadata documents: fetch, check and cache-time (MCP 2026-07-28).

A client whose ``client_id`` is an https URL publishes its registration as a
JSON document at that URL (draft-ietf-oauth-client-id-metadata-document-00).
The authorization server fetches it instead of taking a ``/register`` call.
``core/auth/oauth_server.py`` decides when to fetch and stores the result;
this module only answers three questions about one URL:

* **Is it a document URL Vigil will fetch?** (:func:`id_refusal`) https, a
  path without dot segments, no query, fragment or userinfo, a host name rather
  than an address, the default port, at most 2000 characters.
* **What is there?** (:func:`fetch`) The fetch is anonymous and attacker-chosen,
  so it is boxed in: the name is resolved once and refused if any address is
  not globally routable (loopback, private, link-local, the cloud metadata
  address, CGNAT, reserved). The connection goes to the address that was
  checked, with the name kept for SNI and the certificate, so a second DNS
  answer cannot move it. No redirects, no proxy from the environment, 5 seconds
  in all, 5 KB at most, and a JSON content type.
* **Is the document acceptable?** (:func:`validate`) The registration rules
  Vigil applies to every client: public (``none``), the code flow, the ``mcp``
  scope, at most 10 redirect URIs that are loopback or https. Whether each
  https redirect is *trusted* is the operator's call and is made by the caller.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Optional
from urllib.parse import urlsplit

import httpx

from core.platform.url_safety import _is_blocked_ip

MAX_ID = 2000
MAX_BYTES = 5 * 1024
FETCH_SECONDS = 5.0
MIN_CACHE = timedelta(minutes=5)
MAX_CACHE = timedelta(hours=24)
# A document with no cache headers is fetched again after this.
DEFAULT_CACHE = timedelta(hours=1)
# A URL that just failed is not fetched again for this long.
FAILURE_HOLD = 60.0
MAX_REDIRECT_URIS = 10
MAX_URI = 2000
MAX_NAME = 200
SCOPE = "mcp"

_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_MAX_AGE = re.compile(r"(?:^|,)\s*max-age\s*=\s*\"?(\d+)\"?\s*(?:,|$)", re.I)


class DocumentError(Exception):
    """The document could not be used. ``reason`` is a sentence an operator
    can act on; ``redirect_uri`` names the URI when one is the reason."""

    def __init__(self, reason: str, redirect_uri: Optional[str] = None):
        super().__init__(reason)
        self.reason = reason
        self.redirect_uri = redirect_uri


@dataclass(frozen=True)
class Fetched:
    """One fetch. ``document`` is None when the server answered 304."""

    document: Optional[dict]
    expires_at: datetime  # naive UTC, like the schema
    etag: Optional[str]
    last_modified: Optional[str]


def looks_like_document_id(client_id: str) -> bool:
    """Whether ``client_id`` is meant as a document URL (and so is never a
    dynamically registered client's id, which is a UUID)."""
    return isinstance(client_id, str) and client_id[:8].lower() == "https://"


def id_refusal(client_id: str) -> Optional[str]:
    """Why Vigil will not fetch ``client_id``, or None when it will."""
    if len(client_id) > MAX_ID:
        return f"A client ID URL may be at most {MAX_ID} characters."
    try:
        parts = urlsplit(client_id)
        port = parts.port
    except ValueError:
        return "The client ID is not a valid URL."
    if parts.scheme != "https":
        return "A client ID URL must use https."
    if not parts.hostname:
        return "The client ID URL has no host."
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return "A client ID URL must not carry a user name or password."
    if parts.query or "?" in client_id:
        return "A client ID URL must not carry a query."
    if parts.fragment or "#" in client_id:
        return "A client ID URL must not carry a fragment."
    if port not in (None, 443):
        return "A client ID URL must use the default https port."
    if _is_address(parts.hostname):
        return "A client ID URL must name a host, not an address."
    if parts.path in ("", "/"):
        return "A client ID URL must have a path."
    if any(seg in (".", "..") for seg in parts.path.split("/")):
        return "A client ID URL must not contain . or .. path segments."
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in client_id):
        return "A client ID URL must not contain spaces or control characters."
    return None


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _unroutable(address: str) -> Optional[str]:
    blocked, reason = _is_blocked_ip(address)
    if blocked:
        return reason
    ip = ipaddress.ip_address(address)
    mapped = getattr(ip, "ipv4_mapped", None)
    if not (mapped or ip).is_global:
        return "address not globally routable"
    return None


async def _resolve(host: str) -> str:
    """One checked address for ``host``. Every address it resolves to must pass."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise DocumentError(f"The client ID host {host} does not resolve.") from None
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    if not addresses:
        raise DocumentError(f"The client ID host {host} does not resolve.")
    for address in addresses:
        why = _unroutable(address)
        if why:
            raise DocumentError(
                f"The client ID host {host} resolves to an address Vigil will "
                f"not fetch from ({why})."
            )
    return addresses[0]


def _cache_until(headers: httpx.Headers, now: datetime) -> datetime:
    """When to fetch again: Cache-Control, then Expires, within the bounds."""
    control = headers.get("cache-control", "")
    lifetime: Optional[timedelta] = None
    if re.search(r"(?:^|,)\s*(no-store|no-cache)\b", control, re.I):
        lifetime = MIN_CACHE
    elif match := _MAX_AGE.search(control):
        lifetime = timedelta(seconds=int(match.group(1)))
    elif expires := headers.get("expires"):
        try:
            when = parsedate_to_datetime(expires)
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            lifetime = when.astimezone(timezone.utc).replace(tzinfo=None) - now
        except (TypeError, ValueError, IndexError, OverflowError):
            lifetime = MIN_CACHE  # RFC 9111: an invalid Expires is already stale
    if lifetime is None:
        lifetime = DEFAULT_CACHE
    return now + min(max(lifetime, MIN_CACHE), MAX_CACHE)


async def fetch(
    client_id: str,
    etag: Optional[str] = None,
    last_modified: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Fetched:
    """Fetch the document at ``client_id``. DocumentError on any failure.

    ``client_id`` must already have passed :func:`id_refusal`. ``etag`` and
    ``last_modified`` make it a conditional request.
    """
    try:
        return await asyncio.wait_for(
            _fetch(client_id, etag, last_modified, now), timeout=FETCH_SECONDS
        )
    except asyncio.TimeoutError:
        raise DocumentError(
            f"The client ID document did not arrive within {FETCH_SECONDS:g} seconds."
        ) from None


async def _fetch(
    client_id: str,
    etag: Optional[str],
    last_modified: Optional[str],
    now: Optional[datetime],
) -> Fetched:
    parts = urlsplit(client_id)
    host = parts.hostname
    address = await _resolve(host)
    literal = f"[{address}]" if ":" in address else address
    target = f"https://{literal}{parts.path}"
    headers = {"Host": host, "Accept": "application/json"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(FETCH_SECONDS),
        ) as client:
            request = client.build_request(
                "GET", target, headers=headers, extensions={"sni_hostname": host}
            )
            response = await client.send(request, stream=True)
            try:
                received = datetime.now(timezone.utc).replace(tzinfo=None)
                when = now or received
                if response.status_code == 304 and (etag or last_modified):
                    return Fetched(
                        None,
                        _cache_until(response.headers, when),
                        response.headers.get("etag") or etag,
                        response.headers.get("last-modified") or last_modified,
                    )
                if response.status_code != 200:
                    raise DocumentError(
                        f"The client ID URL answered HTTP {response.status_code}."
                    )
                kind = response.headers.get("content-type", "").split(";")[0].strip()
                if not (kind == "application/json" or kind.endswith("+json")):
                    raise DocumentError("The client ID document is not served as JSON.")
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_BYTES:
                        raise DocumentError(
                            f"The client ID document is larger than {MAX_BYTES} bytes."
                        )
            finally:
                await response.aclose()
    except httpx.HTTPError as exc:
        raise DocumentError(
            f"The client ID document could not be fetched ({type(exc).__name__})."
        ) from None
    try:
        document = json.loads(bytes(body).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise DocumentError("The client ID document is not valid JSON.") from None
    if not isinstance(document, dict):
        raise DocumentError("The client ID document is not a JSON object.")
    return Fetched(
        document,
        _cache_until(response.headers, when),
        response.headers.get("etag"),
        response.headers.get("last-modified"),
    )


def is_loopback(uri: str) -> bool:
    parts = urlsplit(uri)
    return parts.scheme in ("http", "https") and parts.hostname in _LOOPBACK


def _strings(value, field: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise DocumentError(
            f"The client ID document's {field} is not a list of strings."
        )
    return value


def validate(client_id: str, document: dict) -> dict:
    """The parts of ``document`` Vigil keeps, checked. DocumentError otherwise.

    Returns ``{"client_id", "client_name", "redirect_uris", "client_uri"}``
    with redirect URIs in the form the SDK compares them in.
    """
    from mcp.shared.auth import OAuthClientMetadata
    from pydantic import ValidationError

    if document.get("client_id") != client_id:
        raise DocumentError(
            "The client ID document's client_id does not equal the URL it was "
            "fetched from."
        )
    name = document.get("client_name")
    if not isinstance(name, str) or not name.strip():
        raise DocumentError("The client ID document has no client_name.")
    uris = _strings(document.get("redirect_uris"), "redirect_uris")
    if not uris:
        raise DocumentError("The client ID document lists no redirect_uris.")
    if len(uris) > MAX_REDIRECT_URIS or any(len(u) > MAX_URI for u in uris):
        raise DocumentError(
            f"A client may list at most {MAX_REDIRECT_URIS} redirect URIs of up "
            f"to {MAX_URI} characters."
        )
    method = document.get("token_endpoint_auth_method", "none")
    if method != "none":
        raise DocumentError(
            f"The client asks for token_endpoint_auth_method {str(method)[:40]}; "
            "Vigil accepts only public clients (none) with PKCE."
        )
    if "client_secret" in document or "client_secret_expires_at" in document:
        raise DocumentError("A client ID document must not carry a client secret.")
    if "grant_types" in document and "authorization_code" not in _strings(
        document["grant_types"], "grant_types"
    ):
        raise DocumentError("The client does not use the authorization_code grant.")
    if "response_types" in document and "code" not in _strings(
        document["response_types"], "response_types"
    ):
        raise DocumentError("The client does not use the code response type.")
    scope = document.get("scope")
    if scope is not None and (not isinstance(scope, str) or SCOPE not in scope.split()):
        raise DocumentError(f"The client's scope does not include {SCOPE}.")

    normalized: list[str] = []
    for uri in uris:
        if "#" in uri:
            raise DocumentError(
                f"Redirect URI {uri[:MAX_URI]} carries a fragment.", redirect_uri=uri
            )
        try:
            parsed = str(OAuthClientMetadata(redirect_uris=[uri]).redirect_uris[0])
        except ValidationError:
            raise DocumentError(
                f"Redirect URI {uri[:MAX_URI]} is not a valid URL.", redirect_uri=uri
            ) from None
        if not is_loopback(parsed) and urlsplit(parsed).scheme != "https":
            raise DocumentError(
                f"Redirect URI {parsed} is neither loopback nor https.",
                redirect_uri=parsed,
            )
        if parsed not in normalized:
            normalized.append(parsed)

    client_uri = document.get("client_uri")
    if not (
        isinstance(client_uri, str)
        and len(client_uri) <= MAX_URI
        and urlsplit(client_uri).scheme == "https"
        and urlsplit(client_uri).hostname == urlsplit(client_id).hostname
    ):
        client_uri = None
    return {
        "client_id": client_id,
        "client_name": name.strip()[:MAX_NAME],
        "redirect_uris": normalized,
        "client_uri": client_uri,
    }


class FailureHold:
    """URLs that just failed, held off for ``FAILURE_HOLD`` seconds, bounded.

    A hold is taken under a ``key`` (the operator's allow lists when it was
    taken); asked under a different key it no longer holds, so allowing a
    refused client takes effect on its next try rather than a minute later.
    """

    def __init__(self, limit: int = 4096):
        self._until: dict[str, tuple[float, str, object]] = {}
        self._limit = limit

    def reason(self, client_id: str, key: object = None) -> Optional[str]:
        entry = self._until.get(client_id)
        if entry is None:
            return None
        if entry[0] <= time.monotonic() or entry[2] != key:
            self._until.pop(client_id, None)
            return None
        return entry[1]

    def hold(self, client_id: str, reason: str, key: object = None) -> None:
        if len(self._until) >= self._limit:
            now = time.monotonic()
            for k in [k for k, v in self._until.items() if v[0] <= now]:
                self._until.pop(k, None)
            while len(self._until) >= self._limit:
                self._until.pop(next(iter(self._until)))
        self._until[client_id] = (time.monotonic() + FAILURE_HOLD, reason, key)

    def clear(self, client_id: str) -> None:
        self._until.pop(client_id, None)
