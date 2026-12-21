"""Vigil as an OAuth client of a remote MCP server (#6677, #6678).

A remote catalogue entry or declared source that carries ``oauth`` is connected
once by an admin (Connect, then the callback). After that every process reads
it with the stored grant and renews the access token with no person present.

The pinned ``mcp`` package does the protocol: discovery, registration, PKCE,
the code exchange and refresh. This module is the glue: one secret per server
holding the grant, a cross-process renewal lock, the hold reasons the connect
gate gives, and the four trail events. No token or client secret leaves the
secret: not in a log, an error, a status or the trail.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, Dict, Optional, Tuple
from urllib.parse import urlencode

logger = logging.getLogger(__name__)

# One secret per server: the grant as JSON (D4).
GRANT_PREFIX = "MCP_OAUTH_GRANT_"
# The callback under the public base URL; a fixed path the console proxies route.
CALLBACK_PATH = "/api/mcp/oauth/{name}/callback"
# The Lax cookie that ties a callback to the browser that pressed Connect. The
# session cookie is Strict, so it does not ride the provider's redirect back.
BINDER_COOKIE = "vigil_mcp_oauth"
PENDING_TTL = 600
# Renew this long before the access token's stated expiry.
RENEW_EARLY = 60

NOT_CONNECTED = "not connected"
SIGN_IN_AGAIN = "not checked: sign in again"

# Trail actions (D9), worded in core/audit/words.py.
CONNECTED = "mcp.oauth_connected"
RENEWAL_FAILED = "mcp.oauth_renewal_failed"
REFUSED = "mcp.oauth_refused"
DISCONNECTED = "mcp.oauth_disconnected"


class GrantHeld(Exception):
    """A read stopped before any request: no grant, or a refused one."""


class SignInRefused(Exception):
    """Connect or the callback cannot go on: ``status_code`` and Vigil's words."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code, self.detail = status_code, detail


# --- The grant secret ---------------------------------------------------------


def grant_key(name: str) -> str:
    return GRANT_PREFIX + re.sub(r"[^A-Z0-9]", "_", name.upper())


def _store():
    """The secrets store's write backend. Read there alone, never through
    ``get_secret``: a save also copies the value into this process's
    ``os.environ``, which another process's Disconnect cannot clear."""
    from core.secrets import get_secrets_manager

    return get_secrets_manager().write_backend


def load_grant(name: str) -> Dict[str, Any]:
    raw = _store().get(grant_key(name))
    if not raw:
        return {}
    try:
        grant = json.loads(raw)
    except ValueError:
        logger.warning("The OAuth grant of %s does not parse; treated as absent", name)
        return {}
    return grant if isinstance(grant, dict) else {}


def save_grant(name: str, grant: Dict[str, Any]) -> None:
    from core.secrets import secret_write_failure_detail, set_secret

    key = grant_key(name)
    saved = set_secret(key, json.dumps(grant, sort_keys=True))
    os.environ.pop(key, None)  # noqa: ENV001 - see _store
    if not saved:
        raise SignInRefused(
            500, secret_write_failure_detail("The OAuth grant was not saved")
        )


def hold_reason(name: str, url: Optional[str]) -> Optional[str]:
    """Why a read of ``name`` is held, or None when its grant can be used."""
    return _held(load_grant(name), url)


def _held(grant: Dict[str, Any], url: Optional[str]) -> Optional[str]:
    if grant.get("refused"):
        return SIGN_IN_AGAIN
    # A grant is for the URL it was made at; a moved entry signs in again.
    if not grant.get("tokens") or grant.get("url") != url:
        return NOT_CONNECTED
    return None


def _now_iso() -> str:
    from core.time import utcnow

    return utcnow().isoformat()


def _trail(action: str, *, actor: str, server: str, grant: Dict[str, Any], **fields):
    """One trail entry on its own transaction; the read or change stands without it."""
    from core.auth import trail_events

    try:
        trail_events.safety(
            action,
            actor=actor,
            server=server,
            admin=grant.get("granted_by"),
            **fields,
        )
    except Exception:  # noqa: BLE001
        logger.exception("%s for %s not recorded on the audit trail", action, server)


def _refuse(name: str, reason: str, token: Optional[str], **fields) -> None:
    """Mark the grant refused (D7) and record it once; the gate holds it from now.
    Only the grant whose access ``token`` was refused: not one connected since."""
    from core.audit import trail

    grant = load_grant(name)
    if (
        not grant
        or grant.get("refused")
        or (grant.get("tokens") or {}).get("access_token") != token
    ):
        return
    grant["refused"] = {"reason": reason, "at": _now_iso()}
    grant.pop("renewal_failed", None)
    try:
        save_grant(name, grant)
    except SignInRefused:
        logger.error("The refusal of %s's OAuth grant was not saved", name)
    _trail(
        REFUSED, actor=trail.SYSTEM, server=name, grant=grant, reason=reason, **fields
    )
    logger.warning("OAuth grant of %s refused: %s", name, reason)


def _renewal_failed(name: str, status: int) -> None:
    """A renewal that failed for a reason other than refusal; recorded once per status."""
    from core.audit import trail

    grant = load_grant(name)
    if not grant or grant.get("renewal_failed") == status:
        return
    grant["renewal_failed"] = status
    try:
        save_grant(name, grant)
    except SignInRefused:
        pass
    _trail(RENEWAL_FAILED, actor=trail.SYSTEM, server=name, grant=grant, status=status)


# --- The renewal lock (D6) ----------------------------------------------------


def _lock_key(name: str) -> int:
    digest = hashlib.sha256(f"mcp-oauth:{name}".encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


@asynccontextmanager
async def renewal_lock(name: str):
    """``pg_advisory_xact_lock`` keyed by the server, as core/kev.py takes its own,
    held on a session of its own for the length of one renewal."""
    from sqlalchemy import text

    from core.storage.connection import get_db_session

    session = await asyncio.to_thread(get_db_session)

    def end() -> None:
        try:
            session.rollback()  # ends the transaction, and with it the lock
        finally:
            session.close()

    try:
        await asyncio.to_thread(
            session.execute,
            text("SELECT pg_advisory_xact_lock(:k)"),
            {"k": _lock_key(name)},
        )
        yield
    finally:
        await asyncio.to_thread(end)


# --- Reads --------------------------------------------------------------------


def _models():
    from mcp.shared.auth import (
        OAuthClientInformationFull,
        OAuthMetadata,
        OAuthToken,
        ProtectedResourceMetadata,
    )

    return (
        OAuthClientInformationFull,
        OAuthMetadata,
        OAuthToken,
        ProtectedResourceMetadata,
    )


class _GrantStorage:
    """``TokenStorage`` over the grant secret. A renewal writes the new tokens
    and when it happened; the provider never stores a registration here."""

    def __init__(self, name: str):
        self.name = name

    async def get_tokens(self):
        tokens = (await asyncio.to_thread(load_grant, self.name)).get("tokens")
        return _models()[2].model_validate(tokens) if tokens else None

    async def set_tokens(self, tokens) -> None:
        def write() -> None:
            grant = load_grant(self.name)
            grant["tokens"] = tokens.model_dump(mode="json", exclude_none=True)
            grant["expires_at"] = (
                time.time() + int(tokens.expires_in) if tokens.expires_in else None
            )
            grant["renewed_at"] = _now_iso()
            if tokens.scope:
                grant["scopes"] = tokens.scope
            grant.pop("renewal_failed", None)
            save_grant(self.name, grant)

        await asyncio.to_thread(write)

    async def get_client_info(self):
        client = (await asyncio.to_thread(load_grant, self.name)).get("client")
        return _models()[0].model_validate(client) if client else None

    async def set_client_info(self, client_info) -> None:  # pragma: no cover
        raise GrantHeld(SIGN_IN_AGAIN)


def _apply(context, grant: Dict[str, Any]) -> None:
    """Put a stored grant into a provider's context: tokens, expiry, client and
    the discovered metadata (so a refresh goes to the real token endpoint)."""
    Client, Metadata, Token, Resource = _models()
    if grant.get("tokens"):
        context.current_tokens = Token.model_validate(grant["tokens"])
        expires = grant.get("expires_at")
        context.token_expiry_time = expires - RENEW_EARLY if expires else None
    context.client_info = Client.model_validate(grant["client"])
    if grant.get("metadata"):
        context.oauth_metadata = Metadata.model_validate(grant["metadata"])
    if grant.get("resource_metadata"):
        context.protected_resource_metadata = Resource.model_validate(
            grant["resource_metadata"]
        )
    context.auth_server_url = grant.get("auth_server_url")


def provider(name: str, url: str):
    """The ``httpx2.Auth`` for one remote entry's reads (D5)."""
    from mcp.client.auth import OAuthClientProvider
    from mcp.shared.auth import OAuthClientMetadata
    from mcp.shared.inbound import MCP_PROTOCOL_VERSION_HEADER

    async def sign_in_again(_url: str) -> None:
        # A read never waits for a person.
        raise GrantHeld(SIGN_IN_AGAIN)

    async def no_callback():
        raise GrantHeld(SIGN_IN_AGAIN)

    class GrantProvider(OAuthClientProvider):
        """The library's provider with the grant re-read from the store before each
        request, renewals under the cross-process lock, and a refusal held rather
        than answered with a new sign-in."""

        async def _sync(self) -> None:
            grant = await asyncio.to_thread(load_grant, name)
            if reason := _held(grant, url):
                raise GrantHeld(reason)
            seen = (grant["tokens"].get("access_token"), grant.get("expires_at"))
            if not self._initialized or seen != self._seen:
                _apply(self.context, grant)  # another process renewed: use its grant
                self._initialized, self._seen = True, seen

        _seen: Tuple[Optional[str], Optional[float]] = (None, None)

        async def _renew(self) -> AsyncGenerator[Any, Any]:
            used = self.context.current_tokens.access_token
            if not self.context.can_refresh_token():
                await asyncio.to_thread(
                    _refuse,
                    name,
                    "the grant has expired and holds no refresh token",
                    used,
                )
                raise GrantHeld(SIGN_IN_AGAIN)
            response = yield await self._refresh_token()
            if response.status_code in (400, 401):
                # invalid_grant and kin: revoked, expired or reused. Never retried.
                await asyncio.to_thread(
                    _refuse,
                    name,
                    f"the server refused the renewal (HTTP {response.status_code})",
                    used,
                    status=response.status_code,
                )
                raise GrantHeld(SIGN_IN_AGAIN)
            try:
                # Checked here first: the library logs a body it cannot parse.
                ok = response.status_code == 200 and bool(
                    _models()[2].model_validate_json(await response.aread())
                )
            except Exception:  # noqa: BLE001 - never the body: it may hold a token
                ok = False
            try:
                ok = ok and await self._handle_refresh_response(response)
            except SignInRefused:
                # Renewed at the server, not stored: other processes still hold
                # the rotated refresh token. Said loudly; this one carries on.
                logger.error("The renewed OAuth grant of %s was not saved", name)
                ok = False
            if not ok:
                await asyncio.to_thread(_renewal_failed, name, response.status_code)
                raise RuntimeError(
                    f"renewing the OAuth grant failed (HTTP {response.status_code})"
                )
            self.context.token_expiry_time = (
                self.context.token_expiry_time - RENEW_EARLY
                if self.context.token_expiry_time
                else None
            )

        async def _auth_flow(self, request):
            async with self.context.lock:
                await self._sync()
                self.context.protocol_version = request.headers.get(
                    MCP_PROTOCOL_VERSION_HEADER
                )
                if not self.context.is_token_valid():
                    async with renewal_lock(name):
                        await self._sync()  # another process may have renewed
                        if not self.context.is_token_valid():
                            renew = self._renew()
                            response = None
                            try:
                                while True:
                                    response = yield await renew.asend(response)
                            except StopAsyncIteration:
                                pass
                self._add_auth_header(request)
                response = yield request
                if response.status_code != 401:
                    return
                # Refused: another process may have rotated the grant under this
                # one, or the token was cut short. Renew once, then hold.
                async with renewal_lock(name):
                    held = self.context.current_tokens.access_token
                    await self._sync()
                    if self.context.current_tokens.access_token == held:
                        renew = self._renew()
                        response = None
                        try:
                            while True:
                                response = yield await renew.asend(response)
                        except StopAsyncIteration:
                            pass
                self._add_auth_header(request)
                response = yield request
                if response.status_code == 401:
                    await asyncio.to_thread(
                        _refuse,
                        name,
                        "the server refused the stored grant (HTTP 401)",
                        self.context.current_tokens.access_token,
                        status=401,
                    )
                    raise GrantHeld(SIGN_IN_AGAIN)

    return GrantProvider(
        server_url=url,
        client_metadata=OAuthClientMetadata(redirect_uris=["http://localhost/"]),
        storage=_GrantStorage(name),
        redirect_handler=sign_in_again,
        callback_handler=no_callback,
    )


# --- Connect, callback, disconnect (D8) ---------------------------------------


def redirect_uri(name: str) -> str:
    """``VIGIL_FRONTEND_URL`` plus the fixed callback path; never a request header.
    Refused unless https or loopback, by the check Vigil's own OAuth surface uses."""
    from core.integrations.mcp.surface import oauth_urls, public_base_refusal

    if refused := public_base_refusal():
        raise SignInRefused(409, refused)
    return oauth_urls()["base"] + CALLBACK_PATH.format(name=name)


def binder_path(name: str) -> str:
    from core.auth.auth_cookies import context_path_prefix

    return (
        context_path_prefix() + CALLBACK_PATH.format(name=name).rsplit("/", 1)[0] + "/"
    )


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _client(name: str, url: str, headers: Dict[str, str]):
    from core.integrations.mcp.client import RemoteParams, _remote_http_client

    # Not the read's name, so a discovery 404 is not taken for the read's refusal.
    return _remote_http_client(RemoteParams(f"{name} sign-in", url, headers))


def _context(url: str, scope: Optional[str], redirect: str):
    """A provider context for the library's own exchange and resource rules."""
    from mcp.client.auth import OAuthClientProvider
    from mcp.shared.auth import OAuthClientMetadata
    from mcp.types import LATEST_PROTOCOL_VERSION

    p = OAuthClientProvider(
        server_url=url,
        client_metadata=OAuthClientMetadata(
            redirect_uris=[redirect],
            scope=scope,
            client_name="Vigil",
            grant_types=["authorization_code", "refresh_token"],
            token_endpoint_auth_method="none",
        ),
        storage=_GrantStorage(""),
    )
    p.context.protocol_version = LATEST_PROTOCOL_VERSION
    return p


async def _discover(http, url: str, p) -> Tuple[Optional[str], Any, Any]:
    """(WWW-Authenticate scope, protected resource metadata, server metadata)."""
    from mcp.client.auth.utils import (
        build_oauth_authorization_server_metadata_discovery_urls,
        build_protected_resource_metadata_discovery_urls,
        create_oauth_metadata_request,
        extract_resource_metadata_from_www_auth,
        extract_scope_from_www_auth,
        handle_auth_metadata_response,
        handle_protected_resource_response,
        issuers_match,
        validate_metadata_issuer,
    )

    probe = await http.get(
        url, headers={"Accept": "application/json, text/event-stream"}
    )
    www_scope = (
        extract_scope_from_www_auth(probe) if probe.status_code in (401, 403) else None
    )
    hinted = (
        extract_resource_metadata_from_www_auth(probe)
        if probe.status_code in (401, 403)
        else None
    )
    prm = None
    for candidate in build_protected_resource_metadata_discovery_urls(hinted, url):
        prm = await handle_protected_resource_response(
            await http.send(create_oauth_metadata_request(candidate))
        )
        if prm:
            await p._validate_resource_match(prm)
            p.context.protected_resource_metadata = prm
            p.context.auth_server_url = str(prm.authorization_servers[0])
            break
    expected = p._expected_issuer()
    for candidate in build_oauth_authorization_server_metadata_discovery_urls(
        p.context.auth_server_url, url
    ):
        ok, asm = await handle_auth_metadata_response(
            await http.send(create_oauth_metadata_request(candidate))
        )
        if not ok:
            break
        if asm:
            if p.context.auth_server_url is None and issuers_match(
                str(asm.issuer), expected
            ):
                expected = str(asm.issuer)
            validate_metadata_issuer(asm, expected)
            p.context.oauth_metadata = asm
            return www_scope, prm, asm
    raise SignInRefused(
        502, "The server publishes no authorization server metadata to sign in with"
    )


async def start(
    name: str,
    url: str,
    headers: Dict[str, str],
    oauth: Dict[str, str],
    user_id: str,
    username: str,
    client_id: Optional[str] = None,
    client_secret: Optional[str] = None,
) -> Tuple[str, str]:
    """Discover, identify Vigil, and record a pending sign-in.

    Returns ``(authorization URL, binder)``: the binder goes in the Lax cookie,
    its digest in the pending sign-in. An admin's client ID wins over dynamic
    registration (D2) and is kept for later Connects.
    """
    from mcp.client.auth import PKCEParameters
    from mcp.client.auth.oauth2 import check_registration_usable
    from mcp.client.auth.utils import (
        create_client_registration_request,
        get_client_metadata_scopes,
        handle_registration_response,
    )
    from mcp.shared.auth import OAuthClientInformationFull

    from core.secrets import SECRET_WRITE_REFUSED_DETAIL, secret_writes_refused

    if secret_writes_refused():
        raise SignInRefused(409, SECRET_WRITE_REFUSED_DETAIL)
    redirect = redirect_uri(name)
    grant = await asyncio.to_thread(load_grant, name)
    p = _context(url, oauth.get("scope"), redirect)
    try:
        async with _client(name, url, headers) as http:
            www_scope, prm, asm = await _discover(http, url, p)
            scope = oauth.get("scope") or get_client_metadata_scopes(
                www_scope, prm, asm, p.context.client_metadata.grant_types
            )
            p.context.client_metadata.scope = scope
            issuer = str(asm.issuer)
            stored = grant.get("client") or {}
            if client_id:
                methods = asm.token_endpoint_auth_methods_supported or []
                method = (
                    "none"
                    if not client_secret
                    else (
                        "client_secret_post"
                        if methods and "client_secret_basic" not in methods
                        else "client_secret_basic"
                    )
                )
                client = OAuthClientInformationFull(
                    client_id=client_id,
                    client_secret=client_secret or None,
                    redirect_uris=[redirect],
                    token_endpoint_auth_method=method,
                    grant_types=["authorization_code", "refresh_token"],
                    issuer=issuer,
                )
                source = "admin"
            elif stored and grant.get("client_from") == "admin":
                client, source = (
                    OAuthClientInformationFull.model_validate(stored),
                    "admin",
                )
            elif (
                stored
                and stored.get("issuer") == issuer
                and grant.get("redirect_uri") == redirect
            ):
                client = OAuthClientInformationFull.model_validate(stored)
                source = "registration"
            elif asm.registration_endpoint is None:
                raise SignInRefused(
                    409,
                    "The server offers no dynamic registration; enter the client ID "
                    "its vendor issued for Vigil",
                )
            else:
                response = await http.send(
                    create_client_registration_request(
                        asm,
                        p.context.client_metadata,
                        p.context.get_authorization_base_url(url),
                    )
                )
                if response.status_code not in (200, 201):
                    raise SignInRefused(
                        502,
                        f"The server refused Vigil's registration (HTTP {response.status_code})",
                    )
                client = await handle_registration_response(response)
                check_registration_usable(client)
                client.issuer = issuer
                source = "registration"
    except SignInRefused:
        raise
    except Exception as exc:  # noqa: BLE001
        raise SignInRefused(502, f"Discovery failed: {_words(exc)}")

    pkce = PKCEParameters.generate()
    state = secrets.token_urlsafe(32)
    binder = secrets.token_urlsafe(32)
    params = {
        "response_type": "code",
        "client_id": client.client_id,
        "redirect_uri": redirect,
        "state": state,
        "code_challenge": pkce.code_challenge,
        "code_challenge_method": "S256",
    }
    if p.context.should_include_resource_param(p.context.protocol_version):
        params["resource"] = p.context.get_resource_url()
    if scope:
        params["scope"] = scope
        if "offline_access" in scope.split():
            params["prompt"] = "consent"

    # Pending beside any live grant, which stays usable until the callback lands.
    pending = {
        "state": state,
        "verifier": pkce.code_verifier,
        "binder": _digest(binder),
        "by": user_id,
        "by_name": username,
        "expires_at": time.time() + PENDING_TTL,
        "url": url,
        "redirect_uri": redirect,
        "scope": scope,
        "client": client.model_dump(mode="json", exclude_none=True),
        "client_from": source,
        "metadata": asm.model_dump(mode="json", exclude_none=True),
        "resource_metadata": (
            prm.model_dump(mode="json", exclude_none=True) if prm else None
        ),
        "auth_server_url": p.context.auth_server_url,
    }
    await _update(name, lambda g: {**g, "pending": pending})
    return f"{asm.authorization_endpoint}?{urlencode(params)}", binder


def _words(exc: BaseException) -> str:
    """An error as the admin reads it. A registration or token body the library
    failed to parse is quoted in its message and may hold a secret: kind only."""
    from pydantic import ValidationError

    text = str(exc)
    if isinstance(exc, ValidationError) or "response" in text or "input_value" in text:
        return type(exc).__name__
    return f"{type(exc).__name__}: {text}"[:300]


async def _update(name: str, change) -> None:
    """Read, change and write the grant under the renewal lock, so a renewal in
    another process is neither lost nor written over a new grant."""

    def write() -> None:
        updated = change(load_grant(name))
        if updated:
            save_grant(name, updated)
        else:
            _delete(name)

    async with renewal_lock(name):
        await asyncio.to_thread(write)


async def finish(
    name: str,
    headers: Dict[str, str],
    *,
    state: Optional[str],
    code: Optional[str],
    iss: Optional[str],
    error: Optional[str],
    binder: Optional[str],
    session_user: Optional[str],
) -> str:
    """Complete a pending sign-in; returns the server's name. Any refusal clears the
    pending sign-in and leaves a live grant as it was."""
    from mcp.client.auth.utils import validate_authorization_response_iss

    from core.auth.permissions import missing_permission

    grant = await asyncio.to_thread(load_grant, name)
    pending = grant.get("pending") or {}
    if not (
        pending
        and state
        and secrets.compare_digest(str(pending.get("state")), state)
        and binder
        and secrets.compare_digest(pending.get("binder", ""), _digest(binder))
    ):
        raise SignInRefused(
            400, "No sign-in from this browser is waiting for this server"
        )

    def drop_pending(fresh: Dict[str, Any]) -> Dict[str, Any]:
        fresh.pop("pending", None)
        return fresh if fresh.get("tokens") or fresh.get("refused") else {}

    try:
        if pending["expires_at"] < time.time():
            raise SignInRefused(
                400, "The sign-in took longer than 10 minutes; connect again"
            )
        # Started by the same admin, who still holds the right to connect it.
        if session_user is not None and session_user != pending["by"]:
            raise SignInRefused(403, "Another person started this sign-in")
        if await asyncio.to_thread(
            missing_permission, pending["by"], "integrations.write"
        ):
            raise SignInRefused(
                403, "The admin who started this sign-in may no longer connect it"
            )
        if error:
            word = re.sub(r"[^a-z_]", "", error.lower())[:40] or "an error"
            raise SignInRefused(400, f"The server did not grant access: {word}")
        if not code:
            raise SignInRefused(400, "The server returned no authorization code")

        p = _context(pending["url"], pending.get("scope"), pending["redirect_uri"])
        _apply(
            p.context,
            {
                "client": pending["client"],
                "metadata": pending["metadata"],
                "resource_metadata": pending.get("resource_metadata"),
                "auth_server_url": pending.get("auth_server_url"),
            },
        )
        try:
            validate_authorization_response_iss(iss, p.context.oauth_metadata)
        except Exception:  # noqa: BLE001
            raise SignInRefused(400, "The sign-in came back from another issuer")
        try:
            request = await p._exchange_token_authorization_code(
                code, pending["verifier"]
            )
            async with _client(name, pending["url"], headers) as http:
                response = await http.send(request)
        except Exception as exc:  # noqa: BLE001
            raise SignInRefused(502, f"The code exchange failed: {_words(exc)}")
        if response.status_code not in (200, 201):
            raise SignInRefused(
                502,
                f"The server refused the code exchange (HTTP {response.status_code})",
            )
        stored: Dict[str, Any] = {}

        class _Keep:
            async def set_tokens(self, tokens) -> None:
                stored["tokens"] = tokens

        p.context.storage = _Keep()
        try:
            await p._handle_token_response(response)
        except Exception as exc:  # noqa: BLE001 - the body may hold a token
            raise SignInRefused(
                502, f"The token response was not usable ({type(exc).__name__})"
            )
    except SignInRefused:
        await _update(name, drop_pending)
        raise

    tokens = stored["tokens"]
    new = {
        "url": pending["url"],
        "redirect_uri": pending["redirect_uri"],
        "client": pending["client"],
        "client_from": pending["client_from"],
        "metadata": pending["metadata"],
        "resource_metadata": pending.get("resource_metadata"),
        "auth_server_url": pending.get("auth_server_url"),
        "tokens": tokens.model_dump(mode="json", exclude_none=True),
        "expires_at": (
            time.time() + int(tokens.expires_in) if tokens.expires_in else None
        ),
        "granted_by": pending["by"],
        "granted_by_name": pending["by_name"],
        "granted_at": _now_iso(),
        "scopes": tokens.scope or pending.get("scope"),
        "renewed_at": None,
        "refused": None,
    }
    await _update(name, lambda _old: new)
    await asyncio.to_thread(
        _trail,
        CONNECTED,
        actor=pending["by"],
        server=name,
        grant=new,
        scopes=new["scopes"],
        client=new["client_from"],
    )
    return name


def _delete(name: str) -> None:
    from core.secrets import delete_secret

    if not delete_secret(grant_key(name)):
        raise SignInRefused(500, "The OAuth grant was not deleted")


async def disconnect(name: str, headers: Dict[str, str], user_id: str) -> bool:
    """Ask the server to revoke the grant where it offers that, then delete it.
    Returns whether a revoke request was answered 200."""
    grant = await asyncio.to_thread(load_grant, name)
    if not grant:
        return False
    revoked = False
    endpoint = (grant.get("metadata") or {}).get("revocation_endpoint")
    tokens = grant.get("tokens") or {}
    token = tokens.get("refresh_token") or tokens.get("access_token")
    if endpoint and token and grant.get("client") and grant.get("url"):
        p = _context(
            grant["url"], None, grant.get("redirect_uri") or "http://localhost/"
        )
        try:
            p.context.client_info = _models()[0].model_validate(grant["client"])
            data, auth_headers = p.context.prepare_token_auth(
                {
                    "token": token,
                    "token_type_hint": (
                        "refresh_token"
                        if tokens.get("refresh_token")
                        else "access_token"
                    ),
                    "client_id": p.context.client_info.client_id,
                },
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
            async with _client(name, grant["url"], headers) as http:
                response = await http.post(endpoint, data=data, headers=auth_headers)
            revoked = response.status_code == 200
            if not revoked:
                logger.warning(
                    "Revoking %s's OAuth grant answered HTTP %s",
                    name,
                    response.status_code,
                )
        except Exception as exc:  # noqa: BLE001 - the grant is deleted regardless
            logger.warning(
                "Revoking %s's OAuth grant failed: %s", name, type(exc).__name__
            )
    await asyncio.to_thread(
        _trail, DISCONNECTED, actor=user_id, server=name, grant=grant, revoked=revoked
    )
    await _update(name, lambda _old: {})
    return revoked


def status(name: str, url: Optional[str]) -> Dict[str, Any]:
    """What the card shows (D8): metadata only, never a token or the client secret.
    ``url`` is the entry's as resolved now; a grant made at another reads not connected.
    """
    grant = load_grant(name)
    try:
        callback, callback_refused = redirect_uri(name), None
    except SignInRefused as exc:
        callback, callback_refused = None, exc.detail
    pending = grant.get("pending") or {}
    client = grant.get("client") or pending.get("client") or {}
    held = _held(grant, url)
    return {
        "server": name,
        "state": (
            "connected"
            if held is None
            else "refused" if grant.get("refused") else "not_connected"
        ),
        "reason": held,
        "granted_by": grant.get("granted_by_name"),
        "granted_at": grant.get("granted_at"),
        "scopes": grant.get("scopes"),
        "renewed_at": grant.get("renewed_at"),
        "refused": grant.get("refused"),
        "renewal_failed": grant.get("renewal_failed"),
        "authorization_server": (grant.get("metadata") or {}).get("issuer"),
        "revocable": bool((grant.get("metadata") or {}).get("revocation_endpoint")),
        "client": (
            {
                "client_id": client.get("client_id"),
                "from": grant.get("client_from") or pending.get("client_from"),
                "has_secret": bool(client.get("client_secret")),
            }
            if client
            else None
        ),
        "pending": bool(pending) and pending.get("expires_at", 0) > time.time(),
        "redirect_uri": callback,
        "redirect_refused": callback_refused,
    }
