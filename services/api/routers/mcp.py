"""MCP Server management API endpoints.

Auth model: router-level ``get_current_active_user`` (applied in
``services/api/main.py``) guards every endpoint. State-changing endpoints
additionally require ``integrations.write`` permission since enabling
an MCP server can spawn subprocesses and surface tools to agents.
"""

import logging
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import or_
from starlette.concurrency import run_in_threadpool

from core.auth.permissions import permission_gate
from core.deps import provide_mcp_client, provide_mcp_registry
from core.integrations.integration_bridge_service import base_of
from core.integrations.mcp.registry import MCPRegistry, deactivate, register_connected
from core.integrations.mcp.reload import apply_catalog
from core.integrations.mcp.service import MCPService
from core.routing import Auth, RouterMeta
from core.storage.models import User
from services.api.middleware.auth import (
    get_current_active_user,
    require_integrations_admin,
)

logger = logging.getLogger(__name__)
router = APIRouter()
router.dependencies.append(permission_gate("integrations.read"))
# A dependency, not a handler call: it refuses before the MCP client resolves.
_INTEGRATIONS_WRITE = [permission_gate("integrations.write")]

ROUTER_META = RouterMeta(
    prefix="/api/mcp",
    tags=["mcp"],
    auth=Auth.REQUIRED,
)


def _validate_known_server(server_name: str) -> None:
    """Reject server_name values that aren't in the registry.

    Cuts off the path where an attacker sends an unknown server name to
    fish for behavior differences (or to make the MCPClient spawn a
    process for something the registry doesn't know about).
    """
    if server_name not in mcp_service.list_servers():
        raise HTTPException(status_code=404, detail="Server not found")


def _service() -> MCPService:
    """Return the process-wide MCPService instance.

    Both the API endpoints and the MCPClient used to wrap in their own
    ``MCPService()`` — two instances, two cached ``_enabled_servers``
    dicts, so ``set_server_enabled`` on A was never visible to
    ``connect_to_server`` on B. Centralising through the process client
    ensures a single source of truth. Falls back to a local instance
    if the MCP SDK isn't installed so the introspection endpoints
    still work.
    """
    try:
        from core.integrations.mcp.client import process_mcp_client

        client = process_mcp_client()
        if client is not None:
            return client.mcp_service
    except Exception:
        pass
    if not hasattr(_service, "_fallback"):
        _service._fallback = MCPService()  # type: ignore[attr-defined]
    return _service._fallback  # type: ignore[attr-defined]


class _ServiceProxy:
    """Back-compat alias so existing ``mcp_service.X`` call sites keep working."""

    def __getattr__(self, name):
        return getattr(_service(), name)


mcp_service = _ServiceProxy()


class ServerEnabledRequest(BaseModel):
    """Request body for enabling/disabling a server."""

    enabled: bool


@router.get("/servers")
async def list_servers():
    """
    Get list of all MCP servers.

    Returns:
        List of server names
    """
    servers = mcp_service.list_servers()
    return {"servers": servers}


@router.get("/servers/status")
async def get_servers_status(mcp_client=Depends(provide_mcp_client)):
    """Session state for every catalog server.

    ``status`` is one of:

    * ``running`` while that server's persistent session is connected;
    * ``not_set_up`` while the install lacks what the server serves from
      (security-detections before its rules are fetched). The row names the
      reason and ``setup_action``, the one action that fixes it;
    * ``on_demand`` when nothing has dialled the server yet and it connects on
      its first call: every server with eager connect off, and one held back
      for setup until this process next uses it (the fetch may have run in
      another worker). Not down;
    * ``not_configured`` when its last connect stopped at the credential gate:
      switched on, waiting for the settings it needs (``missing_credentials``
      names them). Not down: saving them starts it;
    * ``disconnected`` otherwise. With no MCP client every server is: the
      catalog has no session state of its own.
    """
    from core.integrations.mcp.registry import eager_connect_enabled

    enabled = mcp_service.get_all_enabled_states()
    connected = mcp_client.get_connection_status() if mcp_client else {}
    lazy = not eager_connect_enabled()
    statuses = []
    for name in mcp_service.list_servers():
        is_up = bool(connected.get(name))
        # An OAuth grant refused or removed elsewhere holds a live session too.
        signs_in = getattr(mcp_service.servers.get(name), "oauth", None) is not None
        needs = None if is_up and not signs_in else mcp_service.setup_required(name)
        is_up = is_up and not needs
        missing = (
            None
            if is_up or not mcp_client
            else mcp_client.get_missing_credentials(name)
        )
        if is_up:
            status = "running"
        elif needs:
            status = "not_set_up"
        elif missing:
            status = "not_configured"
        elif (
            mcp_client
            and not mcp_client.was_dialled(name)
            and (lazy or mcp_client.held_for_setup(name))
        ):
            status = "on_demand"
        else:
            status = "disconnected"
        row: Dict = {
            "name": name,
            "status": status,
            "enabled": bool(enabled.get(name, False)),
        }
        # Connected, it has no setup_action: this keeps Disconnect on its card.
        if signs_in:
            row["oauth"] = True
        if needs:
            row["setup"] = needs
            row["setup_action"] = mcp_service.setup_action(name)
        elif mcp_client and not is_up:
            if missing:
                row["missing_credentials"] = missing
            err = mcp_client.get_last_error(name)
            if err:
                row["error"] = err
        statuses.append(row)
    return {"statuses": statuses}


@router.put("/servers/{server_name}/enabled", dependencies=_INTEGRATIONS_WRITE)
async def set_server_enabled(
    server_name: str,
    request: ServerEnabledRequest,
    current_user: User = Depends(get_current_active_user),
    mcp_client=Depends(provide_mcp_client),
    registry: MCPRegistry = Depends(provide_mcp_registry),
):
    """Enable or disable an MCP server and apply the change at runtime.

    Transactional: persisting the enabled bit also triggers an actual
    connect (on enable) or disconnect (on disable), so the UI toggle
    becomes the single lever users need. Before this was wired, toggling
    only changed persisted state — the server didn't actually come online
    until the next backend restart.

    The response carries ``connected`` and ``error`` so the UI can flip
    the toggle back off and surface the real reason (e.g. missing creds,
    bad binary) when the connect attempt fails.
    """
    # An instance just saved may not be merged here yet: the sources pass that
    # merges it runs every few seconds (#5353).
    if server_name not in mcp_service.servers and base_of(server_name):
        await run_in_threadpool(mcp_service.reload_server_configs)
    _validate_known_server(server_name)

    # Declared mode (#5812): a server whose integrations/<id>.md says off stays off.
    if request.enabled:
        from core.integrations.declared import server_refusal

        refused = await run_in_threadpool(
            server_refusal, server_name, mcp_service.is_server_enabled(server_name)
        )
        if refused:
            raise HTTPException(status_code=409, detail=refused)

    # On the trail before the switch: a refused entry leaves the switch as it was.
    if server_name in mcp_service.servers:
        from core.storage.config_service import get_config_service

        await run_in_threadpool(
            get_config_service(user_id=str(current_user.user_id)).record_audit,
            config_type="mcp",
            config_key=f"mcp.server:{server_name}",
            action="update",
            old_value={"enabled": mcp_service.is_server_enabled(server_name)},
            new_value={"enabled": request.enabled},
        )

    try:
        success = mcp_service.set_server_enabled(server_name, request.enabled)
    except OSError as exc:
        logger.error("MCP server %s switch not saved: %s", server_name, exc)
        raise HTTPException(status_code=500, detail="The switch was not saved")
    if not success:
        raise HTTPException(status_code=404, detail="Server not found")

    logger.info(
        "User %s set MCP server %s enabled=%s",
        current_user.user_id,
        server_name,
        request.enabled,
    )

    connected: Optional[bool] = None
    error: Optional[str] = None
    missing_credentials: Optional[List[str]] = None

    # Nothing to connect to until the server is set up. It stays enabled and
    # starts then; connected=None keeps the console from reverting the switch
    # as it does for a failed connect.
    setup = mcp_service.setup_required(server_name) if request.enabled else None
    if request.enabled:
        # Try to bring the server online now. Failures (missing creds,
        # missing binary, unreachable remote MCP) surface via last_error.
        # Missing-credentials case is dormancy-by-design, not an error —
        # the UI treats it via the existing "Not Configured" chip.
        if mcp_client is not None and not setup:
            # Rebuild configs so a setting saved this session lands in the
            # init-time-cached spawn env and args before we connect.
            try:
                mcp_service.reload_server_configs()
            except Exception as exc:  # noqa: BLE001
                logger.debug("reload_server_configs before connect failed: %s", exc)
            try:
                connected = await mcp_client.connect_to_server(
                    server_name, persistent=True
                )
                if not connected:
                    error = mcp_client.get_last_error(server_name)
                    missing_credentials = mcp_client.get_missing_credentials(
                        server_name
                    )
            except Exception as exc:  # noqa: BLE001
                connected = False
                error = f"{type(exc).__name__}: {exc}"
            if connected:
                try:
                    register_connected(registry, mcp_client, server_name)
                except Exception as exc:  # noqa: BLE001 — do not change this response
                    logger.debug(
                        "MCP registry register after enable failed for %s: %s",
                        server_name,
                        exc,
                    )
    else:
        # Disable → tear down the persistent MCP session so tools leave the pool.
        if mcp_client is not None:
            try:
                await mcp_client.disconnect_from_server(server_name)
            except Exception as exc:  # noqa: BLE001
                logger.debug(
                    "Disconnect for %s failed (non-fatal): %s", server_name, exc
                )
        try:
            deactivate(registry, server_name)
        except Exception as exc:  # noqa: BLE001 — do not change this response
            logger.debug(
                "MCP registry deactivate after disable failed for %s: %s",
                server_name,
                exc,
            )

    return {
        "success": True,
        "server": server_name,
        "enabled": request.enabled,
        "connected": connected,
        "error": error,
        "missing_credentials": missing_credentials,
        "setup": setup,
        "message": f"Server {server_name} {'enabled' if request.enabled else 'disabled'}",
    }


@router.post("/servers/reload", dependencies=_INTEGRATIONS_WRITE)
async def reload_servers(
    current_user: User = Depends(get_current_active_user),
    mcp_client=Depends(provide_mcp_client),
    registry: MCPRegistry = Depends(provide_mcp_registry),
):
    """Reload the catalog (the descriptors' ``mcp_servers`` plus ``mcp-config.json``)
    and apply it to running servers.

    The new catalog is built first; if the file does not parse, or a server
    name is defined in two places, the old catalog and every session stay as
    they were and the route answers 422 naming the error. Otherwise, for each server with a live session:

    * removed from the catalog, or now disabled: disconnected (stopped in the
      runner too) and its tools withdrawn from agents;
    * changed spawn config: reconnected on the new config. A stdio child
      compares command, args, cwd and declared env; a server in the MCP runner
      compares only its declared env and credentials, because the runner
      launches from its own catalog and ignores command, args and cwd; a
      remote (``url``) entry compares its URL and headers as resolved now;
    * unchanged: left alone.

    Accepted declared sources (``sources/``) are merged into the catalog as
    remote entries, and an enabled one with no session is connected; the same
    apply runs on its own as ``sources.applied`` changes.

    ``reconnected``, ``disconnected``, ``connected`` and ``failed`` (name →
    error) report what happened; ``success`` is false if any reconnect,
    disconnect or source connect failed.
    """
    logger.info("User %s requested MCP server reload", current_user.user_id)
    svc = _service()
    try:
        new_catalog = svc.load_catalog()
    except ValueError as exc:  # JSONDecodeError, CatalogConflict; nothing touched yet
        logger.error("MCP reload: the catalog did not load: %s", exc)
        raise HTTPException(
            status_code=422,
            detail=f"The MCP catalog did not load: {type(exc).__name__}: {exc}",
        )

    result = await apply_catalog(svc, mcp_client, registry, new_catalog)
    failed = result["failed"]
    servers = list(svc.servers)
    return {
        "success": not failed,
        "message": (
            f"MCP servers reloaded; {len(failed)} server(s) failed"
            if failed
            else "MCP servers reloaded successfully"
        ),
        "total_servers": len(servers),
        "servers": servers,
        **result,
    }


# --- Signing in to a remote server with OAuth (#6678) -----------------------
#
# Connect here; the browser comes back to services/api/routers/mcp_oauth.py.


class OAuthConnectRequest(BaseModel):
    """An admin's client ID (and secret) for a server that offers no dynamic
    registration, or whose vendor issued one. Omitted: the one saved, else
    dynamic registration."""

    client_id: Optional[str] = None
    client_secret: Optional[str] = None


def _oauth_server(server_name: str):
    """The remote entry ``server_name`` with ``oauth``, else 404."""
    _validate_known_server(server_name)
    server = mcp_service.servers[server_name]
    if not server.url or getattr(server, "oauth", None) is None:
        raise HTTPException(
            status_code=404, detail=f"{server_name} does not sign in with OAuth"
        )
    return server


async def _oauth_target(server) -> tuple:
    try:
        return await run_in_threadpool(mcp_service.remote_target, server)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.get("/servers/{server_name}/oauth")
async def get_server_oauth(server_name: str):
    """Who granted access, when, the scopes, the last renewal and any refusal.
    Never a token or the client secret."""
    from core.integrations.mcp import oauth_client

    url, _headers = await _oauth_target(_oauth_server(server_name))
    return await run_in_threadpool(oauth_client.status, server_name, url)


@router.post("/servers/{server_name}/oauth/connect", dependencies=_INTEGRATIONS_WRITE)
async def connect_server_oauth(
    server_name: str,
    body: OAuthConnectRequest,
    current_user: User = Depends(get_current_active_user),
):
    """Start the sign-in: returns the authorization URL to send the browser to.

    The page it returns to is ``VIGIL_FRONTEND_URL`` + the callback path, never
    a request header. A Lax cookie ties the callback to this browser.
    """
    from fastapi.responses import JSONResponse

    from core.auth.auth_cookies import _cookie_secure
    from core.integrations.mcp import oauth_client

    server = _oauth_server(server_name)
    url, headers = await _oauth_target(server)
    try:
        authorization_url, binder = await oauth_client.start(
            server_name,
            url,
            headers,
            server.oauth,
            str(current_user.user_id),
            current_user.username,
            client_id=(body.client_id or "").strip() or None,
            client_secret=(body.client_secret or "").strip() or None,
        )
    except oauth_client.SignInRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)
    logger.info(
        "User %s started the OAuth sign-in of %s", current_user.user_id, server_name
    )
    response = JSONResponse(
        {
            "server": server_name,
            "authorization_url": authorization_url,
            "redirect_uri": oauth_client.redirect_uri(server_name),
        }
    )
    response.set_cookie(
        oauth_client.BINDER_COOKIE,
        binder,
        max_age=oauth_client.PENDING_TTL,
        path=oauth_client.binder_path(server_name),
        secure=_cookie_secure(),
        httponly=True,
        samesite="lax",
    )
    return response


@router.delete("/servers/{server_name}/oauth", dependencies=_INTEGRATIONS_WRITE)
async def disconnect_server_oauth(
    server_name: str,
    current_user: User = Depends(get_current_active_user),
    mcp_client=Depends(provide_mcp_client),
    registry: MCPRegistry = Depends(provide_mcp_registry),
):
    """Ask the server to revoke the grant where it offers that, then delete it."""
    from core.integrations.mcp import oauth_client

    server = _oauth_server(server_name)
    _url, headers = await _oauth_target(server)
    try:
        revoked = await oauth_client.disconnect(
            server_name, headers, str(current_user.user_id)
        )
    except oauth_client.SignInRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)
    try:
        if mcp_client is not None:
            await mcp_client.disconnect_from_server(server_name)
        deactivate(registry, server_name)
    except Exception as exc:  # noqa: BLE001 - the grant is gone; the next read is held
        logger.debug("Closing %s after its disconnect failed: %s", server_name, exc)
    logger.info(
        "User %s disconnected the OAuth grant of %s", current_user.user_id, server_name
    )
    return {"server": server_name, "disconnected": True, "revoked": revoked}


# --- Vigil's own MCP surface ------------------------------------------------
#
# Everything above configures the servers Vigil calls out to. These configure
# the one Vigil is: whether it listens, and whether a token can open it.


class SurfaceToggle(BaseModel):
    enabled: bool


@router.get("/surface")
async def get_surface(current_user: User = Depends(get_current_active_user)):
    """Whether Vigil's own tools are reachable, and whether any token can open them."""
    from core.integrations.mcp.surface import (
        is_enabled,
        oauth_refusal,
        oauth_requested,
        oauth_urls,
    )
    from core.storage.models import McpCredential
    from core.storage.unit_of_work import unit_of_work
    from core.time import utcnow
    from services.api.mcp_surface import surface_address

    with unit_of_work() as session:
        usable = (
            session.query(McpCredential.credential_id)
            .filter(
                McpCredential.revoked_at.is_(None),
                or_(
                    McpCredential.expires_at.is_(None),
                    McpCredential.expires_at > utcnow(),
                ),
            )
            .first()
        )
    return {
        "enabled": is_enabled(),
        "path": surface_address(),
        "has_token": usable is not None,
        "oauth": _oauth_state(oauth_requested(), oauth_refusal(), oauth_urls()),
    }


def _oauth_state(requested: bool, refusal: Optional[str], urls: dict) -> dict:
    # ``enabled`` is the effective answer; ``requested`` is the switch itself.
    from core.integrations.mcp.surface import dynamic_registration_enabled

    return {
        "enabled": requested and refusal is None,
        "requested": requested,
        "refusal": refusal,
        "dynamic_registration": dynamic_registration_enabled(),
        **urls,
    }


@router.put("/surface")
async def set_surface(
    body: SurfaceToggle,
    current_user: User = Depends(get_current_active_user),
):
    """Open or close the surface. Takes effect without a restart."""
    require_integrations_admin(current_user)

    from core.integrations.mcp.surface import set_enabled

    if not set_enabled(body.enabled, updated_by=str(current_user.user_id)):
        raise HTTPException(status_code=500, detail="Could not save the setting")

    logger.warning(
        "MCP surface %s by %s",
        "opened" if body.enabled else "closed",
        current_user.username,
    )
    return {"enabled": body.enabled}


@router.put("/surface/oauth")
async def set_surface_oauth(
    body: SurfaceToggle,
    current_user: User = Depends(get_current_active_user),
):
    """Turn OAuth on the surface on or off. On is refused, with the reason,
    unless the surface is open and the public base URL is https or loopback."""
    require_integrations_admin(current_user)

    from core.integrations.mcp.surface import (
        oauth_refusal,
        oauth_urls,
        set_oauth_enabled,
    )

    refusal = oauth_refusal()
    if body.enabled and refusal:
        raise HTTPException(status_code=409, detail=refusal)
    if not set_oauth_enabled(body.enabled, updated_by=str(current_user.user_id)):
        raise HTTPException(status_code=500, detail="Could not save the setting")

    logger.warning(
        "MCP OAuth %s by %s",
        "enabled" if body.enabled else "disabled",
        current_user.username,
    )
    return _oauth_state(body.enabled, refusal, oauth_urls())


# --- The redirect allowlist (#4789) -----------------------------------------
#
# Registration accepts loopback redirect URIs and the ones named here, matched
# exactly. A refused one is on the trail (oauth.client_registration_refused);
# the panel offers recent ones so an operator can allow one in a click.

_REFUSED_EVENT = "oauth.client_registration_refused"
# A metadata document client refused: for a redirect URI, or for the document.
_DOCUMENT_REFUSED_EVENT = "oauth.client_metadata_refused"
_REFUSED_WINDOW_DAYS = 30
_MAX_ALLOWED = 50


class RedirectAllowlist(BaseModel):
    uris: List[str]


def _refusals() -> list[dict]:
    """The OAuth area of the trail for the refusal window, oldest first."""
    from datetime import timedelta

    from core.audit import trail
    from core.storage.unit_of_work import unit_of_work
    from core.time import utcnow

    query = trail.make_query(
        area="oauth", since=utcnow() - timedelta(days=_REFUSED_WINDOW_DAYS)
    )
    try:
        with unit_of_work() as session:
            return trail.read_all(session, query)
    except Exception:  # noqa: BLE001 - the lists still edit without the trail
        logger.warning("Could not read refused OAuth clients from the trail")
        return []


def _recently_refused(allowed: list[str]) -> list[dict]:
    """Refused redirect URIs from the trail, newest first, one per URI, not yet allowed."""
    seen: dict[str, str] = {}
    for e in reversed(_refusals()):
        p = e["payload"] if isinstance(e["payload"], dict) else {}
        uri = p.get("redirect_uri")
        if p.get("action") in (_REFUSED_EVENT, _DOCUMENT_REFUSED_EVENT) and isinstance(
            uri, str
        ):
            if uri not in allowed and uri not in seen:
                seen[uri] = e["occurred_at"]
    return [{"uri": u, "at": at} for u, at in list(seen.items())[:10]]


def _allowlist_state() -> dict:
    from core.integrations.mcp.surface import oauth_redirect_allowlist

    uris = oauth_redirect_allowlist()
    return {"uris": uris, "refused": _recently_refused(uris)}


@router.get("/surface/oauth/redirects")
async def get_redirect_allowlist(
    current_user: User = Depends(get_current_active_user),
):
    """The redirect URIs registration allows beyond loopback, and recent refusals."""
    require_integrations_admin(current_user)
    return await run_in_threadpool(_allowlist_state)


@router.put("/surface/oauth/redirects")
async def set_redirect_allowlist(
    body: RedirectAllowlist,
    current_user: User = Depends(get_current_active_user),
):
    """Replace the allowlist. Each entry is an absolute https URI without a
    fragment (loopback needs no entry), stored as registration will compare it."""
    require_integrations_admin(current_user)
    from urllib.parse import urlsplit

    from mcp.shared.auth import OAuthClientMetadata
    from pydantic import ValidationError

    from core.auth.oauth_server import MAX_URI
    from core.integrations.mcp.surface import set_oauth_redirect_allowlist

    uris: list[str] = []
    for raw in (u.strip() for u in body.uris if u.strip()):
        bad = HTTPException(
            status_code=422,
            detail=f"{raw[:200]} is not an absolute https URI without a fragment",
        )
        if len(raw) > MAX_URI or "#" in raw or urlsplit(raw).scheme != "https":
            raise bad
        try:
            # Registration matches the URI as the SDK's model parses it (host
            # lowercased, for one). Store that form, or it never matches.
            uri = str(OAuthClientMetadata(redirect_uris=[raw]).redirect_uris[0])
        except ValidationError:
            raise bad from None
        if not urlsplit(uri).hostname:
            raise bad
        if uri not in uris:
            uris.append(uri)
    if len(uris) > _MAX_ALLOWED:
        raise HTTPException(
            status_code=422, detail=f"At most {_MAX_ALLOWED} redirect URIs"
        )
    if not set_oauth_redirect_allowlist(uris, updated_by=str(current_user.user_id)):
        raise HTTPException(status_code=500, detail="Could not save the setting")
    logger.warning(
        "MCP OAuth redirect allowlist set to %d URI(s) by %s",
        len(uris),
        current_user.username,
    )
    return await run_in_threadpool(_allowlist_state)


@router.put("/surface/oauth/dynamic-registration")
async def set_dynamic_registration(
    body: SurfaceToggle,
    current_user: User = Depends(get_current_active_user),
):
    """Offer ``/register`` (RFC 7591) or not. MCP 2026-07-28 deprecated it in
    favour of client ID metadata documents. Off stops new registrations;
    clients already registered and their grants keep working."""
    require_integrations_admin(current_user)

    from core.integrations.mcp.surface import set_dynamic_registration as write

    if not write(body.enabled, updated_by=str(current_user.user_id)):
        raise HTTPException(status_code=500, detail="Could not save the setting")
    logger.warning(
        "MCP OAuth dynamic client registration %s by %s",
        "enabled" if body.enabled else "disabled",
        current_user.username,
    )
    return {"enabled": body.enabled}


# --- Trusted client IDs (MCP 2026-07-28) -------------------------------------
#
# A metadata document client named here may use any https redirect URI its
# document lists. Loopback and allowlisted redirect URIs need no entry. A
# refused document client is on the trail (oauth.client_metadata_refused).


class TrustedClientIds(BaseModel):
    client_ids: List[str]


def _recently_refused_clients(trusted: list[str]) -> list[dict]:
    """Document clients refused for a redirect URI, newest first, one per id, not
    yet trusted. Only that refusal is one trusting the client lifts: a document
    that would not fetch or validate is refused whatever the list says."""
    seen: dict[str, dict] = {}
    for e in reversed(_refusals()):
        p = e["payload"] if isinstance(e["payload"], dict) else {}
        client_id = p.get("client_id")
        if (
            p.get("action") == _DOCUMENT_REFUSED_EVENT
            and isinstance(client_id, str)
            and p.get("redirect_uri")
            and client_id not in trusted
            and client_id not in seen
        ):
            seen[client_id] = {
                "client_id": client_id,
                "reason": str(p.get("reason") or ""),
                "at": e["occurred_at"],
            }
    return list(seen.values())[:10]


def _trusted_state() -> dict:
    from core.integrations.mcp.surface import oauth_client_id_allowlist

    ids = oauth_client_id_allowlist()
    return {"client_ids": ids, "refused": _recently_refused_clients(ids)}


@router.get("/surface/oauth/clients")
async def get_trusted_client_ids(
    current_user: User = Depends(get_current_active_user),
):
    """The client ID metadata document URLs whose https redirect URIs are trusted,
    and recently refused document clients."""
    require_integrations_admin(current_user)
    return await run_in_threadpool(_trusted_state)


@router.put("/surface/oauth/clients")
async def set_trusted_client_ids(
    body: TrustedClientIds,
    current_user: User = Depends(get_current_active_user),
):
    """Replace the trusted client IDs. Each is a client ID metadata document URL
    Vigil would fetch: https, a host name, a path, no query or fragment."""
    require_integrations_admin(current_user)

    from core.auth.oauth_cimd import id_refusal
    from core.integrations.mcp.surface import set_oauth_client_id_allowlist

    ids: list[str] = []
    for raw in (i.strip() for i in body.client_ids if i.strip()):
        refusal = id_refusal(raw)
        if refusal:
            raise HTTPException(status_code=422, detail=f"{raw[:200]}: {refusal}")
        if raw not in ids:
            ids.append(raw)
    if len(ids) > _MAX_ALLOWED:
        raise HTTPException(
            status_code=422, detail=f"At most {_MAX_ALLOWED} trusted client IDs"
        )
    if not set_oauth_client_id_allowlist(ids, updated_by=str(current_user.user_id)):
        raise HTTPException(status_code=500, detail="Could not save the setting")
    logger.warning(
        "MCP OAuth trusted client IDs set to %d by %s",
        len(ids),
        current_user.username,
    )
    return await run_in_threadpool(_trusted_state)
