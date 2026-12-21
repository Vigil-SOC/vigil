"""Where a remote MCP server's sign-in returns to (#6678).

Its own router because the session cookie is SameSite=Strict by default and so
does not ride the authorization server's redirect back from another site. The
admin is identified instead by the pending sign-in that Connect recorded: its
``state``, and the Lax cookie Connect set in that admin's browser. Where the
session cookie does arrive, it must be the same admin. Connect, Disconnect and
the status are in services/api/routers/mcp.py.
"""

import logging
from typing import Optional
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from core.routing import Auth, RouterMeta

logger = logging.getLogger(__name__)
router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/mcp/oauth",
    tags=["mcp"],
    auth=Auth.ROUTER_MANAGED,
    reason=(
        "The OAuth callback: a top-level redirect from another site, which the\n"
        "Strict session cookie does not ride. The pending sign-in's state and its\n"
        "Lax binding cookie identify the admin who pressed Connect."
    ),
)

_SETTINGS = "/settings?section=integrations&"


async def _session_user(request: Request) -> Optional[str]:
    """The signed-in user when the session cookie came along, else None."""
    from core.auth.current_user import get_current_user

    try:
        user = await get_current_user(request, request.headers.get("authorization"))
    except Exception:  # noqa: BLE001 - absent or expired: the binder decides
        return None
    return str(user.user_id)


@router.get("/{server_name}/callback")
async def oauth_callback(
    server_name: str,
    request: Request,
    state: Optional[str] = None,
    code: Optional[str] = None,
    iss: Optional[str] = None,
    error: Optional[str] = None,
):
    """Exchange the code and go back to Settings with the outcome in the query."""
    from core.auth.auth_cookies import _cookie_secure
    from core.integrations.mcp import oauth_client
    from core.integrations.mcp.surface import oauth_urls
    from services.api.routers.mcp import mcp_service

    result = {"mcp_oauth": "connected", "server": server_name}
    server = mcp_service.servers.get(server_name)
    try:
        if server is None or not server.url or getattr(server, "oauth", None) is None:
            raise oauth_client.SignInRefused(
                404, "This server does not sign in with OAuth"
            )
        try:
            _url, headers = mcp_service.remote_target(server)
        except ValueError as exc:  # names the field, never its value
            raise oauth_client.SignInRefused(409, str(exc))
        await oauth_client.finish(
            server_name,
            headers,
            state=state,
            code=code,
            iss=iss,
            error=error,
            binder=request.cookies.get(oauth_client.BINDER_COOKIE),
            session_user=await _session_user(request),
        )
        logger.info("OAuth sign-in of %s completed", server_name)
    except oauth_client.SignInRefused as exc:
        logger.warning("OAuth sign-in of %s refused: %s", server_name, exc.detail)
        result = {"mcp_oauth": "failed", "server": server_name, "reason": exc.detail}
    response = RedirectResponse(
        oauth_urls()["base"] + _SETTINGS + urlencode(result), status_code=302
    )
    response.delete_cookie(
        oauth_client.BINDER_COOKIE,
        path=oauth_client.binder_path(server_name),
        secure=_cookie_secure(),
        httponly=True,
        samesite="lax",
    )
    return response
