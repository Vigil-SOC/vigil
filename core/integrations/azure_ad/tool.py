import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/<vendor>/tool.py`` with a narrowed env,
# so the repo root is not on sys.path and PYTHONPATH is not forwarded. Add it
# here so the ``core.*`` imports below resolve; otherwise they fail at spawn.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import httpx
import mcp.server.stdio
import mcp.types as types
from mcp.server import NotificationOptions, Server
from mcp.server.models import InitializationOptions

from core.integrations._base.aad_token import TokenError, fetch_client_credentials_token
from core.integrations._base.config import resolve
from core.integrations._base.tool_result import run_tool
from core.integrations.azure_ad.descriptor import AZURE_AD

logger = logging.getLogger(__name__)


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


def user_path(user: str) -> str | None:
    """One Graph path segment for a user id or UPN, or None when it cannot be one.

    The value can come from an alert, so it must not reach another Graph path
    or add its own query: quoting keeps ``/ ? # %`` inside the segment, and a
    bare dot segment would still be resolved away by the HTTP client.
    """
    if user in (".", ".."):
        return None
    return quote(user, safe="@")


def odata_string(value: str) -> str:
    """An OData string literal: a quote inside it is escaped by doubling it."""
    return "'" + value.replace("'", "''") + "'"


def refusal(resp: httpx.Response) -> dict:
    """Graph's own status and message for a call it refused."""
    try:
        err = resp.json().get("error") or {}
        message = err.get("message") if isinstance(err, dict) else str(err)
    except (ValueError, AttributeError):
        message = None
    return {
        "error": message or resp.reason_phrase or "request refused",
        "status": resp.status_code,
    }


def get_token():
    """Access token, or None when credentials are not configured.

    Raises ``TokenError`` when they are configured but the exchange fails.
    """
    config = resolve(AZURE_AD)
    tenant = config.get("tenant_id")
    client_id = config.get("client_id")
    client_secret = config.get("client_secret")
    if not all([tenant, client_id, client_secret]):
        return None
    return fetch_client_credentials_token(
        "Azure AD",
        tenant,
        client_id,
        client_secret,
        "https://graph.microsoft.com/.default",
    )


GRAPH = "https://graph.microsoft.com/v1.0"
_GUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
_NO_ROLE = "00000000-0000-0000-0000-000000000000"  # an assignment with no app role


_MAX_CONSENTERS = 10  # consenting users named; past this, a grant says "a user"


def _value(resp: httpx.Response, default):
    """A Graph answer's body when it answered 200, else ``default`` (refused)."""
    return resp.json() if resp.status_code == 200 else default


def _latest_change(*objects: dict) -> str | None:
    """When a secret or certificate was last added, from the objects' dates only."""
    starts = [
        c.get("startDateTime")
        for o in objects
        for c in (o.get("passwordCredentials") or []) + (o.get("keyCredentials") or [])
        if c.get("startDateTime")
    ]
    return max(starts) if starts else None


def get_service_principal(principal: str, headers: dict) -> dict:
    """Named fields of a service principal; its credential objects never leave."""
    # One connection, and independent reads together, to fit the fact read's budget.
    with (
        httpx.Client(base_url=GRAPH, headers=headers, timeout=30) as http,
        ThreadPoolExecutor(4) as pool,
    ):
        return _service_principal(principal, http, pool)


def _service_principal(principal: str, http: httpx.Client, pool) -> dict:
    select = (
        "id,appId,displayName,servicePrincipalType,accountEnabled,"
        "passwordCredentials,keyCredentials"
    )
    data = None
    if _GUID.match(principal):
        resp = http.get(
            f"/servicePrincipals/{user_path(principal)}", params={"$select": select}
        )
        if resp.status_code == 200:
            data = resp.json()
        elif resp.status_code != 404:
            return refusal(resp)
    if data is None:
        # Not an object id: an app id, else an exact display name.
        field = "appId" if _GUID.match(principal) else "displayName"
        resp = http.get(
            "/servicePrincipals",
            params={
                "$filter": f"{field} eq {odata_string(principal)}",
                "$select": select,
                "$top": 2,
            },
        )
        if resp.is_error:
            return refusal(resp)
        found = resp.json().get("value", [])
        if len(found) > 1:
            # Display names are not unique: name none rather than guess.
            return {"error": f"more than one service principal is named {principal}"}
        if not found or not found[0].get("id"):
            return {"principal": principal, "found": False}
        data = found[0]
    sp = user_path(data["id"])

    def get(path: str, params: dict | None = None):
        return pool.submit(http.get, path, params=params)

    # The app registration exists only in its home tenant; each part Graph
    # refuses is left out, as memberOf is for a user.
    app = (
        get(
            f"/applications(appId={odata_string(data['appId'])})",
            {"$select": "createdDateTime,passwordCredentials,keyCredentials"},
        )
        if data.get("appId")
        else None
    )
    owners = get(
        f"/servicePrincipals/{sp}/owners",
        {"$select": "displayName,userPrincipalName"},
    )
    assignments = get(f"/servicePrincipals/{sp}/appRoleAssignments")
    grants = get(f"/servicePrincipals/{sp}/oauth2PermissionGrants")
    app = _value(app.result(), {}) if app else {}
    owners = _value(owners.result(), {}).get("value")
    assignments = _value(assignments.result(), {}).get("value")
    grants = _value(grants.result(), {}).get("value")

    # One read per distinct resource, for its name and app role values, and per
    # consenting user, up to a cap.
    rids = {x.get("resourceId") for x in (assignments or []) + (grants or [])} - {None}
    resources = {
        r: get(
            f"/servicePrincipals/{user_path(r)}", {"$select": "displayName,appRoles"}
        )
        for r in rids
    }
    uids = list(
        dict.fromkeys(
            g["principalId"]
            for g in grants or []
            if g.get("consentType") != "AllPrincipals" and g.get("principalId")
        )
    )[:_MAX_CONSENTERS]
    users = {
        u: get(f"/users/{user_path(u)}", {"$select": "displayName,userPrincipalName"})
        for u in uids
    }
    resources = {r: _value(f.result(), {}) for r, f in resources.items()}
    users = {u: _value(f.result(), {}) for u, f in users.items()}

    def permission(a: dict) -> str:
        res = resources.get(a.get("resourceId"), {})
        name = (
            a.get("resourceDisplayName")
            or res.get("displayName")
            or a.get("resourceId")
        )
        role = a.get("appRoleId")
        if role == _NO_ROLE:
            return f"{name}: default access"
        roles = res.get("appRoles") or []
        value = next((r.get("value") for r in roles if r.get("id") == role), None)
        return f"{name}: {value or role}"

    def grant(g: dict) -> str:
        r = g.get("resourceId")
        name = resources.get(r, {}).get("displayName") or r
        if g.get("consentType") == "AllPrincipals":
            who = "admin"
        else:
            u = users.get(g.get("principalId"), {})
            who = u.get("userPrincipalName") or u.get("displayName") or "a user"
        return f"{name}: {(g.get('scope') or '').strip()} ({who})"

    return {
        "found": True,
        "id": data.get("id"),
        "appId": data.get("appId"),
        "displayName": data.get("displayName"),
        "servicePrincipalType": data.get("servicePrincipalType"),
        "accountEnabled": data.get("accountEnabled"),
        "owners": (
            [
                o.get("userPrincipalName") or o.get("displayName")
                for o in owners
                if o.get("userPrincipalName") or o.get("displayName")
            ]
            if owners is not None
            else None
        ),
        "appPermissions": (
            [permission(a) for a in assignments] if assignments is not None else None
        ),
        "delegatedGrants": [grant(g) for g in grants] if grants is not None else None,
        "created": app.get("createdDateTime"),
        "lastRotated": _latest_change(data, app),
    }


async def handle_list_tools():
    return [
        types.Tool(
            name="aad_get_user",
            description="Get Azure AD user",
            inputSchema={
                "type": "object",
                "properties": {"user": {"type": "string"}},
                "required": ["user"],
            },
        ),
        types.Tool(
            name="aad_get_service_principal",
            description="Get an Entra service principal (app identity) by object id, "
            "app id or exact display name: owners, application permissions, "
            "delegated grants and who consented, created, last secret or "
            "certificate change",
            inputSchema={
                "type": "object",
                "properties": {"principal": {"type": "string"}},
                "required": ["principal"],
            },
        ),
        types.Tool(
            name="aad_disable_user",
            description="Disable Azure AD user",
            inputSchema={
                "type": "object",
                "properties": {
                    "user_id": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["user_id", "reason"],
            },
        ),
        types.Tool(
            name="aad_enable_user",
            description="Enable Azure AD user (undo a disable); aad_get_user's "
            "accountEnabled reads the state",
            inputSchema={
                "type": "object",
                "properties": {
                    "user_id": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["user_id", "reason"],
            },
        ),
        types.Tool(
            name="aad_get_sign_ins",
            description="Get user sign-in logs",
            inputSchema={
                "type": "object",
                "properties": {
                    "user": {"type": "string"},
                    "limit": {"type": "integer", "default": 20},
                },
                "required": [],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: dict | None):
    try:
        token = get_token()
    except TokenError as exc:
        return result({"error": str(exc)})
    if not token:
        return result({"error": "Azure AD not configured"})

    args = arguments or {}
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    try:
        if name == "aad_get_user":
            user = args.get("user")
            if not user:
                return result({"error": "user required"})
            # Named fields only, never the whole profile: identity, title, type,
            # account state, manager and group names (#4741).
            path = user_path(user)
            if path is None:
                return result({"error": "invalid user"})
            resp = httpx.get(
                f"https://graph.microsoft.com/v1.0/users/{path}",
                headers=headers,
                params={
                    "$select": "id,displayName,userPrincipalName,accountEnabled,"
                    "mail,jobTitle,userType",
                    "$expand": "manager($select=displayName,userPrincipalName)",
                },
                timeout=30,
            )
            if resp.status_code == 404:
                return result({"user": user, "found": False})
            resp.raise_for_status()
            data = resp.json()
            manager = data.get("manager") or {}
            path = user_path(data.get("id") or user)
            groups = httpx.get(
                f"https://graph.microsoft.com/v1.0/users/{path}/memberOf",
                headers=headers,
                params={"$select": "displayName", "$top": 100},
                timeout=30,
            )
            # Group names are extra: a tenant that denies memberOf still answers.
            names = (
                [
                    g["displayName"]
                    for g in groups.json().get("value", [])
                    if g.get("displayName")
                ]
                if groups.status_code == 200
                else None
            )
            return result(
                {
                    "found": True,
                    "id": data.get("id"),
                    "displayName": data.get("displayName"),
                    "userPrincipalName": data.get("userPrincipalName"),
                    "accountEnabled": data.get("accountEnabled"),
                    "mail": data.get("mail"),
                    "jobTitle": data.get("jobTitle"),
                    "userType": data.get("userType"),
                    "manager": (
                        {
                            "displayName": manager.get("displayName"),
                            "userPrincipalName": manager.get("userPrincipalName"),
                        }
                        if manager
                        else None
                    ),
                    "groups": names,
                }
            )

        elif name == "aad_get_service_principal":
            principal = args.get("principal")
            if not principal:
                return result({"error": "principal required"})
            if user_path(principal) is None:
                return result({"error": "invalid principal"})
            return result(get_service_principal(principal, headers))

        elif name == "aad_disable_user":
            uid = args.get("user_id")
            if not uid:
                return result({"error": "user_id required"})
            path = user_path(uid)
            if path is None:
                return result({"error": "invalid user_id"})
            resp = httpx.patch(
                f"https://graph.microsoft.com/v1.0/users/{path}",
                headers=headers,
                json={"accountEnabled": False},
                timeout=30,
            )
            resp.raise_for_status()
            return result({"success": True, "user_id": uid, "action": "disabled"})

        elif name == "aad_enable_user":
            uid = args.get("user_id")
            if not uid:
                return result({"error": "user_id required"})
            path = user_path(uid)
            if path is None:
                return result({"error": "invalid user_id"})
            resp = httpx.patch(
                f"https://graph.microsoft.com/v1.0/users/{path}",
                headers=headers,
                json={"accountEnabled": True},
                timeout=30,
            )
            if resp.status_code == 404:
                return result({"error": "user not found", "status": 404})
            if resp.is_error:
                return result(refusal(resp))
            return result({"user_id": uid, "accountEnabled": True})

        elif name == "aad_get_sign_ins":
            # `or 20`, not a .get default: a tool call may carry "limit": null,
            # and httpx renders a None param as "$top=" where requests dropped it.
            params = {"$top": args.get("limit") or 20}
            if user := args.get("user"):
                params["$filter"] = f"userPrincipalName eq {odata_string(user)}"
            resp = httpx.get(
                "https://graph.microsoft.com/v1.0/auditLogs/signIns",
                headers=headers,
                params=params,
                timeout=30,
            )
            resp.raise_for_status()
            logs = resp.json().get("value", [])
            return result({"count": len(logs), "sign_ins": logs})

        return result({"error": f"Unknown tool: {name}"})
    except Exception as e:
        return result({"error": str(e)})


async def _on_list_tools(_ctx, _params):
    return types.ListToolsResult(tools=await handle_list_tools())


async def _on_call_tool(_ctx, params):
    return await run_tool(handle_call_tool, params)


server = Server(
    "azure-ad",
    on_list_tools=_on_list_tools,
    on_call_tool=_on_call_tool,
)


async def main():
    async with mcp.server.stdio.stdio_server() as (read, write):
        await server.run(
            read,
            write,
            InitializationOptions(
                server_name="azure-ad",
                server_version="0.1.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                ),
            ),
        )


if __name__ == "__main__":
    asyncio.run(main())
