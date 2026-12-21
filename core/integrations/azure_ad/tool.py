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
from datetime import datetime, timezone
from urllib.parse import quote

import httpx
import mcp.types as types

from core.integrations._base.aad_token import TokenError, fetch_client_credentials_token
from core.integrations._base.config import resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.azure_ad.descriptor import AZURE_AD
from core.integrations.bindings import never_stored
from core.response.proposal_targets import grant_target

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
# servicePrincipalSignInActivities is on Graph beta only.
GRAPH_BETA = "https://graph.microsoft.com/beta"
NO_CREDENTIAL = "no credentials"
NO_SIGN_IN = "none recorded"
_GUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
_NO_ROLE = "00000000-0000-0000-0000-000000000000"  # an assignment with no app role


_MAX_CONSENTERS = 10  # consenting users named; past this, a grant says "a user"


def _value(resp: httpx.Response, default):
    """A Graph answer's body when it answered 200, else ``default`` (refused)."""
    return resp.json() if resp.status_code == 200 else default


def directory_roles(fetch, principal_id: str) -> list | None:
    """A principal's Entra directory roles, ``Entra ID: <role>`` with a scope
    other than the tenant appended; None when Graph refused the read.
    ``fetch(path, params)`` answers a Graph response (#5806)."""
    resp = fetch(
        "/roleManagement/directory/roleAssignments",
        {
            "$filter": f"principalId eq {odata_string(principal_id)}",
            "$expand": "roleDefinition",
        },
    )
    if resp.status_code != 200:
        return None
    return list(dict.fromkeys(role_text(a) for a in resp.json().get("value", [])))


def role_text(a: dict) -> str:
    """A directory role assignment as the fact read writes it."""
    name = (a.get("roleDefinition") or {}).get("displayName") or a.get(
        "roleDefinitionId"
    )
    scope = a.get("directoryScopeId") or "/"
    return f"Entra ID: {name}" + (f" ({scope})" if scope != "/" else "")


def permission_text(a: dict, resources: dict) -> str:
    """An app role assignment as the fact read writes it; ``resources`` maps a
    resource id to its displayName and appRoles."""
    res = resources.get(a.get("resourceId"), {})
    name = a.get("resourceDisplayName") or res.get("displayName") or a.get("resourceId")
    role = a.get("appRoleId")
    if role == _NO_ROLE:
        return f"{name}: default access"
    roles = res.get("appRoles") or []
    value = next((r.get("value") for r in roles if r.get("id") == role), None)
    return f"{name}: {value or role}"


def grant_texts(g: dict, resources: dict, users: dict) -> list:
    """(scope, text) per delegated scope of a grant, as the fact read writes
    each, so one pattern can name any grant; ``users`` maps a consenter's id."""
    r = g.get("resourceId")
    name = resources.get(r, {}).get("displayName") or r
    if g.get("consentType") == "AllPrincipals":
        who = "admin"
    else:
        u = users.get(g.get("principalId"), {})
        who = u.get("userPrincipalName") or u.get("displayName") or "a user"
    return [(sc, f"{name}: {sc} ({who})") for sc in (g.get("scope") or "").split()]


def _unread(parts: dict) -> list | None:
    """The labels of the parts Graph refused, or None when it refused none."""
    return [label for label, value in parts.items() if value is None] or None


def _latest_change(*objects: dict) -> str | None:
    """When a secret or certificate was last added, from the objects' dates only."""
    starts = [
        c.get("startDateTime")
        for o in objects
        for c in (o.get("passwordCredentials") or []) + (o.get("keyCredentials") or [])
        if c.get("startDateTime")
    ]
    return max(starts) if starts else None


def _nearest_end(*objects: dict) -> str | None:
    """When the next secret or certificate ends, from the objects' dates only;
    with every one expired, when the last one did."""
    ends = [
        c.get("endDateTime")
        for o in objects
        for c in (o.get("passwordCredentials") or []) + (o.get("keyCredentials") or [])
        if c.get("endDateTime")
    ]
    # Graph's ISO UTC stamps compare as text.
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    live = [e for e in ends if e > now]
    return min(live) if live else max(ends, default=None)


def _sign_in(row: dict) -> dict:
    """Named fields of one sign-in row; credential fields never leave.

    An allowlist, never a denylist: a field Graph adds later stays out.
    Every kept key also clears ``never_stored`` as a second check.
    """
    loc = row.get("location") or {}
    status = row.get("status") or {}
    out = {
        "time": row.get("createdDateTime"),
        "ipAddress": row.get("ipAddress"),
        "city": loc.get("city"),
        "country": loc.get("countryOrRegion"),
        "appDisplayName": row.get("appDisplayName"),
        "appId": row.get("appId"),
        "servicePrincipalId": row.get("servicePrincipalId"),
        "servicePrincipalName": row.get("servicePrincipalName"),
        "resourceDisplayName": row.get("resourceDisplayName"),
        "statusCode": status.get("errorCode"),
        "failureReason": status.get("failureReason"),
        "clientApp": row.get("clientAppUsed"),
        "userAgent": row.get("userAgent"),
    }
    return {k: v for k, v in out.items() if never_stored(k) is None}


def _last_sign_in(resp: httpx.Response) -> str | None:
    """The latest sign-in; None when refused (needs AuditLog.Read.All and
    Entra ID P1/P2), ``NO_SIGN_IN`` when Graph answered with no row."""
    if resp.status_code != 200:
        return None
    rows = resp.json().get("value") or []
    at = rows and (rows[0].get("lastSignInActivity") or {}).get("lastSignInDateTime")
    return at or NO_SIGN_IN


def get_service_principal(principal: str, headers: dict) -> dict:
    """Named fields of a service principal; its credential objects never leave."""
    # One connection, and independent reads together, to fit the fact read's budget.
    with (
        httpx.Client(base_url=GRAPH, headers=headers, timeout=30) as http,
        ThreadPoolExecutor(5) as pool,
    ):
        return _service_principal(principal, http, pool)


def find_service_principal(principal: str, http: httpx.Client, select: str):
    """``(record, None)`` for a service principal by object id, app id or exact
    display name; ``(None, answer)`` when there is none or Graph refused."""
    if _GUID.match(principal):
        resp = http.get(
            f"/servicePrincipals/{user_path(principal)}", params={"$select": select}
        )
        if resp.status_code == 200:
            return resp.json(), None
        if resp.status_code != 404:
            return None, refusal(resp)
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
        return None, refusal(resp)
    found = resp.json().get("value", [])
    if len(found) > 1:
        # Display names are not unique: name none rather than guess.
        return None, {"error": f"more than one service principal is named {principal}"}
    if not found or not found[0].get("id"):
        return None, {"principal": principal, "found": False}
    return found[0], None


def get_account(account: str, headers: dict) -> dict:
    """A user, else a service principal: id, one name, and accountEnabled.
    The disable_user carrier's lookup; no owners, grants or roles."""
    with httpx.Client(base_url=GRAPH, headers=headers, timeout=30) as http:
        resp = http.get(
            f"/users/{user_path(account)}",
            params={"$select": "id,userPrincipalName,accountEnabled"},
        )
        if resp.status_code == 200:
            data = resp.json()
            name, kind = data.get("userPrincipalName"), "user"
        elif resp.status_code != 404:
            return refusal(resp)
        else:
            data, answer = find_service_principal(
                account, http, "id,appId,displayName,accountEnabled"
            )
            if data is None:
                return answer  # found: false, or Graph's refusal
            name, kind = data.get("displayName"), "service principal"
    return {
        "found": True,
        "id": data.get("id"),
        "name": name,
        "kind": kind,
        "appId": data.get("appId"),
        "accountEnabled": data.get("accountEnabled"),
    }


def set_account_enabled(uid: str, enabled: bool, headers: dict):
    """PATCH accountEnabled on a user, or on a 404 the service principal with that
    object id (unique across directory objects). Graph's answer to the last call."""
    body = {"accountEnabled": enabled}
    with httpx.Client(base_url=GRAPH, headers=headers, timeout=30) as http:
        resp = http.patch(f"/users/{user_path(uid)}", json=body)
        if resp.status_code == 404 and _GUID.match(uid):
            resp = http.patch(f"/servicePrincipals/{user_path(uid)}", json=body)
        return resp


def _service_principal(principal: str, http: httpx.Client, pool) -> dict:
    select = (
        "id,appId,displayName,servicePrincipalType,accountEnabled,"
        "passwordCredentials,keyCredentials"
    )
    data, answer = find_service_principal(principal, http, select)
    if data is None:
        return answer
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
    sign_in = (
        get(
            f"{GRAPH_BETA}/reports/servicePrincipalSignInActivities",
            {"$filter": f"appId eq {odata_string(data['appId'])}"},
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
    dir_roles = pool.submit(
        directory_roles, lambda p, q: http.get(p, params=q), data["id"]
    )
    app = app.result() if app else None
    # 404: an app registered in another tenant, so none here; else refused.
    app_refused = app is not None and app.status_code not in (200, 404)
    app = _value(app, {}) if app is not None else {}
    sign_in = _last_sign_in(sign_in.result()) if sign_in else None
    owners = _value(owners.result(), {}).get("value")
    assignments = _value(assignments.result(), {}).get("value")
    grants = _value(grants.result(), {}).get("value")
    dir_roles = dir_roles.result()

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

    owners = (
        [
            o.get("userPrincipalName") or o.get("displayName")
            for o in owners
            if o.get("userPrincipalName") or o.get("displayName")
        ]
        if owners is not None
        else None
    )
    permissions = (
        [permission_text(a, resources) for a in assignments]
        if assignments is not None
        else None
    )
    delegated = (
        list(
            dict.fromkeys(
                t for g in grants for _, t in grant_texts(g, resources, users)
            )
        )
        if grants is not None
        else None
    )
    rotated = ends = None
    if not app_refused:
        rotated = _latest_change(data, app) or NO_CREDENTIAL
        ends = _nearest_end(data, app) or NO_CREDENTIAL
    return {
        "found": True,
        "id": data.get("id"),
        "appId": data.get("appId"),
        "displayName": data.get("displayName"),
        "servicePrincipalType": data.get("servicePrincipalType"),
        "accountEnabled": data.get("accountEnabled"),
        "owners": owners,
        "appPermissions": permissions,
        "delegatedGrants": delegated,
        "directoryRoles": dir_roles,
        "created": app.get("createdDateTime"),
        # Dates only; with the app registration refused, neither is read.
        "lastRotated": rotated,
        "nextExpiry": ends,
        "lastSignIn": sign_in,
        # Refused, not none held: the fact read's own label words.
        "unread": _unread(
            {
                "owners": owners,
                "app permissions": permissions,
                "delegated grants": delegated,
                "directory roles": dir_roles,
                "last rotated": rotated,
                "next expiry": ends,
                "last sign-in": sign_in,
            }
        ),
    }


def _failed(why) -> dict:
    """A revoke or restore Graph refused, or one Vigil would not guess at."""
    return {
        "state": "failed",
        **(refusal(why) if isinstance(why, httpx.Response) else {"error": why}),
    }


def revoke_grant(target: str, headers: dict) -> dict:
    """Remove the one grant ``grant:<identity>/<grant>`` names (#6585). The
    answer's ``restore`` holds the Graph ids that put it back, never a secret."""
    # The whole target only: the holds read the same string the call carries.
    parts = grant_target(target)
    if parts is None:
        return _failed(f"{target} is not grant:<identity>/<grant>")
    principal, text = parts
    if text.endswith("(a user)"):
        # A consenter the fact read could not name says nothing about which grant.
        return _failed(f"{text} names no consenter: write the user principal name")
    with (
        httpx.Client(base_url=GRAPH, headers=headers, timeout=30) as http,
        ThreadPoolExecutor(5) as pool,
    ):
        data, answer = find_service_principal(principal, http, "id,appId,displayName")
        if data is None:
            if "error" in answer:
                return {"state": "failed", **answer}
            return _failed(f"no service principal is named {principal}")
        sp = data["id"]
        path = user_path(sp)
        reads = [
            pool.submit(http.get, f"/servicePrincipals/{path}/appRoleAssignments"),
            pool.submit(http.get, f"/servicePrincipals/{path}/oauth2PermissionGrants"),
            pool.submit(
                http.get,
                "/roleManagement/directory/roleAssignments",
                params={
                    "$filter": f"principalId eq {odata_string(sp)}",
                    "$expand": "roleDefinition",
                },
            ),
        ]
        reads = [f.result() for f in reads]
        if refused := next((r for r in reads if r.status_code != 200), None):
            return _failed(refused)
        assignments, grants, roles = (r.json().get("value", []) for r in reads)
        # Every consenter, uncapped: a grant's text names its own.
        rids = {x.get("resourceId") for x in assignments + grants} - {None}
        uids = {
            g.get("principalId")
            for g in grants
            if g.get("consentType") != "AllPrincipals"
        } - {None}
        resources = {
            r: pool.submit(
                http.get,
                f"/servicePrincipals/{user_path(r)}",
                params={"$select": "displayName,appRoles"},
            )
            for r in rids
        }
        users = {
            u: pool.submit(
                http.get,
                f"/users/{user_path(u)}",
                params={"$select": "displayName,userPrincipalName"},
            )
            for u in uids
        }
        resources = {r: _value(f.result(), {}) for r, f in resources.items()}
        users = {u: _value(f.result(), {}) for u, f in users.items()}

        matches = (
            [
                ("app role", a, None)
                for a in assignments
                if permission_text(a, resources) == text
            ]
            + [
                ("delegated", g, sc)
                for g in grants
                for sc, t in grant_texts(g, resources, users)
                if t == text
            ]
            + [("directory role", a, None) for a in roles if role_text(a) == text]
        )
        if not matches:
            return _failed(
                f"{data.get('displayName') or principal} holds no grant {text}"
            )
        if len(matches) > 1:
            return _failed(
                f"{text} names {len(matches)} grants of {data.get('displayName') or principal}:"
                " name one (a consenter by user principal name, a role by its scope)"
            )
        shape, found, scope = matches[0]
        if shape == "app role":
            resp = http.delete(
                f"/servicePrincipals/{path}/appRoleAssignments/{user_path(found['id'])}"
            )
            restore = {
                "shape": shape,
                "principalId": sp,
                "resourceId": found.get("resourceId"),
                "appRoleId": found.get("appRoleId"),
            }
        elif shape == "delegated":
            gid = user_path(found["id"])
            left = [s for s in (found.get("scope") or "").split() if s != scope]
            resp = (
                http.patch(
                    f"/oauth2PermissionGrants/{gid}", json={"scope": " ".join(left)}
                )
                if left
                else http.delete(f"/oauth2PermissionGrants/{gid}")
            )
            restore = {
                "shape": shape,
                "grantId": found["id"],
                "scope": scope,
                **{
                    k: found.get(k)
                    for k in ("clientId", "resourceId", "consentType", "principalId")
                },
            }
        else:
            resp = http.delete(
                f"/roleManagement/directory/roleAssignments/{user_path(found['id'])}"
            )
            restore = {
                "shape": shape,
                "principalId": sp,
                "roleDefinitionId": found.get("roleDefinitionId"),
                # An app-scoped role keeps its app scope, never widened to the tenant.
                **(
                    {"appScopeId": found["appScopeId"]}
                    if found.get("appScopeId")
                    else {"directoryScopeId": found.get("directoryScopeId") or "/"}
                ),
            }
        if resp.is_error:
            return _failed(resp)
        return {"state": "revoked", "grant": text, "principal": sp, "restore": restore}


def restore_grant(restore: dict, headers: dict) -> dict:
    """Put back the grant ``aad_revoke_grant`` removed, from its ``restore``."""
    shape = restore.get("shape")
    with httpx.Client(base_url=GRAPH, headers=headers, timeout=30) as http:
        if shape == "app role":
            keys = ("principalId", "resourceId", "appRoleId")
            resp = http.post(
                f"/servicePrincipals/{user_path(str(restore.get('principalId')))}/appRoleAssignments",
                json={k: restore.get(k) for k in keys},
            )
        elif shape == "directory role":
            keys = ("principalId", "roleDefinitionId", "directoryScopeId", "appScopeId")
            resp = http.post(
                "/roleManagement/directory/roleAssignments",
                json={k: restore[k] for k in keys if restore.get(k)},
            )
        elif shape == "delegated":
            scope = restore.get("scope")
            current = http.get(
                f"/oauth2PermissionGrants/{user_path(str(restore.get('grantId')))}"
            )
            if current.status_code == 200:
                # The grant kept its other scopes: add the one back.
                scopes = (current.json().get("scope") or "").split()
                if scope in scopes:
                    return {"state": "restored", "restore": restore}
                resp = http.patch(
                    f"/oauth2PermissionGrants/{user_path(str(restore.get('grantId')))}",
                    json={"scope": " ".join(scopes + [scope])},
                )
            elif current.status_code == 404:
                # It was the last scope, so the grant went: make it again.
                body = {
                    k: restore.get(k) for k in ("clientId", "resourceId", "consentType")
                }
                if restore.get("consentType") != "AllPrincipals":
                    body["principalId"] = restore.get("principalId")
                resp = http.post(
                    "/oauth2PermissionGrants", json={**body, "scope": scope}
                )
            else:
                return _failed(current)
        else:
            return _failed("restore names no grant aad_revoke_grant removed")
    if resp.is_error:
        return _failed(resp)
    return {"state": "restored", "restore": restore}


async def handle_list_tools():
    return [
        types.Tool(
            name="aad_get_user",
            description="Get Azure AD user: profile, manager, groups, directory "
            "roles, last successful sign-in, and the parts Graph refused",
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
            "delegated grants and who consented, directory roles, created, "
            "last secret or certificate change, nearest credential end date, "
            "last sign-in, and the parts Graph refused",
            inputSchema={
                "type": "object",
                "properties": {"principal": {"type": "string"}},
                "required": ["principal"],
            },
        ),
        types.Tool(
            name="aad_get_account",
            description="Look up an Entra account to disable or enable: a user by "
            "id or UPN, else a service principal by object id, app id or exact "
            "display name. Answers id, name, kind and accountEnabled",
            inputSchema={
                "type": "object",
                "properties": {"account": {"type": "string"}},
                "required": ["account"],
            },
        ),
        types.Tool(
            name="aad_disable_user",
            description="Disable an Entra user or service principal (by object id)",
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
            description="Enable an Entra user or service principal (undo a "
            "disable); aad_get_account's accountEnabled reads the state",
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
            name="aad_revoke_grant",
            description="Remove one grant an Entra service principal holds: "
            "grant:<principal>/<grant>, the grant written as "
            "aad_get_service_principal writes it (an app permission, one delegated "
            "scope, or a directory role). Answers revoked with the Graph ids "
            "aad_restore_grant takes, or failed with why",
            inputSchema={
                "type": "object",
                "properties": {
                    "grant": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["grant"],
            },
        ),
        types.Tool(
            name="aad_restore_grant",
            description="Put back a grant aad_revoke_grant removed, from the "
            "restore field of its answer (undo a revoke)",
            inputSchema={
                "type": "object",
                "properties": {"restore": {"type": "object"}},
                "required": ["restore"],
            },
        ),
        types.Tool(
            name="aad_get_sign_ins",
            description="Read Entra sign-ins (needs AuditLog.Read.All and an "
            "Entra ID P1 or P2 licence): a user's from v1.0 auditLogs/signIns, "
            "or an app identity's service-principal and managed-identity "
            "sign-ins from the beta endpoint (v1.0 cannot filter those). "
            "Pass user or app (an app id or service principal object id), "
            "never both. since is ISO 8601 on createdDateTime. limit defaults "
            "to 20 and caps at 100. Answers named fields only, never "
            "credential fields. Unverified: not yet run against a real Entra "
            "tenant.",
            inputSchema={
                "type": "object",
                "properties": {
                    "user": {"type": "string"},
                    "app": {"type": "string"},
                    "since": {"type": "string"},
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

            def fetch(p, params):
                return httpx.get(
                    f"{GRAPH}{p}", headers=headers, params=params, timeout=30
                )

            def sign_in_read():
                # signInActivity needs AuditLog.Read.All and Entra ID P1/P2: any
                # refusal or failure is None. No retry, so a 429 costs no wait.
                try:
                    r = fetch(f"/users/{path}", {"$select": "signInActivity"})
                    return r.json() if r.status_code == 200 else None
                except Exception:
                    return None

            # Groups, directory roles and sign-in together, to fit the fact read's budget.
            with ThreadPoolExecutor(3) as pool:
                groups = pool.submit(
                    fetch,
                    f"/users/{path}/memberOf",
                    {"$select": "displayName", "$top": 100},
                )
                roles = (
                    pool.submit(directory_roles, fetch, data["id"])
                    if data.get("id")
                    else None
                )
                sign_in = pool.submit(sign_in_read)
                groups = groups.result()
                roles = roles.result() if roles else None
                sign_in = sign_in.result()
            # Group names and roles are extra: a tenant that denies them still answers.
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
                    "directoryRoles": roles,
                    # A 200 without signInActivity (never signed in) is absent, not unread.
                    "lastSignIn": ((sign_in or {}).get("signInActivity") or {}).get(
                        "lastSuccessfulSignInDateTime"
                    ),
                    "unread": _unread(
                        {
                            "groups": names,
                            "directory roles": roles,
                            "last sign-in": sign_in,
                        }
                    ),
                }
            )

        elif name == "aad_get_service_principal":
            principal = args.get("principal")
            if not principal:
                return result({"error": "principal required"})
            if user_path(principal) is None:
                return result({"error": "invalid principal"})
            return result(get_service_principal(principal, headers))

        elif name == "aad_revoke_grant":
            grant = args.get("grant")
            if not isinstance(grant, str) or not grant.strip():
                return result({"error": "grant required"})
            return result(revoke_grant(grant.strip(), headers))

        elif name == "aad_restore_grant":
            restore = args.get("restore")
            if not isinstance(restore, dict):
                return result({"error": "restore required"})
            return result(restore_grant(restore, headers))

        elif name == "aad_get_account":
            account = args.get("account")
            if not account:
                return result({"error": "account required"})
            if user_path(account) is None:
                return result({"error": "invalid account"})
            return result(get_account(account, headers))

        elif name in ("aad_disable_user", "aad_enable_user"):
            uid = args.get("user_id")
            if not uid:
                return result({"error": "user_id required"})
            if user_path(uid) is None:
                return result({"error": "invalid user_id"})
            enable = name == "aad_enable_user"
            resp = set_account_enabled(uid, enable, headers)
            if resp.status_code == 404:
                return result({"error": "user not found", "status": 404})
            if resp.is_error:
                return result(refusal(resp))
            if enable:
                return result({"user_id": uid, "accountEnabled": True})
            return result({"success": True, "user_id": uid, "action": "disabled"})

        elif name == "aad_get_sign_ins":
            user = args.get("user")
            app = args.get("app")
            if user and app:
                return result({"error": "pass user or app, not both"})
            if app and not _GUID.match(app):
                return result(
                    {"error": "invalid app: an app id or service principal object id"}
                )
            stamp = None
            if args.get("since"):
                try:
                    stamp = datetime.fromisoformat(args["since"].replace("Z", "+00:00"))
                except (ValueError, AttributeError):
                    return result({"error": "invalid since: ISO 8601 required"})
            # `or 20`, not a .get default: a tool call may carry "limit": null,
            # and httpx renders a None param as "$top=" where requests dropped it.
            limit = min(args.get("limit") or 20, 100)
            filters = []
            base = GRAPH
            if user:
                filters.append(f"userPrincipalName eq {odata_string(user)}")
            elif app:
                # One GUID covers both ids; service-principal and
                # managed-identity event types need the beta endpoint.
                quoted = odata_string(app)
                filters.append(
                    "(signInEventTypes/any(t: t eq 'servicePrincipal') or "
                    "signInEventTypes/any(t: t eq 'managedIdentity'))"
                )
                filters.append(f"(appId eq {quoted} or servicePrincipalId eq {quoted})")
                base = GRAPH_BETA
            if stamp is not None:
                filters.append(f"createdDateTime ge {stamp.isoformat()}")
            params = {"$top": limit}
            if filters:
                params["$filter"] = " and ".join(filters)
            resp = httpx.get(
                f"{base}/auditLogs/signIns",
                headers=headers,
                params=params,
                timeout=30,
            )
            if resp.status_code in (401, 403):
                err = refusal(resp)
                err["reason"] = (
                    "needs AuditLog.Read.All and an Entra ID P1 or P2 licence"
                )
                return result(err)
            if resp.is_error:
                return result(refusal(resp))
            rows = [_sign_in(row) for row in resp.json().get("value", [])]
            return result({"count": len(rows), "sign_ins": rows})

        return result({"error": f"Unknown tool: {name}"})
    except Exception as e:
        return result({"error": str(e)})


server = tool_server("azure-ad", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
