"""Entra's admins without MFA and stale enabled accounts, for the Day 1 Report.

Plain functions, not the Entra tool server: ``read_admins`` and ``read_stale``
return counts or a ``NotRead``, and ``probe`` is the credential check's optional
line. Public cloud only. Users are read one page at a time and counted; no user
name, ID or address, response body or URL goes into a result, a reason or a log
line, and nothing per user outlives the count.

Reads (Microsoft Graph v1.0): ``roleManagement/directory/roleDefinitions``
(``isPrivileged``), ``roleAssignments`` and ``roleEligibilitySchedules``,
``groups/{id}/transitiveMembers``, ``users/{id}``,
``reports/authenticationMethods/userRegistrationDetails/{id}`` and a paged
``users?$select=signInActivity,...``. ``AuditLog.Read.All`` opens the last two
and ``RoleManagement.Read.Directory`` the role reads.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional

import httpx

from core.integrations._base.aad_token import TokenError, fetch_client_credentials_token
from core.integrations._base.config import missing, resolve
from core.integrations.azure_ad.descriptor import AZURE_AD
from core.integrations.kev_rows import retry_after

logger = logging.getLogger(__name__)

# Until a run against a real tenant: one line to remove then.
UNVERIFIED = "unverified: not yet run against a real Entra tenant"
GRAPH = "https://graph.microsoft.com/v1.0"
# signInActivity pages hold at most 120 users on the oldest documented limit
# (the current docs say 500); 120 is valid under both.
PAGE = 120
# At most 5 signInActivity page reads a minute, 60 minutes a pass.
PAGE_GAP_S = 12.0
BUDGET_S = 3600.0
_CALL_S = 30.0
# Directory Synchronization Accounts: the role's holders are Connect's sync users.
_DIRSYNC_TEMPLATE = "d29b2b05-8046-44ba-8758-1e26182fcf32"
_AUDIT = (
    "an Entra ID P1 or P2 licence or the AuditLog.Read.All permission may be missing"
)
# What a refusal of each read may mean; never a guessed cause beyond these.
_PERMISSION = {
    "role definitions read": "the RoleManagement.Read.Directory permission may be missing",
    "role assignments read": "the RoleManagement.Read.Directory permission may be missing",
    "group members read": "the GroupMember.Read.All permission may be missing",
    "user read": "the User.Read.All permission may be missing",
    "MFA registration read": _AUDIT,
    "sign-in activity read": _AUDIT,
}
_MISSING = "no Entra integration is set up with a tenant, client ID and secret"
SIGN_IN = (
    "Entra sign-in failed: check the credentials; Vigil reaches only Microsoft's "
    "public cloud"
)
UNREACHABLE = "Entra could not be reached"
SWITCHED_OFF = "the module or the Entra integration was switched off"


@dataclass
class NotRead:
    reason: str


@dataclass
class Admins:
    """Enabled admins read, by what their MFA registration says. Counts only."""

    read: int  # enabled member admins with a registration record or not
    unregistered: int  # members with no MFA method registered
    no_record: int  # members with no registration record yet
    guests: int  # enabled guest admins, counted apart
    eligible_unread: bool  # PIM-eligible assignments could not be read


@dataclass
class Stale:
    """Enabled accounts past the period, members and guests apart."""

    members: int
    guests: int
    read: int
    total: Optional[int]


class _Stop(Exception):
    def __init__(self, reason: str, read: Optional[int] = None):
        super().__init__(reason)
        self.reason = reason
        self.read = read


class _Refused(Exception):
    """A read Graph refused (status kept, never its body)."""

    def __init__(self, status: int):
        super().__init__(status)
        self.status = status


class _Client:
    def __init__(self, config: Mapping[str, Any], timeout: float = _CALL_S):
        self._config, self._timeout = config, timeout
        self._http = httpx.Client(timeout=timeout)
        self._renew()

    def _renew(self) -> None:
        """A new token: a long pass can outlive the first (about an hour)."""
        token = _token(self._config, self._timeout)
        self._http.headers["Authorization"] = f"Bearer {token}"

    def close(self) -> None:
        self._http.close()

    def get(
        self,
        read: str,
        path: str,
        params: Optional[Mapping[str, str]] = None,
        headers: Optional[Mapping[str, str]] = None,
    ) -> Any:
        """One GET: the JSON body of a 200. Raises ``_Refused`` or ``_Stop``.

        ``path`` may be a ``@odata.nextLink``. Never logs the URL: a user's ID
        can sit in it."""
        url = path if path.startswith("https://") else f"{GRAPH}{path}"
        try:
            resp = self._http.get(url, params=params, headers=headers)
            if resp.status_code == 401:  # an expired token: once more with a new one
                self._renew()
                resp = self._http.get(url, params=params, headers=headers)
        except httpx.HTTPError as exc:
            logger.warning("Entra %s read failed: %s", read, type(exc).__name__)
            raise _Stop(UNREACHABLE) from None
        if resp.status_code != 200 and (
            resp.status_code == 429 or retry_after(resp.headers)
        ):
            raise _Stop(f"Entra throttled the {read} ({resp.status_code})")
        if resp.status_code != 200:
            raise _Refused(resp.status_code)
        try:
            body = resp.json()
        except ValueError:
            raise _Stop(f"Entra's answer to the {read} wasn't readable") from None
        if not isinstance(body, dict):
            raise _Stop(f"Entra's answer to the {read} wasn't readable")
        return body


def _refused(read: str, status: int) -> str:
    """A 401 or 403 may be a missing permission or licence; any other status is
    only stated, never given a guessed cause."""
    if status in (401, 403):
        return f"Entra refused the {read} ({status}): {_PERMISSION[read]}"
    return f"Entra answered the {read} with HTTP {status}"


def _token(config: Mapping[str, Any], timeout: float) -> str:
    try:
        return fetch_client_credentials_token(
            "Entra",
            str(config["tenant_id"]),
            str(config["client_id"]),
            str(config["client_secret"]),
            "https://graph.microsoft.com/.default",
            timeout=timeout,
        )
    except TokenError as exc:
        # Only whether it was reached: its wording stays out of the result.
        raise _Stop(
            UNREACHABLE if "could not be reached" in str(exc) else SIGN_IN
        ) from None


def _pages(client: _Client, read: str, path: str, params: Optional[dict] = None):
    """Each item of a paged read, following ``@odata.nextLink``."""
    url: Optional[str] = path
    while url:
        body = client.get(read, url, params if url == path else None)
        if not isinstance(body.get("value"), list):
            raise _Stop(f"Entra's answer to the {read} wasn't readable")
        yield from body["value"]
        url = body.get("@odata.nextLink")


def _privileged_roles(client: _Client) -> set[str]:
    roles = _pages(
        client,
        "role definitions read",
        "/roleManagement/directory/roleDefinitions",
        {"$select": "id,isPrivileged,templateId"},
    )
    return {
        r["id"]
        for r in roles
        if r.get("isPrivileged") and r.get("templateId") != _DIRSYNC_TEMPLATE
    }


def _principals(client: _Client, read: str, path: str, roles: set[str]) -> set[str]:
    """IDs of the users and groups holding one of ``roles``; other principals
    (service principals) are not counted."""
    out: set[str] = set()
    items = _pages(client, read, path, {"$expand": "principal"})
    for item in items:
        principal = item.get("principal") or {}
        kind = str(principal.get("@odata.type") or "")
        if item.get("roleDefinitionId") in roles and kind in (
            "#microsoft.graph.user",
            "#microsoft.graph.group",
        ):
            out.add(f"{kind}:{principal.get('id') or item.get('principalId')}")
    return out


def _user_ids(client: _Client, holders: set[str]) -> set[str]:
    """Holders as user IDs: a group through its members, nested groups included."""
    users = {
        h.split(":", 1)[1] for h in holders if h.startswith("#microsoft.graph.user:")
    }
    for holder in holders:
        if not holder.startswith("#microsoft.graph.group:"):
            continue
        group = holder.split(":", 1)[1]
        for member in _pages(
            client,
            "group members read",
            f"/groups/{group}/transitiveMembers/microsoft.graph.user",
            {"$select": "id"},
        ):
            if member.get("id"):
                users.add(member["id"])
    return users


def read_admins(timeout: float = _CALL_S, stop=None) -> Admins | NotRead:
    """Enabled admins and whether each has an MFA method registered."""
    config = resolve(AZURE_AD)
    if missing(config, "tenant_id", "client_id", "client_secret"):
        return NotRead(_MISSING)
    client = None
    try:
        client = _Client(config, timeout)
        try:
            roles = _privileged_roles(client)
        except _Refused as exc:
            raise _Stop(_refused("role definitions read", exc.status)) from None
        try:
            active = _principals(
                client,
                "role assignments read",
                "/roleManagement/directory/roleAssignments",
                roles,
            )
        except _Refused as exc:
            raise _Stop(_refused("role assignments read", exc.status)) from None
        eligible_unread = False
        try:
            active |= _principals(
                client,
                "eligible role assignments read",
                "/roleManagement/directory/roleEligibilitySchedules",
                roles,
            )
        except _Refused as exc:
            # Active assignments still count; the result says eligible ones weren't read.
            if exc.status not in (400, 402, 403):
                raise _Stop(
                    f"Entra answered the eligible role assignments read ({exc.status})"
                ) from None
            eligible_unread = True
        try:
            users = _user_ids(client, active)
        except _Refused as exc:
            raise _Stop(_refused("group members read", exc.status)) from None
        return _count_admins(client, users, eligible_unread, stop)
    except _Stop as stop:
        return NotRead(stop.reason)
    except Exception as exc:  # noqa: BLE001 - never a message: it can carry a URL
        logger.error("Entra admins read failed: %s", type(exc).__name__)
        return NotRead("Entra could not be read")
    finally:
        if client:
            client.close()


def _count_admins(
    client: _Client, users: set[str], eligible_unread: bool, stop=None
) -> Admins:
    read = unregistered = no_record = guests = 0
    for user in users:
        if stop and stop():
            raise _Stop(SWITCHED_OFF)
        try:
            who = client.get(
                "user read", f"/users/{user}", {"$select": "accountEnabled,userType"}
            )
        except _Refused as exc:
            if exc.status == 404:  # deleted since the assignment was read
                continue
            raise _Stop(_refused("user read", exc.status)) from None
        if not who.get("accountEnabled"):
            continue
        if str(who.get("userType") or "").lower() == "guest":
            guests += 1  # registers MFA in its home tenant
            continue
        read += 1
        try:
            reg = client.get(
                "MFA registration read",
                f"/reports/authenticationMethods/userRegistrationDetails/{user}",
            )
        except _Refused as exc:
            if exc.status == 404:
                no_record += 1
                continue
            raise _Stop(_refused("MFA registration read", exc.status)) from None
        if not reg.get("isMfaRegistered"):
            unregistered += 1
    return Admins(read, unregistered, no_record, guests, eligible_unread)


def _cutoff(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


def _parse(stamp: Any) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None


def _total(client: _Client) -> Optional[int]:
    """Users in the tenant, for "read N of M"; None when Graph refuses the count."""
    try:
        resp = client._http.get(
            f"{GRAPH}/users/$count", headers={"ConsistencyLevel": "eventual"}
        )
        return int(resp.text) if resp.status_code == 200 else None
    except (httpx.HTTPError, ValueError):
        return None


def read_stale(days: int, timeout: float = _CALL_S, stop=None) -> Stale | NotRead:
    """Enabled accounts whose last successful sign-in (or, with none, creation)
    is older than ``days``. Never a partial count: a stop is "read N of M"."""
    config = resolve(AZURE_AD)
    if missing(config, "tenant_id", "client_id", "client_secret"):
        return NotRead(_MISSING)
    client = None
    read = 0
    total: Optional[int] = None
    try:
        client = _Client(config, timeout)
        total = _total(client)
        deadline = time.monotonic() + BUDGET_S
        cutoff = _cutoff(days)
        members = guests = 0
        url: Optional[str] = "/users"
        params: Optional[dict] = {
            "$select": "signInActivity,accountEnabled,userType,createdDateTime",
            "$top": str(PAGE),
        }
        while url:
            if stop and stop():
                raise _Stop(SWITCHED_OFF)
            if time.monotonic() + PAGE_GAP_S > deadline and read:
                raise _Stop("the read ran past its 60-minute budget")
            started = time.monotonic()
            try:
                body = client.get("sign-in activity read", url, params)
            except _Refused as exc:
                raise _Stop(_refused("sign-in activity read", exc.status)) from None
            if not isinstance(body.get("value"), list):
                raise _Stop(
                    "Entra's answer to the sign-in activity read wasn't readable"
                )
            for user in body["value"]:
                read += 1
                if not user.get("accountEnabled"):
                    continue
                last = _parse(
                    (user.get("signInActivity") or {}).get(
                        "lastSuccessfulSignInDateTime"
                    )
                    or user.get("createdDateTime")
                )
                if last is not None and last < cutoff:
                    if str(user.get("userType") or "").lower() == "guest":
                        guests += 1
                    else:
                        members += 1
            url, params = body.get("@odata.nextLink"), None
            if url:
                # At most 5 signInActivity page reads a minute.
                time.sleep(max(0.0, PAGE_GAP_S - (time.monotonic() - started)))
        return Stale(members, guests, read, total or read)
    except _Stop as stop:
        # A partial count is never returned: how far it got is all that is said.
        of = f" of {total}" if total else ""
        done = f"; read {read}{of}" if read else ""
        return NotRead(f"{stop.reason}{done}")
    except Exception as exc:  # noqa: BLE001 - never a message: it can carry a URL
        logger.error("Entra sign-in activity read failed: %s", type(exc).__name__)
        return NotRead("Entra could not be read")
    finally:
        if client:
            client.close()


def probe(config: Mapping[str, Any], timeout: float) -> str:
    """The credential check's optional line: never a failure, "not checked" when
    it can't read. One registration row and one user with sign-in activity."""
    if missing(config, "tenant_id", "client_id", "client_secret"):
        return "MFA registration and sign-in activity not checked: " + _MISSING
    deadline = time.monotonic() + timeout
    client = None
    try:
        client = _Client(config, timeout / 9)
        reads = (
            (
                "MFA registration read",
                "/reports/authenticationMethods/userRegistrationDetails",
                {"$top": "1", "$select": "id,isMfaRegistered"},
            ),
            (
                "sign-in activity read",
                "/users",
                {"$top": "1", "$select": "id,signInActivity"},
            ),
        )
        for read, path, params in reads:
            if time.monotonic() >= deadline:
                raise _Stop("no time was left")
            try:
                client.get(read, path, params)
            except _Refused as exc:
                raise _Stop(_refused(read, exc.status)) from None
    except _Stop as stop:
        return f"MFA registration and sign-in activity not checked: {stop.reason}"
    except Exception as exc:  # noqa: BLE001
        logger.warning("Entra identity probe failed: %s", type(exc).__name__)
        return (
            "MFA registration and sign-in activity not checked: Entra could not be read"
        )
    finally:
        if client:
            client.close()
    return f"read Entra's MFA registration and sign-in activity ({UNVERIFIED})"
