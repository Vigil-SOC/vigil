"""Okta's admins without MFA, stale enabled accounts and application identities,
for the Day 1 Report (#6169, #6577).

Plain functions, not the Okta tool server (it caps a call at 100 users with no
cursor and has no role tool): ``read_admins``, ``read_stale`` and ``read_apps`` return counts
or a ``NotRead``, and ``probe`` is the credential check's optional line. Same
rules as Entra's reader: no user name, ID or address, response body or URL goes
into a result, a reason or a log line, and nothing per user outlives the count.

Reads (Okta Management API, ``Authorization: SSWS``): ``iam/assignees/users``,
``groups`` with ``groups/{id}/roles`` and ``groups/{id}/users`` for roles held
only through a group, ``users/{id}``, ``users/{id}/factors`` and a paged
``users``; for application identities a paged ``apps`` and
``/integrations/api/v1/api-services``, and each one's client secret dates
(``credentials/secrets``: ``created`` and ``status`` only). Never
``credentials/keys``. Paced by ``X-Rate-Limit-Remaining``: a pass stops when it falls
below half of ``X-Rate-Limit-Limit``, or on a 429, so live lookups keep their
share of the token's allowance.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Collection, Iterator, Mapping, Optional

import httpx

from core.integrations._base.config import missing, resolve
from core.integrations._base.identity_result import (
    CONDITIONS,
    Admins,
    Apps,
    NotRead,
    Stale,
    cutoff,
    parse,
)
from core.integrations.okta.descriptor import OKTA
from core.memory.entity_keys import entity_key

logger = logging.getLogger(__name__)

# Until a run against a real org: one line to remove then.
UNVERIFIED = "unverified: not yet run against a real Okta tenant"
PAGE = 200
BUDGET_S = 3600.0
_CALL_S = 30.0
# Statuses that can still sign in; the text says so.
ENABLED = ("ACTIVE", "PASSWORD_EXPIRED", "LOCKED_OUT", "RECOVERY")
# A factor that is not MFA: Entra does not count these either.
_NOT_MFA = ("question", "email")
_MISSING = "no Okta integration is set up with a domain and API token"
UNREACHABLE = "Okta could not be reached"
SWITCHED_OFF = "the module or the Okta integration was switched off"
NO_ROLES = "the token can't read admin roles"
HEADROOM = "stopped to leave rate-limit headroom for live Okta reads"
# What Okta does not record, for the conditions it can't answer.
_NOT_RECORDED = {
    "no_owner": "Okta records no owner for an app",
    "unused": "Okta records no last use for an app",
    "expiring": "Okta client secrets carry no end date",
}


class _Stop(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _Refused(Exception):
    """A read Okta refused (status kept, never its body)."""

    def __init__(self, status: int):
        super().__init__(status)
        self.status = status


def _num(raw: Optional[str]) -> Optional[float]:
    try:
        return float(raw) if raw is not None else None
    except ValueError:
        return None


class _Client:
    def __init__(self, config: Mapping[str, Any], timeout: float = _CALL_S):
        domain = (
            str(config["domain"]).strip().lower().removeprefix("https://").strip("/")
        )
        self._base = f"https://{domain}"
        self._http = httpx.Client(
            timeout=timeout,
            headers={
                "Authorization": f"SSWS {config['api_token']}",
                "Accept": "application/json",
            },
        )
        self.paced = True  # False for the Test's probe: one read, no pass to pace

    def close(self) -> None:
        self._http.close()

    def get(
        self, read: str, path: str, params: Optional[Mapping[str, str]] = None
    ) -> tuple[Any, Optional[str]]:
        """One GET: the JSON body of a 200 and the next page's URL. Raises
        ``_Refused`` or ``_Stop``. ``path`` may be a ``Link`` next URL. Never
        logs the URL: a user's ID can sit in it."""
        url = path if path.startswith("https://") else f"{self._base}{path}"
        if not url.lower().startswith(self._base + "/"):
            raise _Stop(f"Okta's answer to the {read} wasn't readable")
        try:
            resp = self._http.get(url, params=params)
        except httpx.HTTPError as exc:
            logger.warning("Okta %s read failed: %s", read, type(exc).__name__)
            raise _Stop(UNREACHABLE) from None
        if resp.status_code == 429:
            raise _Stop(f"Okta throttled the {read} (429)")
        if resp.status_code != 200:
            raise _Refused(resp.status_code)
        try:
            body = resp.json()
        except ValueError:
            raise _Stop(f"Okta's answer to the {read} wasn't readable") from None
        limit = _num(resp.headers.get("X-Rate-Limit-Limit"))
        left = _num(resp.headers.get("X-Rate-Limit-Remaining"))
        if self.paced and limit and left is not None and left < limit / 2:
            raise _Stop(HEADROOM)
        return body, (resp.links.get("next") or {}).get("url")


def _refused(read: str, status: int) -> str:
    """A 401 or 403 may be the token's role; any other status is only stated."""
    if status == 401:
        return "Okta refused the API token (401): check the token and domain"
    if status == 403:
        return f"Okta refused the {read} (403): the token may lack a Read-only Administrator's role"
    return f"Okta answered the {read} with HTTP {status}"


def _pages(client: _Client, read: str, path: str, params: Optional[dict] = None):
    """Each item of a paged read, following the ``Link`` next URL. The item list
    is the body, or its ``value`` (``iam/assignees/users``)."""
    url: Optional[str] = path
    while url:
        body, nxt = client.get(read, url, params if url == path else None)
        items = body.get("value") if isinstance(body, dict) else body
        if not isinstance(items, list):
            raise _Stop(f"Okta's answer to the {read} wasn't readable")
        yield from items
        if not nxt and isinstance(body, dict):
            # iam/assignees/users may give its next page in the body, not a Link header
            nxt = ((body.get("_links") or {}).get("next") or {}).get("href")
        url = nxt


def _ids(items: Iterator[Any]) -> Iterator[str]:
    for item in items:
        if isinstance(item, dict) and item.get("id"):
            yield str(item["id"])


def _admin_ids(client: _Client, deadline: float, stop=None) -> set[str]:
    """Users holding a role directly (every admin role, standard or custom) or
    through a group. Raises ``_Stop`` with "read N of M" groups when it can't cover them.
    """
    try:
        users = set(
            _ids(
                _pages(
                    client,
                    "admin role read",
                    "/api/v1/iam/assignees/users",
                    {"limit": str(PAGE)},
                )
            )
        )
    except _Refused as exc:
        raise _Stop(
            NO_ROLES if exc.status == 403 else _refused("admin role read", exc.status)
        ) from None
    # Whether that list includes group-held roles is undocumented: read each group's roles.
    try:
        groups = list(
            _ids(_pages(client, "groups read", "/api/v1/groups", {"limit": str(PAGE)}))
        )
    except _Refused as exc:
        raise _Stop(_refused("groups read", exc.status)) from None
    for done, group in enumerate(groups):
        if stop and stop():
            raise _Stop(SWITCHED_OFF)
        if time.monotonic() > deadline:
            raise _Stop(
                f"the read ran past its 60-minute budget; read {done} of {len(groups)} groups"
            )
        try:
            try:
                body, _ = client.get("group role read", f"/api/v1/groups/{group}/roles")
            except _Refused as exc:
                if exc.status == 404:  # deleted since it was listed
                    continue
                raise _Stop(
                    NO_ROLES
                    if exc.status == 403
                    else _refused("group role read", exc.status)
                ) from None
            if not isinstance(body, list):
                raise _Stop("Okta's answer to the group role read wasn't readable")
            if body:
                users |= set(
                    _ids(
                        _pages(
                            client,
                            "group members read",
                            f"/api/v1/groups/{group}/users",
                            {"limit": str(PAGE)},
                        )
                    )
                )
        except _Stop as stop_:
            raise _Stop(
                f"{stop_.reason}; read {done} of {len(groups)} groups"
            ) from None
        except _Refused as exc:
            if exc.status == 404:  # deleted since it was listed
                continue
            raise _Stop(
                f"{_refused('group members read', exc.status)}; read {done} of {len(groups)} groups"
            ) from None
    return users


def read_admins(timeout: float = _CALL_S, stop=None) -> Admins | NotRead:
    """Enabled admins and whether each has an MFA factor registered."""
    config = resolve(OKTA)
    if missing(config, "domain", "api_token"):
        return NotRead(_MISSING)
    client = None
    try:
        client = _Client(config, timeout)
        deadline = time.monotonic() + BUDGET_S
        users = _admin_ids(client, deadline, stop)
        read = unregistered = 0
        for done, user in enumerate(users):
            if stop and stop():
                raise _Stop(SWITCHED_OFF)
            if time.monotonic() > deadline:
                raise _Stop(
                    f"the read ran past its 60-minute budget; read {done} of {len(users)} admins"
                )
            try:
                try:
                    who, _ = client.get("user read", f"/api/v1/users/{user}")
                    enabled = isinstance(who, dict) and who.get("status") in ENABLED
                    factors = []
                    if enabled:
                        factors, _ = client.get(
                            "factors read", f"/api/v1/users/{user}/factors"
                        )
                except _Refused as exc:
                    if exc.status == 404:  # deleted since the assignment was read
                        continue
                    raise _Stop(_refused("user or factors read", exc.status)) from None
                if not enabled:
                    continue
                if not isinstance(factors, list):
                    raise _Stop("Okta's answer to the factors read wasn't readable")
            except _Stop as stop_:
                raise _Stop(
                    f"{stop_.reason}; read {done} of {len(users)} admins"
                ) from None
            read += 1
            if not any(
                isinstance(f, dict)
                and f.get("status") == "ACTIVE"
                and f.get("factorType") not in _NOT_MFA
                for f in factors
            ):
                unregistered += 1
        return Admins(read, unregistered, 0, 0, False)
    except _Stop as stop_:
        return NotRead(stop_.reason)
    except Exception as exc:  # noqa: BLE001 - never a message: it can carry a URL
        logger.error("Okta admins read failed: %s", type(exc).__name__)
        return NotRead("Okta could not be read")
    finally:
        if client:
            client.close()


def read_stale(days: int, timeout: float = _CALL_S, stop=None) -> Stale | NotRead:
    """Enabled accounts whose ``lastLogin`` (empty read as "never", then the
    account's creation) is older than ``days``. Never a partial count: a stop
    is "read N"; Okta gives no total to say "of M"."""
    config = resolve(OKTA)
    if missing(config, "domain", "api_token"):
        return NotRead(_MISSING)
    client = None
    read = stale = 0
    try:
        client = _Client(config, timeout)
        deadline = time.monotonic() + BUDGET_S
        past = cutoff(days)
        url: Optional[str] = "/api/v1/users"
        params: Optional[dict] = {"limit": str(PAGE)}
        while url:
            if stop and stop():
                raise _Stop(SWITCHED_OFF)
            if time.monotonic() > deadline:
                raise _Stop("the read ran past its 60-minute budget")
            try:
                body, url = client.get("users read", url, params)
            except _Refused as exc:
                raise _Stop(_refused("users read", exc.status)) from None
            params = None
            if not isinstance(body, list):
                raise _Stop("Okta's answer to the users read wasn't readable")
            for user in body:
                read += 1
                if not isinstance(user, dict) or user.get("status") not in ENABLED:
                    continue
                last = parse(user.get("lastLogin") or user.get("created"))
                if last is not None and last < past:
                    stale += 1
        return Stale(stale, 0, read, read)
    except _Stop as stop_:
        # A partial count is never returned: how far it got is all that is said.
        return NotRead(f"{stop_.reason}; read {read}" if read else stop_.reason)
    except Exception as exc:  # noqa: BLE001 - never a message: it can carry a URL
        logger.error("Okta users read failed: %s", type(exc).__name__)
        return NotRead("Okta could not be read")
    finally:
        if client:
            client.close()


def _app_refused(read: str, status: int) -> str:
    """Client secrets and API service integrations may need more than read-only."""
    if status == 403:
        return (
            f"Okta refused the {read} (403): the token's admin role may not cover "
            "it; an Application or Super Administrator's role may be needed"
        )
    return _refused(read, status)


def _secrets(client: _Client, path: str) -> list:
    """An OAuth client's secrets; [] when it has none (404). Raises ``_Refused``
    on any other refusal, so a count never quietly skips a client."""
    try:
        body, _ = client.get("client secrets read", path)
    except _Refused as exc:
        if exc.status == 404:
            return []
        raise
    if not isinstance(body, list):
        raise _Stop("Okta's answer to the client secrets read wasn't readable")
    return body


def read_apps(
    days: int,
    rotation_days: int,
    warn_days: int,
    timeout: float = _CALL_S,
    stop=None,
    want: Collection[str] = (),
) -> Apps | NotRead:
    """Active apps and API service integrations, and those with an active client
    secret created before ``rotation_days``. Okta records no owner, last use or
    secret end date, so those read "not checked" (``days`` and ``warn_days`` are
    kept for the same call as Entra's). Never a partial count: a stop is "read N".
    ``want`` names the conditions whose matching ``user:<app id>`` keys to also
    return in ``Apps.keys``; only ``old_credential`` is ever measured here."""
    config = resolve(OKTA)
    if missing(config, "domain", "api_token"):
        return NotRead(_MISSING)
    client = None
    read = 0
    try:
        client = _Client(config, timeout)
        deadline = time.monotonic() + BUDGET_S
        rotated = cutoff(rotation_days)
        unread = dict(_NOT_RECORDED)
        old = counted = 0
        keyed = {c: [] for c in CONDITIONS if c in set(want)}
        seen: set[str] = set()
        sources = (
            ("apps read", "/api/v1/apps", "/api/v1/apps/{}/credentials/secrets"),
            (
                "API service integrations read",
                "/integrations/api/v1/api-services",
                "/integrations/api/v1/api-services/{}/credentials/secrets",
            ),
        )
        for what, path, secrets in sources:
            try:
                items = list(_pages(client, what, path, {"limit": str(PAGE)}))
            except _Refused as exc:
                if what == "apps read":
                    raise _Stop(_refused(what, exc.status)) from None
                # Apps still count; their secret ages can't cover these.
                unread["old_credential"] = _app_refused(what, exc.status)
                continue
            for item in items:
                if stop and stop():
                    raise _Stop(SWITCHED_OFF)
                if time.monotonic() > deadline:
                    raise _Stop("the read ran past its 60-minute budget")
                if not isinstance(item, dict) or str(item.get("id")) in seen:
                    continue  # an API service integration also listed as an app
                seen.add(str(item.get("id")))
                read += 1
                if item.get("status", "ACTIVE") != "ACTIVE":
                    continue
                counted += 1
                # Only OAuth clients hold a client secret.
                if what == "apps read" and item.get("signOnMode") != "OPENID_CONNECT":
                    continue
                if "old_credential" in unread:
                    continue
                try:
                    found = _secrets(client, secrets.format(item["id"]))
                except _Refused as exc:
                    unread["old_credential"] = _app_refused(
                        "client secrets read", exc.status
                    )
                    continue
                if any(
                    isinstance(sec, dict)
                    and sec.get("status") == "ACTIVE"
                    and (made := parse(sec.get("created"))) is not None
                    and made < rotated
                    for sec in found
                ):
                    old += 1
                    if "old_credential" in keyed and item.get("id"):
                        keyed["old_credential"].append(
                            entity_key("user", str(item["id"]))
                        )
        counts = {} if "old_credential" in unread else {"old_credential": old}
        if "old_credential" in unread:
            keyed.pop("old_credential", None)
        return Apps(read, read, counted, {}, counts, unread, keyed)
    except _Stop as stop_:
        return NotRead(f"{stop_.reason}; read {read}" if read else stop_.reason)
    except Exception as exc:  # noqa: BLE001 - never a message: it can carry a URL
        logger.error("Okta apps read failed: %s", type(exc).__name__)
        return NotRead("Okta could not be read")
    finally:
        if client:
            client.close()


PROBED = "admin roles, last sign-in and apps"


def probe(config: Mapping[str, Any], timeout: float) -> str:
    """The credential check's optional line: never a failure, "not checked" when
    it can't read. One admin-role page, one user with ``lastLogin`` and one app."""
    if missing(config, "domain", "api_token"):
        return f"{PROBED} not checked: " + _MISSING
    deadline = time.monotonic() + timeout
    client = None
    try:
        client = _Client(config, timeout / 4)
        client.paced = False
        for read, path in (
            ("admin role read", "/api/v1/iam/assignees/users"),
            ("users read", "/api/v1/users"),
            ("apps read", "/api/v1/apps"),
            ("API service integrations read", "/integrations/api/v1/api-services"),
        ):
            if time.monotonic() >= deadline:
                raise _Stop("no time was left")
            try:
                client.get(read, path, {"limit": "1"})
            except _Refused as exc:
                if read == "API service integrations read":
                    raise _Stop(_app_refused(read, exc.status)) from None
                raise _Stop(
                    NO_ROLES
                    if exc.status == 403 and read == "admin role read"
                    else _refused(read, exc.status)
                ) from None
    except _Stop as stop_:
        return f"{PROBED} not checked: {stop_.reason}"
    except Exception as exc:  # noqa: BLE001
        logger.warning("Okta identity probe failed: %s", type(exc).__name__)
        return f"{PROBED} not checked: Okta could not be read"
    finally:
        if client:
            client.close()
    return f"read Okta's admin roles, users' last sign-in and apps ({UNVERIFIED})"
