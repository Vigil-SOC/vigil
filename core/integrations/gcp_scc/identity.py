"""Service account keys old, expiring or unused, for the Day 1 Report (#6578).

Plain functions, not the gcp-scc tool server: ``read_apps`` returns counts or
a ``NotRead``. Same rules as the other identity readers: counts only, no
service account email, key ID or key material in a result, a reason or a log
line, and nothing per key outlives the count. The exception is ``Apps.keys``:
with a condition in ``keys_for``, the matching service accounts' emails, held
for the pass only to raise Findings (#6707).

The scope is the ``project_id`` in the saved ``service_account_key`` (#6572
D9): its OAuth token is minted with ``pyjwt``/``cryptography`` (no
``google-auth``), user-managed keys come from ``iam.googleapis.com`` and last
use from Policy Intelligence's ``serviceAccountKeyLastAuthentication``
activity. With no key saved (ADC included), every condition reads "not
checked: needs a service account key".
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Mapping, Optional

import httpx

from core.integrations._base.config import resolve
from core.integrations._base.identity_result import (
    CONDITIONS,
    Apps,
    NotRead,
    cutoff,
    parse,
)
from core.integrations.gcp_scc.descriptor import GCP_SCC
from core.memory.entity_keys import entity_key

logger = logging.getLogger(__name__)

# Until a run against a real Google Cloud project: one line to remove then.
UNVERIFIED = "unverified: not yet run against a real Google Cloud project"
IAM = "https://iam.googleapis.com/v1"
PI = "https://policyintelligence.googleapis.com/v1"
_CALL_S = 30.0
BUDGET_S = 3600.0
PAGE = 100
NEED_KEY = "needs a service account key"
SWITCHED_OFF = (
    "the module or the Google Security Command Center integration was switched off"
)
# Google Cloud records no owner for a key.
_NOT_RECORDED = {"no_owner": "Google Cloud records no owner for a service account key"}
_SCOPE = "https://www.googleapis.com/auth/cloud-platform"


class _Stop(Exception):
    def __init__(self, reason: str, read: Optional[int] = None):
        super().__init__(reason)
        self.reason = reason
        self.read = read


def _key_config() -> Mapping[str, Any]:
    """The saved service account key, or {} with none saved."""
    raw = resolve(GCP_SCC).get("service_account_key")
    if not raw:
        return {}
    try:
        parsed = json.loads(str(raw))
    except (ValueError, TypeError):
        raise _Stop("the saved service account key could not be read")
    if not isinstance(parsed, dict):
        raise _Stop("the saved service account key could not be read")
    return parsed


def _needs_key() -> Apps:
    """Every condition not checked, with none saved."""
    return Apps(0, 0, 0, {}, {}, {c: NEED_KEY for c in CONDITIONS})


def _token(key: Mapping[str, Any], timeout: float) -> str:
    """An OAuth access token, self-signed from the saved key (no google-auth)."""
    import jwt as pyjwt

    for field in ("client_email", "private_key", "project_id"):
        if not key.get(field):
            raise _Stop("the saved service account key could not be read")
    now = int(time.time())
    try:
        assertion = pyjwt.encode(
            {
                "iss": key["client_email"],
                "scope": _SCOPE,
                "aud": key.get("token_uri") or "https://oauth2.googleapis.com/token",
                "iat": now,
                "exp": now + 3600,
            },
            str(key["private_key"]),
            algorithm="RS256",
            headers=(
                {"kid": str(key["private_key_id"])}
                if key.get("private_key_id")
                else None
            ),
        )
    except Exception:  # noqa: BLE001 - never a message: it can carry the key
        raise _Stop("the saved service account key could not be read") from None
    try:
        resp = httpx.post(
            key.get("token_uri") or "https://oauth2.googleapis.com/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            },
            timeout=timeout,
        )
    except httpx.HTTPError as exc:
        logger.warning("GCP token read failed: %s", type(exc).__name__)
        raise _Stop("Google Cloud could not be reached") from None
    if resp.status_code != 200:
        raise _Stop(
            "Google Cloud refused the token read "
            f"({resp.status_code}): the saved service account key may be wrong"
        )
    try:
        access = resp.json().get("access_token")
    except ValueError:
        raise _Stop("Google Cloud's answer to the token read wasn't readable") from None
    if not access:
        raise _Stop("Google Cloud's answer to the token read wasn't readable")
    return str(access)


class _Client:
    def __init__(self, token: str, timeout: float = _CALL_S):
        self._http = httpx.Client(
            timeout=timeout, headers={"Authorization": f"Bearer {token}"}
        )

    def close(self) -> None:
        self._http.close()

    def get(self, read: str, url: str, params: Optional[dict] = None) -> Any:
        """The JSON body of a 200. Raises ``_Stop``; never logs the URL."""
        try:
            resp = self._http.get(url, params=params)
        except httpx.HTTPError as exc:
            logger.warning("GCP %s read failed: %s", read, type(exc).__name__)
            raise _Stop("Google Cloud could not be reached") from None
        if resp.status_code == 429:
            raise _Stop(f"Google Cloud throttled the {read} (429)")
        if resp.status_code != 200:
            raise _Stop(_refused(read, resp.status_code))
        try:
            body = resp.json()
        except ValueError:
            raise _Stop(
                f"Google Cloud's answer to the {read} wasn't readable"
            ) from None
        if not isinstance(body, dict):
            raise _Stop(f"Google Cloud's answer to the {read} wasn't readable")
        return body

    def post(self, read: str, url: str, body: dict) -> Any:
        """The JSON body of a 200, for the Policy Intelligence query."""
        try:
            resp = self._http.post(url, json=body)
        except httpx.HTTPError as exc:
            logger.warning("GCP %s read failed: %s", read, type(exc).__name__)
            raise _Stop("Google Cloud could not be reached") from None
        if resp.status_code == 429:
            raise _Stop(f"Google Cloud throttled the {read} (429)")
        if resp.status_code != 200:
            raise _Stop(_refused(read, resp.status_code))
        try:
            parsed = resp.json()
        except ValueError:
            raise _Stop(
                f"Google Cloud's answer to the {read} wasn't readable"
            ) from None
        if not isinstance(parsed, dict):
            raise _Stop(f"Google Cloud's answer to the {read} wasn't readable")
        return parsed


def _refused(read: str, status: int) -> str:
    """A 403 or 404 on the last-use read may be a disabled API; any other
    status is only stated."""
    if read == "key last-use read" and status in (403, 404):
        return (
            f"Google Cloud refused the {read} ({status}): the Policy Intelligence "
            "API may be disabled"
        )
    if status in (401, 403):
        return (
            f"Google Cloud refused the {read} ({status}): the saved service "
            "account key's account may lack access"
        )
    return f"Google Cloud answered the {read} with HTTP {status}"


def _pages(
    client: _Client,
    read: str,
    url: str,
    field: str,
    params: dict,
    deadline: float,
    stop=None,
):
    """Each item of a paged read, following ``nextPageToken``."""
    query: Optional[dict] = dict(params)
    while url:
        if stop and stop():
            raise _Stop(SWITCHED_OFF)
        if time.monotonic() > deadline:
            raise _Stop("the read ran past its 60-minute budget")
        body = client.get(read, url, query)
        if not isinstance(body.get(field), list):
            raise _Stop(f"Google Cloud's answer to the {read} wasn't readable")
        yield from body[field]
        token = body.get("nextPageToken")
        if not token:
            return
        query = {**params, "pageToken": token}


def _last_use(
    client: _Client, project: str, deadline: float, stop=None
) -> dict[str, Any]:
    """Each key's last authenticated time from Policy Intelligence, by key ID:
    an activity names its key by full resource name (``//iam.googleapis.com/...``),
    so only the trailing key ID is matched."""
    found: dict[str, Any] = {}
    url = (
        f"{PI}/projects/{project}/locations/global/"
        "activityTypes/serviceAccountKeyLastAuthentication/activities:query"
    )
    query: dict = {"pageSize": 1000}
    while True:
        if stop and stop():
            raise _Stop(SWITCHED_OFF)
        if time.monotonic() > deadline:
            raise _Stop("the read ran past its 60-minute budget")
        body = client.post("key last-use read", url, query)
        for activity in body.get("activities") or []:
            names, stamps = set(), []
            _walk(activity, names, stamps)
            # One key per activity; its time may sit beside or under the name.
            if len(names) == 1 and stamps:
                name, stamp = _key_id(names.pop()), max(stamps)
                if name not in found or stamp > found[name]:
                    found[name] = stamp
        token = body.get("nextPageToken")
        if not token:
            return found
        query = {"pageSize": 1000, "pageToken": token}


def _key_id(name: str) -> str:
    return name.rstrip("/").rsplit("/", 1)[-1]


def _walk(node: Any, names: set, stamps: list) -> None:
    """Every ``/keys/`` resource name and ``lastAuthenticatedTime`` under ``node``."""
    if isinstance(node, dict):
        for field, value in node.items():
            if isinstance(value, str):
                if "/keys/" in value:
                    names.add(value)
                elif field == "lastAuthenticatedTime" and (at := parse(value)):
                    stamps.append(at)
            else:
                _walk(value, names, stamps)
    elif isinstance(node, list):
        for value in node:
            _walk(value, names, stamps)


def read_apps(
    days: int,
    rotation_days: int,
    warn_days: int,
    timeout: float = _CALL_S,
    stop=None,
    keys_for: frozenset[str] = frozenset(),
) -> Apps | NotRead:
    """User-managed service account keys older than ``rotation_days``,
    expiring within ``warn_days``, or unused within ``days`` (last use from
    Policy Intelligence, else the key's creation). Never a partial count: a
    stop is "read N". With a measured condition in ``keys_for``, the Entity
    Key (``user:<email>``) of each service account with a key meeting it, once."""
    try:
        key = _key_config()
    except _Stop as stop_:
        return NotRead(stop_.reason)
    if not key:
        return _needs_key()
    client = None
    read = 0
    try:
        token = _token(key, timeout)
        client = _Client(token, timeout)
        deadline = time.monotonic() + BUDGET_S
        project = str(key["project_id"])
        now = cutoff(0)
        past, rotated, warn = cutoff(days), cutoff(rotation_days), cutoff(-warn_days)
        unread = dict(_NOT_RECORDED)
        # Every account's user-managed keys, held only for this pass; the
        # account's email only while a Finding switch is on.
        names: list[tuple] = []
        wanted = keys_for & {"old_credential", "expiring", "unused"}
        for account in _pages(
            client,
            "service accounts read",
            f"{IAM}/projects/{project}/serviceAccounts",
            "accounts",
            {"pageSize": str(PAGE)},
            deadline,
            stop,
        ):
            if not isinstance(account, dict) or not account.get("name"):
                continue
            for item in _pages(
                client,
                "service account keys read",
                f"{IAM}/{account['name']}/keys",
                "keys",
                {"keyTypes": "USER_MANAGED", "pageSize": str(PAGE)},
                deadline,
                stop,
            ):
                if isinstance(item, dict) and item.get("name"):
                    names.append(
                        (
                            str(item["name"]),
                            parse(item.get("validAfterTime")),
                            parse(item.get("validBeforeTime")),
                            str(account.get("email") or "") if wanted else "",
                        )
                    )
        read = counted = len(names)
        try:
            last = _last_use(client, project, deadline, stop)
        except _Stop as stop_:
            last = None
            unread["unused"] = stop_.reason
        counts = {"old_credential": 0, "expiring": 0, "unused": 0}
        # One email per service account per condition, however many keys meet it.
        emails: dict[str, set[str]] = {c: set() for c in wanted}

        def meets(condition: str, email: str) -> None:
            counts[condition] += 1
            if condition in emails and email:
                emails[condition].add(email)

        for name, made, ends, email in names:
            if ends is not None and ends < now:
                continue  # already expired: neither old nor expiring
            if made is not None and made < rotated:
                meets("old_credential", email)
            if ends is not None and ends < warn:
                meets("expiring", email)
            if last is not None:
                seen = last.get(_key_id(name)) or made
                if seen is not None and seen < past:
                    meets("unused", email)
        for condition in unread:
            counts.pop(condition, None)
            emails.pop(condition, None)
        keys = {
            c: [(k, e) for e in sorted(found) if (k := entity_key("user", e))]
            for c, found in emails.items()
        }
        return Apps(read, read, counted, {}, counts, unread, keys)
    except _Stop as stop_:
        return NotRead(f"{stop_.reason}; read {read}" if read else stop_.reason)
    except Exception as exc:  # noqa: BLE001 - never a message: it can carry a URL
        logger.error("GCP application identities read failed: %s", type(exc).__name__)
        return NotRead("Google Cloud could not be read")
    finally:
        if client:
            client.close()
