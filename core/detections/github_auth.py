"""The credential Vigil sends GitHub: the saved token, or a GitHub App's (#6601).

One choice on the GitHub card (Settings → Integrations → GitHub) for every
caller: rollout and cloud-fix pull requests (``github_rest``), private
skill-source clones, and the GitHub MCP server's launch env. :func:`token`
returns the saved token in ``pat`` mode (unset is ``pat``), or in ``app`` mode a
short-lived installation token minted from the App ID, installation ID and
private key. App mode never falls back to a saved token, and the minted token is
for api.github.com only: ``deploy_host_refused`` refuses a GitHub Enterprise
target in App mode.

Nothing here retries. A caller that gets a 401 (``github_rest.ok``) drops the
cached token with :func:`invalidate`; the request is not replayed.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import httpx

API = "https://api.github.com"
APP, PAT = "app", "pat"
# The token is minted again this long before GitHub says it expires.
REFRESH_EARLY = 300.0
TIMEOUT = 20.0

APP_FIELDS = ("app_id", "installation_id", "app_private_key")
ENTERPRISE_REFUSED = (
    "GitHub App authentication works on github.com only: use a personal "
    "access token for GitHub Enterprise Server (Settings → Integrations → GitHub)"
)


class GitHubAuthError(RuntimeError):
    """The credential could not be had; the message names what to fix, never a secret."""


_lock = threading.Lock()
# config fingerprint -> (token, expires at epoch seconds)
_cached: Dict[str, Tuple[str, float]] = {}


def fields(integration_id: str = "github") -> Dict[str, Any]:
    """The GitHub card's saved fields (or an instance's, #5353), as ``resolve``
    reads them, but whether or not the card is switched on: rollout and clones
    worked with the token of a card left off, and the mode must not change that."""
    from core.config import load_integrations_config
    from core.integrations.github.descriptor import GITHUB
    from core.integrations.integration_bridge_service import instance_keys
    from core.integrations.integration_secrets import env_var_for
    from core.secrets import get_secret

    stored = load_integrations_config()["integrations"].get(integration_id) or {}
    names = instance_keys(integration_id) if integration_id != GITHUB.id else {}
    out: Dict[str, Any] = {}
    for f in GITHUB.fields:
        env = names.get(f.name) or env_var_for(GITHUB.id, f.name)
        out[f.name] = (
            get_secret(env) if f.secret else stored.get(f.name) or get_secret(env)
        )
    return out


def mode(saved: Optional[Mapping[str, Any]] = None) -> str:
    """``app`` or ``pat``; anything else, and unset, is ``pat``."""
    saved = fields() if saved is None else saved
    return APP if str(saved.get("auth_mode") or "").strip().lower() == APP else PAT


def app_mode() -> bool:
    """Whether App mode is chosen. Unreadable settings count as App mode: the
    caller is a guard that keeps an App's token off other hosts."""
    try:
        return mode() == APP
    except Exception:  # noqa: BLE001
        return True


def missing_app_fields(saved: Mapping[str, Any]) -> List[str]:
    return [f for f in APP_FIELDS if not str(saved.get(f) or "").strip()]


def configured(integration_id: str = "github") -> bool:
    """Whether the card holds a complete credential for its mode."""
    saved = fields(integration_id)
    if mode(saved) == APP:
        return not missing_app_fields(saved)
    return bool(str(saved.get("token") or "").strip())


def _fingerprint(saved: Mapping[str, Any]) -> str:
    parts = (str(saved.get(f) or "") for f in APP_FIELDS)
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def _pem(key: str) -> str:
    key = key.strip()
    # An env var or a one-line paste carries the line breaks as a literal "\n".
    return key.replace("\\n", "\n") if "\\n" in key and "\n" not in key else key


def _mint(saved: Mapping[str, Any]) -> Tuple[str, float]:
    import jwt

    now = int(time.time())
    try:
        assertion = jwt.encode(
            {"iat": now - 60, "exp": now + 540, "iss": str(saved["app_id"]).strip()},
            _pem(str(saved["app_private_key"])),
            algorithm="RS256",
        )
    except Exception as exc:  # noqa: BLE001 - jwt's text may quote the key
        raise GitHubAuthError(
            "GitHub App: the private key is not a valid RSA private key in PEM form "
            f"({type(exc).__name__})"
        ) from None
    try:
        resp = httpx.post(
            f"{API}/app/installations/{str(saved['installation_id']).strip()}/access_tokens",
            headers={
                "Authorization": f"Bearer {assertion}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            timeout=TIMEOUT,
        )
    except httpx.HTTPError as exc:
        raise GitHubAuthError(
            f"GitHub App: could not reach api.github.com ({type(exc).__name__})"
        ) from None
    if resp.is_error:
        try:
            why = str(resp.json().get("message") or "")[:200]
        except ValueError:
            why = ""
        hint = {
            401: "check the App ID and that the private key belongs to that App",
            404: "check the Installation ID and that the App is installed",
        }.get(resp.status_code, "check the App's permissions and installation")
        raise GitHubAuthError(
            f"GitHub App: minting an installation token failed: {resp.status_code} "
            f"{why} ({hint})"
        )
    body = resp.json()
    expires = datetime.fromisoformat(body["expires_at"]).timestamp()
    return body["token"], expires


def _shared_file(write: bool = False) -> Path:
    from core.config import vigil_path

    return vigil_path("github_app_token.json", write=write)


def _shared(key: str) -> Optional[Tuple[str, float]]:
    """The token another process of this host minted for the same App, if any.

    Every process sharing the MCP runner must send it the same env, or each PUT
    restarts the server the others use (see ``MCPClient._runner_env``)."""
    try:
        saved = json.loads(_shared_file().read_text())
        return (
            (saved["token"], float(saved["expires"])) if saved["key"] == key else None
        )
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _share(key: str, value: str, expires: float) -> None:
    path = _shared_file(write=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as out:
            json.dump({"key": key, "token": value, "expires": expires}, out)
        os.replace(tmp, path)
    except OSError:
        pass  # this process still has it; the others mint their own


def token(integration_id: str = "github") -> str:
    """The credential for GitHub: the saved token ('' when none), or an installation token.

    App mode raises :class:`GitHubAuthError` naming the missing field or the
    reason GitHub refused; it never returns a saved token.
    """
    saved = fields(integration_id)
    if mode(saved) == PAT:
        return str(saved.get("token") or "").strip()
    if missing := missing_app_fields(saved):
        raise GitHubAuthError(
            f"GitHub App: set {', '.join(missing)} on the {integration_id} integration"
        )
    key = _fingerprint(saved)
    with _lock:  # one mint at a time per process; the rest take its result
        value, expires = _cached.get(key) or _shared(key) or ("", 0.0)
        if value and expires - REFRESH_EARLY > time.time():
            _cached[key] = value, expires
            return value
        value, expires = _mint(saved)
        _cached[key] = value, expires
        _share(key, value, expires)
        return value


def invalidate() -> None:
    """Drop the cached installation token (a caller saw a 401); the next call mints."""
    with _lock:
        _cached.clear()
        _shared_file().unlink(missing_ok=True)


def require() -> str:
    """:func:`token`, or an error saying none is set."""
    value = token()
    if not value:
        raise GitHubAuthError("no GitHub token: set the github integration's token")
    return value
