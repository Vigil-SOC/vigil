"""Authenticated passthrough to Bifrost's config API.

Bifrost's own config store is the source of truth for providers, keys, model
allow-lists, pricing and governance. This router is the console's only door to
it. Bifrost's management API requires its own password as well; this
router presents that credential. The gate for the console still lives here.

Four things it does beyond forwarding. The first two are because Bifrost's key
API cannot be driven honestly without them (see ``core.llm.bifrost.admin`` for
how those were learned); the others are because the rest of Vigil does not read
Bifrost, and because Bifrost trusts what it is sent:

* **Secrets stay ours.** A key's plaintext is mirrored into the secrets store
  under ``llm_key_<key_id>`` on write and dropped on delete, so credential
  rotation and backup keep working against ``~/.vigil/secrets.enc`` rather than
  a container volume.
* **Masked values are never round-tripped.** Reads come back masked
  (``sk-a****key``) and Bifrost accepts a write that echoes the mask, storing
  the mask as the credential — every call then 401s with nothing to say why. A
  write that carries no new secret has the stored one substituted in.
* **A provider's base URL is validated here, not in the browser.** A write that
  carries ``network_config.base_url`` is shape-checked, normalized, and merged
  into the stored provider document (see ``_with_base_url``). Bifrost's provider
  document is the one home of that value.
* **A custom provider is validated here too.** A provider created with
  ``custom_provider_config`` (a named host speaking the OpenAI wire format) must
  carry a base URL and a name that cannot shadow a built-in; see
  ``_check_custom_provider``.
* **A key write mirrors a provider row.** Vigil indexes providers by
  ``llm_provider_configs``, so a key that exists only in Bifrost is unreachable
  to the model picker, to assignments, and to dispatch — see
  ``core.llm.bifrost.mirror``. A provider create or delete does the same: a
  key-less custom provider has no key write to trigger it.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Annotated, Any, Dict, Literal, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from core.auth.permissions import deny_unless
from core.config import get_settings
from core.llm import statements
from core.llm.bifrost import mirror, path_health
from core.llm.bifrost.admin import _PROVIDER_WRITE_FIELDS
from core.llm.bifrost.auth import management_auth
from core.llm.bifrost.refs import ollama_ref as _ollama_ref
from core.llm.bifrost.refs import scope_ref as _scope_ref
from core.llm.bifrost.refs import secret_ref as _secret_ref
from core.llm.providers.base_url import (
    normalize_openai_compat_base_url,
    validate_base_url_shape,
)
from core.llm.providers.registry import VALID_PROVIDER_TYPES
from core.llm.residency import ProviderResidency
from core.routing import Auth, RouterMeta
from core.secrets import delete_secret, get_secret, set_secret
from core.storage.config_service import get_config_service, redacted_config_copy
from core.storage.models import User
from services.api.middleware.auth import get_current_active_user

logger = logging.getLogger(__name__)
router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/api/bifrost",
    tags=["bifrost-config"],
    auth=Auth.REQUIRED,
)

_TIMEOUT = 10.0
_MAX_BODY_BYTES = 256 * 1024

# What the console is allowed to reach. Anchored full-match, so nothing outside
# these five resource families is proxied — notably not ``/api/config`` (gateway
# internals), ``/api/plugins``, or ``/api/logs`` (which has its own read-side
# client in ``core.llm.bifrost.costs``).
_ALLOWED_PATHS = re.compile(
    r"""^(
        providers(/[^/]+(/keys(/[^/]+)?)?)?
      | keys
      | models(/(base|details|parameters))?
      | governance/(virtual-keys|budgets|rate-limits)(/[^/]+)?
    )$""",
    re.VERBOSE,
)

_METHODS = ("GET", "POST", "PUT", "DELETE")
_WRITE_METHODS = frozenset({"POST", "PUT", "DELETE"})

# ``providers/{name}/keys`` and ``providers/{name}/keys/{key_id}`` — the only
# paths carrying a credential, and so the only ones needing secret handling.
_KEYS_PATH = re.compile(r"^providers/(?P<provider>[^/]+)/keys(?:/(?P<key_id>[^/]+))?$")
_PROVIDER_PATH = re.compile(r"^providers/(?P<provider>[^/]+)$")


def _stored_scope(key_id: Optional[str]) -> Dict[str, str]:
    if not key_id:
        return {}
    raw = get_secret(_scope_ref(key_id))
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        logger.warning("Bifrost proxy: stored vertex scope for %s is not JSON", key_id)
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _is_masked(value: Any) -> bool:
    """True when ``value`` is a read-back rather than a new secret.

    Bifrost masks on read as ``sk-a****key`` and wraps it as
    ``{"value": ..., "env_var": ..., "from_env": ...}``. Either shape means the
    caller is echoing what it was shown, not setting a credential.
    """
    if isinstance(value, dict):
        return True
    return isinstance(value, str) and "*" in value


# Body fields that carry a credential; never copied onto the audit trail.
_SECRET_BODY_FIELDS = frozenset(
    {
        "value",
        "auth_credentials",
        "api_key",
        "access_key",
        "secret_key",
        "session_token",
        "password",
        "token",
    }
)
_AUDIT_ACTIONS = {"POST": "create", "PUT": "update", "DELETE": "delete"}


def _without_secrets(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: _without_secrets(v)
            for k, v in value.items()
            if str(k).lower() not in _SECRET_BODY_FIELDS
        }
    if isinstance(value, list):
        return [_without_secrets(v) for v in value]
    return value


def _audit_gateway_write(
    user: User, method: str, path: str, body: Optional[Dict[str, Any]]
) -> None:
    """Record an accepted gateway write: who, what path, and what was sent.

    The gateway's store is outside Vigil's transaction and has already taken
    the write, so a refused entry cannot undo it; it is logged loudly instead.
    """
    sent = redacted_config_copy("bifrost", path, _without_secrets(body or {}))
    try:
        get_config_service(user_id=str(user.user_id)).record_audit(
            config_type="bifrost",
            config_key=path,
            action=_AUDIT_ACTIONS[method],
            old_value={"path": path} if method == "DELETE" else None,
            new_value=None if method == "DELETE" else sent,
        )
    except Exception:  # noqa: BLE001
        logger.exception(
            "Bifrost proxy: %s %s by %s was not recorded on the audit trail",
            method,
            path,
            user.user_id,
        )


def _require_settings_admin(current_user: User) -> None:
    deny_unless(current_user.user_id, "platform.write")


def _resolve_vertex_scope(vertex: Dict[str, Any], key_id: Optional[str]) -> None:
    """Fill in ``project_id``/``region`` the write left out, in place.

    The console omits a field it isn't changing rather than echoing the mask it
    was shown, so an edit that only touches the weight arrives with no scope at
    all. Bifrost would take that literally and blank it, pointing the key at no
    project. A key configured outside Vigil has no stored copy to fall back on,
    and the gateway will not reveal one — so that case asks rather than guesses.
    """
    stored = _stored_scope(key_id)
    missing = []
    for field in ("project_id", "region"):
        supplied = vertex.get(field)
        if supplied and not _is_masked(supplied):
            continue
        if stored.get(field):
            vertex[field] = stored[field]
        else:
            missing.append(field)
    if missing:
        raise HTTPException(
            status_code=400,
            detail=(
                "This Vertex key needs its "
                + " and ".join(f.replace("_", " ") for f in missing)
                + ". Bifrost masks both on read and will not reveal them, so a "
                "key first configured outside Vigil has to have them retyped once."
            ),
        )


def _resolve_ollama_url(ollama: Dict[str, Any], key_id: Optional[str]) -> bool:
    """Fill in the endpoint an Ollama write left out, in place.

    ``env.OLLAMA_URL`` and friends pass straight through — a reference is not a
    mask, and the seeded key is only editable at all because Bifrost returns
    ``env_var`` unmasked. Anything else masked or absent falls back to our own
    copy, and a key first configured outside Vigil has none, so that case asks
    rather than pointing the gateway at nothing.

    Returns True when the write points the key at a server other than the one
    stored for it.
    """
    supplied = ollama.get("url")
    if supplied and not _is_masked(supplied):
        stored = get_secret(_ollama_ref(key_id)) if key_id else None
        if isinstance(supplied, str) and not supplied.startswith("env."):
            # Rejected, never repaired: a URL the gateway can't dial fails
            # every request later with an error that doesn't point here.
            try:
                validate_base_url_shape(
                    supplied, subject=f'The Ollama server URL "{supplied}"'
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        return supplied != stored
    stored = get_secret(_ollama_ref(key_id)) if key_id else None
    if not stored:
        raise HTTPException(
            status_code=400,
            detail=(
                "This Ollama key needs its server URL. Bifrost masks it on read "
                "and will not reveal it, so a key first configured outside Vigil "
                "has to have it retyped once."
            ),
        )
    ollama["url"] = stored
    return False


def _resolve_optional_token(
    body: Dict[str, Any], key_id: Optional[str], moved: bool
) -> None:
    """Carry a bearer token through a write that didn't retype it, in place.

    Ollama's own server takes no credential, but the gateway does send
    ``value`` as ``Authorization: Bearer`` when one is set — which is what
    reaches an Ollama put behind an authenticating proxy. So the token is
    optional here, unlike every provider handled by ``_resolve_key_value``:
    absent with nothing stored means "no auth", not "you forgot the key".

    The console states the mode, so the two empty cases are not the same and
    are told apart by whether the field is there at all. An *omitted* value is
    "keep what is stored", so a weight edit does not silently strip the token
    off a key that needs one. An *empty* value is the operator choosing the
    unauthenticated mode, and has to survive — substituting the stored token
    there would make the switch back impossible. ``moved`` is a write that
    points the key at another server: a stored token is not carried there.
    """
    supplied = body.get("value")
    if supplied and not _is_masked(supplied):
        return
    if "value" in body and not supplied:
        return
    stored = get_secret(_secret_ref(key_id)) if key_id else None
    if stored and moved:
        # A stored token goes only to the server it was entered for.
        raise HTTPException(
            status_code=400,
            detail=(
                "This Ollama key's server URL changed, and its stored bearer token "
                "would be sent to the new server. Enter the token again, or leave "
                "it empty for no authentication."
            ),
        )
    if "value" not in body:
        if stored:
            body["value"] = stored
        return
    # A mask is the console echoing what it was shown, which it does not do for
    # this field — but a third-party client might, and storing the mask as a
    # token would send the gateway off with a credential of asterisks.
    if stored:
        body["value"] = stored
    else:
        body.pop("value", None)


def _vertex_is_service_account(
    body: Dict[str, Any], vertex: Dict[str, Any], key_id: Optional[str]
) -> bool:
    """Which credential a vertex write carries: the JSON, or an API key.

    A retyped ``auth_credentials`` is a service account and a retyped ``value``
    is an API key. An edit that retypes neither (a weight or scope change) falls back
    to the stored copy: a service account is a JSON object, an express-mode key
    never is.
    """
    sa = vertex.get("auth_credentials")
    if sa and not _is_masked(sa):
        return True
    value = body.get("value")
    if value and not _is_masked(value):
        return False
    stored = get_secret(_secret_ref(key_id)) if key_id else None
    if not stored:
        raise HTTPException(
            status_code=400,
            detail=(
                "No stored credential for this Vertex key — provide the API key "
                "or paste the service-account JSON. Bifrost has no "
                "credential-only update, so every key write needs one."
            ),
        )
    try:
        return isinstance(json.loads(stored), dict)
    except ValueError:
        return False


def _resolve_vertex_service_account(
    body: Dict[str, Any], vertex: Dict[str, Any], key_id: Optional[str]
) -> None:
    sa = vertex.get("auth_credentials")
    if _is_masked(sa) or not sa:
        stored = get_secret(_secret_ref(key_id)) if key_id else None
        if not stored:
            raise HTTPException(
                status_code=400,
                detail=(
                    "No stored service-account credential for this Vertex key — "
                    "paste the service-account JSON. Bifrost has no "
                    "credential-only update, so every key write needs one."
                ),
            )
        vertex["auth_credentials"] = stored
    # `value` is deliberately NOT set from the service account. Bifrost
    # picks a vertex key's auth mode by whether `value` is populated, so
    # mirroring the JSON there made it authenticate as an API key and the
    # request came back "API keys are not supported by this API. Expected
    # OAuth2 access token" — a 401 that says nothing about the real cause.
    # A service-account key carries its credential in `auth_credentials`
    # alone; the secrets-store copy is keyed off that field instead.
    body.pop("value", None)


# Static AWS key material inside ``bedrock_key_config``. Vigil never sends
# these; a write that does is not a workload key.
_BEDROCK_STATIC_FIELDS = frozenset({"access_key", "secret_key", "session_token"})


def _is_bedrock_workload(body: Dict[str, Any]) -> bool:
    """A Bedrock key signed by the gateway's own AWS identity (IRSA, Pod Identity).

    Marked by a ``bedrock_key_config`` block beside an explicit empty ``value``
    and no static key material: Bifrost then falls to the AWS default
    credential chain. An *omitted* value is an API-key edit, not this.
    """
    bedrock = body.get("bedrock_key_config")
    return (
        isinstance(bedrock, dict)
        and "value" in body
        and body["value"] == ""
        and not any(bedrock.get(f) for f in _BEDROCK_STATIC_FIELDS)
    )


def _resolve_key_value(
    body: Dict[str, Any], key_id: Optional[str], provider: Optional[str] = None
) -> None:
    """Put a usable credential on ``body``, in place.

    A write that echoes the mask, or omits ``value`` entirely, is the console
    editing a key's weight or allow-list without retyping the secret. Bifrost
    has no models-only update, so the stored plaintext is substituted.

    Two providers break the plain ``value`` shape:

    * **Vertex** authenticates one of two ways, and both are scoped by
      ``project_id``/``region`` under ``vertex_key_config`` — Bifrost skips a
      vertex key without them. A *service account* carries its JSON in
      ``vertex_key_config.auth_credentials``; an *API key* (express mode)
      carries a bare ``value``. The credential, not the block, marks the mode;
      an edit that retypes neither falls back to what the stored copy is.
    * **Ollama** carries its endpoint under ``ollama_key_config`` and a bearer
      token, when the endpoint wants one, under ``value``. Both read back
      masked, so both are substituted from our own copies.
    * **Bedrock** has a workload mode (``_is_bedrock_workload``) that holds no
      credential at all, and an API-key mode whose stored key is reused only
      for the region it was entered for.
    * **Azure** carries its endpoint under ``azure_key_config``; a stored key
      is reused only for the endpoint it was entered for.

    ``provider`` comes from the request path. Keying Ollama on its block
    instead sent an edit that did not retype the URL -- which omits the block
    -- down the API-key path, where it was refused for want of a credential
    Ollama does not have.
    """
    ollama = body.get("ollama_key_config")
    if provider == "ollama" or (provider is None and isinstance(ollama, dict)):
        # Bifrost takes an absent block literally and blanks the endpoint.
        if not isinstance(ollama, dict):
            ollama = {}
            body["ollama_key_config"] = ollama
        moved = _resolve_ollama_url(ollama, key_id)
        _resolve_optional_token(body, key_id, moved)
        return

    vertex = body.get("vertex_key_config")
    if isinstance(vertex, dict):
        _resolve_vertex_scope(vertex, key_id)
        if _vertex_is_service_account(body, vertex, key_id):
            _resolve_vertex_service_account(body, vertex, key_id)
            return
        # API-key (express) mode falls through to the plain-value path below,
        # keeping its scope.

    if provider == "bedrock" and _is_bedrock_workload(body):
        # The gateway's own AWS identity signs these calls: there is no secret
        # to substitute, and none may be carried in.
        if not (body["bedrock_key_config"].get("region") or "").strip():
            raise HTTPException(
                status_code=400, detail="A workload IAM role key needs its region."
            )
        return

    if not _is_masked(body.get("value")) and body.get("value"):
        return
    moved = False
    if provider == "azure":
        # The stored key goes only to the endpoint it was typed for. Bifrost
        # refuses an Azure key without one, so a missing block counts as moved.
        azure = body.get("azure_key_config")
        endpoint = azure.get("endpoint") if isinstance(azure, dict) else None
        moved = _azure_endpoint(endpoint) != _azure_endpoint(
            _stored_scope(key_id).get("endpoint")
        )
    elif isinstance(body.get("azure_key_config"), dict):
        moved = True
    if provider == "bedrock":
        # The stored key goes only to the region it was typed for. A block
        # dropped from the write counts too: Bifrost would use its default.
        bedrock = body.get("bedrock_key_config")
        bedrock = bedrock if isinstance(bedrock, dict) else {}
        moved = moved or bool(
            _BEDROCK_STATIC_FIELDS & bedrock.keys()
            or (bedrock.get("region") or None) != _stored_scope(key_id).get("region")
        )
    elif isinstance(body.get("bedrock_key_config"), dict):
        moved = True
    if moved:
        # These blocks say where the key is sent; a stored key is not carried
        # to a destination it was not entered for.
        raise HTTPException(
            status_code=400,
            detail="This write sets where the key is sent — enter the key again.",
        )
    stored = get_secret(_secret_ref(key_id)) if key_id else None
    if not stored:
        raise HTTPException(
            status_code=400,
            detail=(
                "No stored credential for this key — provide the API key. "
                "Bifrost has no models-only update, so every key write needs one."
            ),
        )
    body["value"] = stored


def _sets_base_url(body: Any) -> bool:
    network = body.get("network_config") if isinstance(body, dict) else None
    return isinstance(network, dict) and "base_url" in network


def _merge_base_url(doc: Dict[str, Any], body: Dict[str, Any]) -> Dict[str, Any]:
    """The provider write that sets (or clears) ``network_config.base_url``.

    ``doc`` is the stored provider document, ``{}`` for a create. Bifrost's PUT
    replaces the whole document, so what the request did not mention is carried
    over from ``doc``: every other ``network_config`` field, and every writable
    provider field, but never ``keys``.

    A host an operator typed into this admin-only setting is a destination they
    chose, so ``allow_private_network`` is set with it — a LAN or loopback
    gateway is refused by Bifrost otherwise — and dropped again when the host is
    cleared. There is no private-range classifier here on purpose.
    """
    requested = dict(body["network_config"])
    raw = requested.pop("base_url")
    if raw is not None and not isinstance(raw, str):
        raise HTTPException(status_code=400, detail="base_url: must be a string")
    try:
        validate_base_url_shape(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    url = normalize_openai_compat_base_url(raw) if raw else ""

    network = {**(doc.get("network_config") or {}), **requested}
    had_host = bool(network.get("base_url"))
    if url:
        network["base_url"] = url
        network["allow_private_network"] = True
    else:
        network.pop("base_url", None)
        if had_host:
            network.pop("allow_private_network", None)
    merged = {k: v for k, v in doc.items() if k in _PROVIDER_WRITE_FIELDS}
    merged.update({k: v for k, v in body.items() if k != "keys"})
    merged["network_config"] = network
    if merged.get("custom_provider_config") and not network.get("base_url"):
        raise HTTPException(
            status_code=400, detail="A custom provider needs a base URL."
        )
    return merged


# Bifrost refuses a custom provider named like one of its own ("Custom provider
# cannot be same as a standard provider") but owns that list; this is the subset
# Vigil keys on, so a custom provider can never take over one of those rows.
_RESERVED_PROVIDER_NAMES = VALID_PROVIDER_TYPES | {
    "azure",
    "bedrock",
    "bifrost",
    "cerebras",
    "cohere",
    "gemini",
    "groq",
    "huggingface",
    "mistral",
    "nebius",
    "parasail",
    "perplexity",
    "replicate",
    "sgl",
    "together_ai",
    "vllm",
    "xai",
}
_CUSTOM_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


def _check_custom_provider(method: str, body: Dict[str, Any]) -> None:
    """Refuse a malformed custom-provider write before Bifrost sees it.

    Only a create may declare ``custom_provider_config``: turning an existing
    (possibly built-in) provider into a custom one is not something the console
    does, and ``_merge_base_url`` carries the stored block through every edit.
    """
    if "custom_provider_config" not in body:
        return
    custom = body["custom_provider_config"]
    if method != "POST":
        raise HTTPException(
            status_code=400,
            detail="custom_provider_config can only be set when the provider is created",
        )
    name = body.get("provider")
    if not isinstance(name, str) or not _CUSTOM_NAME.match(name):
        raise HTTPException(
            status_code=400,
            detail="A custom provider's name is lowercase letters, digits and dashes (40 at most).",
        )
    if name in _RESERVED_PROVIDER_NAMES:
        raise HTTPException(
            status_code=400, detail=f"{name} is a built-in provider; pick another name."
        )
    if not isinstance(custom, dict) or custom.get("base_provider_type") != "openai":
        raise HTTPException(
            status_code=400,
            detail="Only OpenAI-compatible custom providers are supported.",
        )
    network = body.get("network_config")
    if not isinstance(network, dict) or not network.get("base_url"):
        raise HTTPException(
            status_code=400, detail="A custom provider needs a base URL."
        )


def _carries_secret(key: Any) -> bool:
    """True when a read-back key holds a credential (a masked value or an env ref)."""
    if not isinstance(key, dict):
        return False
    value = key.get("value")
    if isinstance(value, dict):
        value = value.get("value") or value.get("ref") or value.get("env_var")
    return bool(value) or any(
        isinstance(key.get(block), dict)
        for block in ("azure_key_config", "vertex_key_config", "bedrock_key_config")
    )


async def _with_base_url(
    method: str, provider: Optional[str], body: Dict[str, Any]
) -> Dict[str, Any]:
    """``body`` with its ``base_url`` validated and merged over the stored document.

    A stored key goes only to the host it was entered for, so a provider that
    holds one cannot be moved to another custom host: its keys are removed
    first and entered again for the new host. Back to the default host is
    always allowed: that is the provider's own.
    """
    doc: Dict[str, Any] = {}
    keys: list = []
    if method == "PUT" and provider:
        base = f"{get_settings().bifrost_url.rstrip('/')}/api/providers/{provider}"
        try:
            async with httpx.AsyncClient(
                timeout=_TIMEOUT, auth=management_auth()
            ) as client:
                current = await client.get(base)
                listed = await client.get(f"{base}/keys")
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Bifrost unreachable: {exc}")
        if current.status_code == 404:
            raise HTTPException(status_code=404, detail=f"No provider {provider}")
        if current.status_code >= 400 or listed.status_code >= 400:
            raise HTTPException(
                status_code=502, detail=f"Bifrost refused to read {provider}"
            )
        doc = current.json()
        keys = (listed.json() or {}).get("keys") or []
    doc = doc if isinstance(doc, dict) else {}
    merged = _merge_base_url(doc, body)
    old_host = ((doc.get("network_config") or {}).get("base_url") or "").rstrip("/")
    new_host = (merged["network_config"].get("base_url") or "").rstrip("/")
    if new_host and new_host != old_host and any(map(_carries_secret, keys)):
        raise HTTPException(
            status_code=409,
            detail=(
                f"{provider} has a stored key, and the gateway would send it to "
                "the new host. Remove its keys, save the base URL, then add the "
                "key for the new host."
            ),
        )
    return merged


# Declared before the catch-all below, which FastAPI would otherwise match
# first. Not a proxied path: this is Vigil's own verdict about Bifrost's keys,
# computed in core.llm.bifrost.mirror so the console, the setup gate and
# scripts/reset-setup.sh all read one implementation instead of restating it in
# three languages.
class KeyVerdict(BaseModel):
    """Whether one Bifrost key can route, and how the console should badge it."""

    provider: str
    routable: bool
    health: Literal[
        "healthy",
        "unverified",
        "unverifiable",
        "rejected",
        "disabled",
        "placeholder",
        "not_checked",
    ]
    description: Optional[str] = None


class Routability(BaseModel):
    """Declared rather than a bare dict so the generated client carries the
    shape: hand-maintaining it in TypeScript is the drift this route's own
    verdict exists to end."""

    providers: Dict[str, bool]
    keys: Dict[str, KeyVerdict]
    # Where each provider's calls go (core.llm.residency). The class only,
    # never the address.
    residency: Dict[str, ProviderResidency] = {}


@router.get("/routability", response_model=Routability)
async def routability(
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Dict[str, Any]:
    """Per-key and per-provider "can this actually route?".

    One call answers what used to take 1 + N proxy round trips — the setup gate
    listed providers, then every provider's keys, on its critical path.
    """
    _require_settings_admin(current_user)
    try:
        return path_health.routability_body(await path_health.read())
    except path_health.UNREACHABLE as exc:
        # ValueError: a gateway that answers 200 with something other than JSON
        # is still an upstream failure, not a bug in this handler.
        raise HTTPException(status_code=502, detail=f"Bifrost unreachable: {exc}")


@router.post("/routability/recheck/{key_id}", response_model=KeyVerdict)
async def recheck_key(
    key_id: str,
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Dict[str, Any]:
    """Run the express probe again for one key, ignoring the cached verdict.

    The express probe is cached on the key, so the following routability read
    rebuilds the shared snapshot without calling the model a second time.
    """
    _require_settings_admin(current_user)
    mirror.invalidate_express_probe(key_id)
    try:
        verdicts = await mirror.routability()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("Routability recheck failed: %s", exc)
        raise HTTPException(status_code=502, detail=f"Bifrost unreachable: {exc}")
    # The status line and GET /routability share path_health's snapshot.
    # Drop it or they keep the pre-probe copy for the rest of the window.
    path_health.reset()
    verdict = (verdicts.get("keys") or {}).get(key_id)
    if verdict is None:
        raise HTTPException(status_code=404, detail="No such key")
    return verdict


@router.api_route("/{path:path}", methods=list(_METHODS))
async def proxy(
    path: str,
    request: Request,
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Response:
    """Forward one allow-listed request to Bifrost and return its answer verbatim.

    Bifrost's status codes and error bodies pass through unchanged so the console
    can surface what the gateway actually said.
    """
    _require_settings_admin(current_user)

    path = path.strip("/")
    if not _ALLOWED_PATHS.match(path):
        raise HTTPException(
            status_code=404, detail=f"Not a proxied Bifrost path: {path}"
        )

    body: Optional[Dict[str, Any]] = None
    if request.method in ("POST", "PUT"):
        raw = await request.body()
        if len(raw) > _MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Request body too large")
        if raw:
            try:
                body = await request.json()
            except Exception:
                raise HTTPException(status_code=400, detail="Body must be JSON")
        if not isinstance(body, dict):
            body = {} if body is None else body

    keys_match = _KEYS_PATH.match(path)
    key_id = keys_match.group("key_id") if keys_match else None
    # Read before the stored plaintext is filled in for an edit that didn't retype it.
    typed_secret = _types_secret(body)
    if keys_match and isinstance(body, dict):
        _resolve_key_value(body, key_id, keys_match.group("provider"))

    provider_match = _PROVIDER_PATH.match(path)
    creates_provider = path == "providers" and request.method == "POST"
    deletes_provider = provider_match is not None and request.method == "DELETE"
    if isinstance(body, dict) and (
        creates_provider or (provider_match and request.method == "PUT")
    ):
        _check_custom_provider(request.method, body)
    if _sets_base_url(body) and (provider_match or creates_provider):
        name = provider_match.group("provider") if provider_match else None
        body = await _with_base_url(request.method, name, body)

    url = f"{get_settings().bifrost_url.rstrip('/')}/api/{path}"
    try:
        async with httpx.AsyncClient(
            timeout=_TIMEOUT, auth=management_auth()
        ) as client:
            upstream = await client.request(
                request.method,
                url,
                params=dict(request.query_params),
                json=body if body is not None else None,
            )
    except httpx.HTTPError as exc:
        logger.warning("Bifrost proxy %s %s failed: %s", request.method, url, exc)
        raise HTTPException(status_code=502, detail=f"Bifrost unreachable: {exc}")

    routability_changed = False
    if keys_match and request.method in _WRITE_METHODS and upstream.status_code < 400:
        provider = keys_match.group("provider")
        _persist_key_secret(
            request.method, key_id, body, upstream, provider, typed_secret
        )
        written = _written_key_id(key_id, upstream)
        if written:
            mirror.invalidate_express_probe(written)
        await mirror.sync_provider(provider)
        routability_changed = True
    elif upstream.status_code < 400 and (creates_provider or deletes_provider):
        # A key-less provider has no key write to trigger its row, and a
        # deleted one would otherwise stay in the picker.
        mirrored = (
            provider_match.group("provider")
            if provider_match
            else (body or {}).get("provider")
        )
        if isinstance(mirrored, str):
            await mirror.sync_provider(mirrored)
        routability_changed = True
    elif provider_match and request.method == "PUT" and upstream.status_code < 400:
        # A base-URL edit can change whether the keys on that host route.
        routability_changed = True
    if routability_changed:
        path_health.reset()
    if request.method in _WRITE_METHODS and upstream.status_code < 400:
        _audit_gateway_write(current_user, request.method, path, body)

    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        media_type=upstream.headers.get("content-type", "application/json"),
    )


def _persist_key_secret(
    method: str,
    key_id: Optional[str],
    body: Optional[Dict[str, Any]],
    upstream: httpx.Response,
    provider: Optional[str] = None,
    typed_secret: bool = False,
) -> None:
    """Mirror an accepted key write into the secrets store.

    A write whose request carried a newly typed secret also moves the type's
    credential generation on, so its Provider Statements need re-confirming.

    On create, the ref comes from the ``key_id`` Bifrost minted in its response.
    Best-effort: a secrets failure must not undo a write Bifrost has accepted,
    but it does need a log line, because the next edit-without-retyping will
    fail on the missing ref.
    """
    try:
        if method == "DELETE":
            if key_id:
                delete_secret(_secret_ref(key_id))
                delete_secret(_scope_ref(key_id))
                delete_secret(_ollama_ref(key_id))
            return
        # An ollama key carries no credential at all — its endpoint takes the
        # place of one, and is kept for the same reason the vertex scope is.
        ollama = (body or {}).get("ollama_key_config")
        if provider == "ollama" and isinstance(ollama, dict):
            ref_id = _written_key_id(key_id, upstream)
            url = ollama.get("url")
            if ref_id and url and not _is_masked(url):
                set_secret(_ollama_ref(ref_id), url)
            # The bearer token, when the deployment has one, is a real secret
            # and is kept like any other. Its absence is normal here, and an
            # explicit empty one is unauthenticated — drop the copy so a
            # later edit does not resurrect a token the operator turned off.
            token = (body or {}).get("value")
            if ref_id and token and not _is_masked(token):
                set_secret(_secret_ref(ref_id), token)
            if typed_secret:
                statements.bump_type_now(provider)
            elif ref_id and "value" in (body or {}) and not token:
                delete_secret(_secret_ref(ref_id))
            return
        if provider == "bedrock" and _is_bedrock_workload(body or {}):
            # No credential is held for a workload key. Drop any left from an
            # API-key past so a later edit cannot bring it back.
            ref_id = _written_key_id(key_id, upstream)
            if ref_id:
                held = get_secret(_secret_ref(ref_id))
                # Region first: with it gone, a secret left by a failed delete
                # can never pass the same-region check.
                delete_secret(_scope_ref(ref_id))
                delete_secret(_secret_ref(ref_id))
                # A new AWS identity, or a credential cleared: re-confirm.
                if method == "POST" or held:
                    statements.bump_type_now(provider)
            return
        # A vertex service-account key sends no `value` at all (see
        # _resolve_key_value), so its credential is read off the vertex block;
        # an express-mode vertex key carries a plain `value`.
        vertex = (body or {}).get("vertex_key_config")
        value = (body or {}).get("value")
        if not value and isinstance(vertex, dict):
            value = vertex.get("auth_credentials")
        if not value or _is_masked(value):
            return
        ref_id = _written_key_id(key_id, upstream)
        if not ref_id:
            logger.warning(
                "Bifrost proxy: key write returned no key_id; secret not mirrored"
            )
            return
        if provider in ("bedrock", "azure"):
            # Drop the old region/endpoint before the new key lands, so a failure
            # between the two refuses reuse instead of sending it elsewhere.
            delete_secret(_scope_ref(ref_id))
        set_secret(_secret_ref(ref_id), value)
        _persist_vertex_scope(ref_id, body)
        if provider == "bedrock":
            _persist_bedrock_region(ref_id, body)
        elif provider == "azure":
            _persist_azure_endpoint(ref_id, body)
        if typed_secret and provider:
            statements.bump_type_now(provider)
    except Exception as exc:  # noqa: BLE001 - never fail an accepted write
        logger.warning("Bifrost proxy: could not mirror key secret: %s", exc)


def _types_secret(body: Optional[Dict[str, Any]]) -> bool:
    """True when a key write's own body sets a credential (not a mask, not omitted)."""
    if not isinstance(body, dict):
        return False
    vertex = body.get("vertex_key_config")
    for value in (
        body.get("value"),
        vertex.get("auth_credentials") if isinstance(vertex, dict) else None,
    ):
        if value and not _is_masked(value):
            return True
    return False


def _written_key_id(key_id: Optional[str], upstream: httpx.Response) -> Optional[str]:
    """The id to file a key's stored fields under, on a create or an update."""
    if key_id:
        return key_id
    # The keys subresource returns the UUID as ``id``; ``/api/keys`` spells the
    # same value ``key_id``. Accept either.
    try:
        created = upstream.json()
        return created.get("id") or created.get("key_id")
    except Exception:
        return None


def _persist_vertex_scope(key_id: str, body: Optional[Dict[str, Any]]) -> None:
    """Keep our own copy of a Vertex key's project/region.

    Written after ``_resolve_vertex_scope`` has already filled in whatever the
    request omitted, so this stores the complete scope rather than only the
    fields that happened to be retyped.
    """
    vertex = (body or {}).get("vertex_key_config")
    if not isinstance(vertex, dict):
        return
    scope = {
        field: vertex[field]
        for field in ("project_id", "region")
        if vertex.get(field) and not _is_masked(vertex[field])
    }
    if scope:
        set_secret(_scope_ref(key_id), json.dumps(scope))


def _azure_endpoint(value: Any) -> str:
    """An Azure endpoint as written or read back, compared without a trailing slash."""
    if isinstance(value, dict):
        value = value.get("value")
    return value.strip().rstrip("/") if isinstance(value, str) else ""


def _persist_azure_endpoint(key_id: str, body: Optional[Dict[str, Any]]) -> None:
    """Keep the endpoint an Azure key was entered for; see ``_resolve_key_value``."""
    azure = (body or {}).get("azure_key_config")
    endpoint = _azure_endpoint(
        azure.get("endpoint") if isinstance(azure, dict) else None
    )
    if endpoint:
        set_secret(_scope_ref(key_id), json.dumps({"endpoint": endpoint}))


def _persist_bedrock_region(key_id: str, body: Optional[Dict[str, Any]]) -> None:
    """Keep the region a Bedrock API key was entered for.

    An edit that does not retype the key may reuse it only for this region;
    see ``_resolve_key_value``. Written only after the key was stored.
    """
    bedrock = (body or {}).get("bedrock_key_config")
    region = bedrock.get("region") if isinstance(bedrock, dict) else None
    if region and isinstance(region, str):
        set_secret(_scope_ref(key_id), json.dumps({"region": region}))
    else:
        delete_secret(_scope_ref(key_id))
