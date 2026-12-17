"""Bifrost management API helper.

Bifrost exposes a REST admin API that lets us update provider credentials at
runtime without a container restart. This module is the one place the backend
talks to that API, so the flow is: user edits a key in the UI →
``llm_providers`` endpoint writes to the secrets manager → this module pushes
the new value to Bifrost → Bifrost uses it for subsequent requests.

The alternative would be letting Bifrost read ``env.ANTHROPIC_API_KEY`` from
its container env, which diverges from whatever the UI wrote to the secrets
manager under ``llm_provider_<id>_api_key``. Pushing via the API keeps a
single source of truth in the secrets manager, and is why ``config.json``
declares the hosted providers with no keys: a key set only in the env is pushed
from here too (``sync_env_provider_keys``).

Four properties of that API shape the code below, all learned the hard way:

* **Keys are a subresource.** They live at ``/api/providers/{name}/keys``,
  *not* on the ``/api/providers/{name}`` document — which returns no ``keys``
  field at all.
* **Secrets are masked on read** (``sk-a****key``) and a write that echoes the
  mask is accepted with a 200, storing the mask as the credential. So values
  are always re-read from the secrets store, never round-tripped.
* **A key must carry a non-empty value.** There is no models-only update, and
  clearing a credential means deleting the key rather than blanking it.
* **Custom OpenAI-compatible ``base_url`` lives on the provider document.**
  Vigil stores the SDK form (often with a trailing ``/v1``). Bifrost stores
  the API root under ``network_config.base_url`` and appends the versioned
  path itself, so only that suffix is trimmed. This PUT must not send
  ``keys``. Anthropic ignores the field; Ollama's stored URL is host-side
  and would mean the Bifrost container itself.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from core.config import get_settings
from core.llm.bifrost.auth import management_auth
from core.llm.outage import report_outage, report_recovered
from core.llm.providers.base_url import normalize_openai_compat_base_url
from core.llm.providers.discovery import is_embedding_model_id
from core.platform.url_safety import DEFAULT_ALLOWED_PROVIDER_HOSTS

logger = logging.getLogger(__name__)

_RATES_OUTAGE = "bifrost-gateway-rates"

_DEFAULT_TIMEOUT = 5.0

# In-flight future used to coalesce concurrent ``sync_all_provider_models``
# calls. If a sync is running and a second caller arrives (e.g. a cold
# dropdown lazy-sync landing during the scheduled refresher's iteration),
# the second caller awaits the same future instead of issuing a duplicate
# round of upstream fetches. None when idle.
_sync_in_flight: Optional["asyncio.Future[Dict[str, Any]]"] = None


def _bifrost_base_url() -> str:
    return get_settings().bifrost_url.rstrip("/")


# Providers whose Bifrost key is not an API secret we own. Ollama's key holds
# a URL under ``ollama_key_config`` with an empty ``value``, and its allow-list
# is the static wildcard, so there is nothing for us to push.
#
# Vertex for the same reason: its credential is a service-account file, and
# ``discovery.py`` has no fetcher for its catalog, so a managed sync would push an
# allow-list refusing every model. The wildcard the key is added with is it.
_UNMANAGED_PROVIDER_TYPES = frozenset({"ollama", "vertex"})

# Env vars that give a provider its key with no UI step. The Bifrost config
# declares these providers with no keys and Vigil pushes the value at startup, so
# an unset variable leaves the provider empty rather than holding a key that
# cannot route.
_ENV_PROVIDER_KEYS: Dict[str, tuple] = {
    "anthropic": ("ANTHROPIC_API_KEY", "CLAUDE_API_KEY"),
    "openai": ("OPENAI_API_KEY",),
    "gemini": ("GEMINI_API_KEY",),
}

# Providers an older Bifrost config seeded with an ``env.<NAME>`` placeholder key.
_SEEDED_PROVIDERS = ("anthropic", "openai", "gemini", "ollama", "vertex")

# Public OpenAI cloud — Bifrost already points there. Custom OpenAI-compatible
# hosts (OpenRouter, LiteLLM, vLLM, ...) are the ones we must push. Derived
# from the SSRF allow-list so this file never names the stock host;
# ``.openai.com`` keeps Azure-style hosts from matching.
_STOCK_OPENAI_HOSTS = frozenset(
    host for host in DEFAULT_ALLOWED_PROVIDER_HOSTS if host.endswith(".openai.com")
)

# What a provider Vigil creates in Bifrost starts with: the network settings
# ``infra/docker/bifrost/config.json`` seeds every provider it declares with,
# since a hunt's model call can stream for minutes.
_NEW_PROVIDER_NETWORK = {
    "default_request_timeout_in_seconds": 1800,
    "stream_idle_timeout_in_seconds": 300,
    "max_retries": 0,
}

# A new key's allow-list. Bifrost v2.2.1 routes nothing for a key whose
# ``models`` is empty, and lists nothing for it either -- including through
# ``/api/models/details``, the only catalogue a type with no fetcher has. So an
# empty list is never a narrowing anyone chose: it is a key that cannot route.
_ALL_MODELS = ["*"]

# Fields Bifrost accepts on PUT /api/providers/{name}. Everything else on the
# GET document is read-back (name, status, config_hash, keys, ...).
_PROVIDER_WRITE_FIELDS = frozenset(
    {
        "network_config",
        "concurrency_and_buffer_size",
        "proxy_config",
        "send_back_raw_request",
        "send_back_raw_response",
        "store_raw_request_response",
        "custom_provider_config",
    }
)

# Read-only/derived fields Bifrost returns but rejects or ignores on write.
# ``value`` is dropped separately — see the module docstring on masking.
_KEY_READBACK_ONLY = frozenset({"id", "config_hash", "status", "description"})

# Key ``status`` values observed from Bifrost that do not indicate a problem:
# "success" means it listed models with the credential, "unknown" means it has
# not checked yet. Anything else (e.g. "list_models_failed") gets a warning —
# an unrecognized value is worth one line of noise, whereas guessing at extra
# members here would silence the exact failure this check exists to catch.
_KEY_STATUS_OK = frozenset({"success", "unknown"})


def _keys_url(provider_name: str, key_id: Optional[str] = None) -> str:
    base = f"{_bifrost_base_url()}/api/providers/{provider_name}/keys"
    return f"{base}/{key_id}" if key_id else base


def _provider_url(provider_name: str) -> str:
    return f"{_bifrost_base_url()}/api/providers/{provider_name}"


def _get_provider_keys(
    name: str, client: httpx.Client
) -> Optional[List[Dict[str, Any]]]:
    """Return ``name``'s configured keys, or None if the provider is absent.

    An empty list means "provider exists, no keys yet" — distinct from None,
    which is why callers branch on ``is None`` rather than truthiness.
    """
    try:
        r = client.get(_keys_url(name), timeout=_DEFAULT_TIMEOUT)
        if r.status_code == 404:
            logger.debug("Bifrost: provider %s not configured", name)
            return None
        r.raise_for_status()
        return r.json().get("keys") or []
    except Exception as e:
        logger.warning("Bifrost: could not fetch keys for provider %s: %s", name, e)
        return None


def _log_key_health(provider_name: str, payload: Dict[str, Any]) -> None:
    """Log Bifrost's own verdict on a key it just accepted.

    Bifrost validates the credential upstream on write and reports the result
    on the response (e.g. ``status="list_models_failed"`` with
    ``description="invalid x-api-key"``). A 2xx therefore means "stored", not
    "works" — surface the difference rather than reporting a bad key as OK.
    """
    status = payload.get("status")
    if status and status not in _KEY_STATUS_OK:
        logger.error(
            "Bifrost: provider %s key stored but reports status=%s (%s)",
            provider_name,
            status,
            payload.get("description") or "no detail",
        )


def _upsert_provider_key(
    provider_name: str,
    client: httpx.Client,
    *,
    key_value: str,
    models: Optional[List[str]] = None,
) -> bool:
    """Create or replace ``provider_name``'s key with ``key_value``.

    ``key_value`` must be the real secret from the secrets store, never a
    value read back from Bifrost (see the module docstring on masking).

    ``models`` replaces the allow-list; omit it to carry the existing one
    forward. There is no models-only update — every write carries the secret.
    A key that would be left with an empty allow-list gets ``*`` instead (see
    ``_ALL_MODELS``): that is every new key, until a sync narrows it.
    """
    keys = _get_provider_keys(provider_name, client)
    if keys is None:
        return False

    existing = keys[0] if keys else None
    body: Dict[str, Any] = {
        k: v for k, v in (existing or {}).items() if k not in _KEY_READBACK_ONLY
    }
    body.setdefault("name", f"default-{provider_name}-key")
    body.setdefault("weight", 1)
    body.setdefault("enabled", True)
    # A bare string: wrapped as {"value": ..., "type": "plain_text"} this Bifrost
    # accepts the write and stores the serialized wrapper as the credential, after
    # which every call 401s. Verified against the running image rather than inferred.
    body["value"] = key_value
    if models is not None:
        body["models"] = models
    if not body.get("models"):
        body["models"] = list(_ALL_MODELS)

    verb = "PUT" if existing else "POST"
    url = (
        _keys_url(provider_name, existing["id"])
        if existing
        else _keys_url(provider_name)
    )
    try:
        r = (
            client.put(url, json=body, timeout=_DEFAULT_TIMEOUT)
            if existing
            else client.post(url, json=body, timeout=_DEFAULT_TIMEOUT)
        )
        if r.status_code >= 400:
            logger.warning(
                "Bifrost: %s %s returned %s: %s",
                verb,
                url,
                r.status_code,
                r.text[:200],
            )
            return False
        try:
            _log_key_health(provider_name, r.json())
        except Exception:  # noqa: BLE001 - health logging must never fail a write
            pass
        return True
    except Exception as e:
        logger.warning("Bifrost: %s %s failed: %s", verb, url, e)
        return False


def _delete_key(provider_name: str, key_id: str, client: httpx.Client) -> bool:
    try:
        r = client.delete(_keys_url(provider_name, key_id), timeout=_DEFAULT_TIMEOUT)
        if r.status_code >= 400:
            logger.warning(
                "Bifrost: DELETE key %s on %s returned %s: %s",
                key_id,
                provider_name,
                r.status_code,
                r.text[:200],
            )
            return False
        return True
    except Exception as e:
        logger.warning(
            "Bifrost: DELETE key %s on %s failed: %s", key_id, provider_name, e
        )
        return False


def _delete_provider_keys(provider_name: str, client: httpx.Client) -> bool:
    """Remove ``provider_name``'s keys — the only way to clear a credential.

    Deleting is safe because ``_upsert_provider_key`` recreates the key from
    nothing when one is next configured.
    """
    keys = _get_provider_keys(provider_name, client)
    if keys is None:
        return False
    ok = True
    for key in keys:
        ok = _delete_key(provider_name, key["id"], client) and ok
    return ok


def _ensure_provider(provider_name: str, client: httpx.Client) -> bool:
    """Create ``provider_name`` in Bifrost if it is absent. True when it exists.

    Bifrost declares only what ``config.json`` seeds. A provider type Vigil
    accepts beyond those -- ``openrouter`` -- has nowhere to put its key on a
    fresh install until it is created, and a key push to it answers 404.
    """
    try:
        r = client.get(_provider_url(provider_name), timeout=_DEFAULT_TIMEOUT)
        if r.status_code != 404:
            r.raise_for_status()
            return True
        r = client.post(
            f"{_bifrost_base_url()}/api/providers",
            json={
                "provider": provider_name,
                "network_config": dict(_NEW_PROVIDER_NETWORK),
            },
            timeout=_DEFAULT_TIMEOUT,
        )
        if r.status_code >= 400:
            logger.warning(
                "Bifrost: creating provider %s returned %s: %s",
                provider_name,
                r.status_code,
                r.text[:200],
            )
            return False
        logger.info("Bifrost: created provider %s", provider_name)
        return True
    except Exception as e:
        logger.warning("Bifrost: could not create provider %s: %s", provider_name, e)
        return False


def push_provider_key(
    provider_name: str, key_value: str, base_url: Optional[str] = None
) -> bool:
    """Set ``provider_name``'s Bifrost credential to ``key_value``.

    Creates the provider if Bifrost lacks it and the key if the provider has
    none, otherwise replaces the existing key in place. An empty ``key_value``
    clears the credential by deleting the key. The existing model allow-list is
    carried forward; a new key allows every model until a sync narrows it.

    ``base_url`` is the host the key was entered for, the stock cloud when
    empty. For ``openai``, whose host Vigil rows set, the gateway is pointed
    there before the key is written, so a key never lands on another row's host.

    Returns True on success. Any failure is logged and returns False so the
    caller's CRUD flow never breaks on a Bifrost hiccup — callers that surface
    the result to a user should report that False rather than swallow it.
    """
    if not provider_name:
        return False
    if provider_name in _UNMANAGED_PROVIDER_TYPES:
        logger.debug("Bifrost: provider %s manages its own key", provider_name)
        return True
    with httpx.Client(auth=management_auth()) as client:
        if not key_value:
            return _delete_provider_keys(provider_name, client)
        if not _ensure_provider(provider_name, client):
            return False
        if provider_name == "openai" and not _point_openai_host(
            client, base_url, key_follows=True
        ):
            return False
        ok = _upsert_provider_key(provider_name, client, key_value=key_value)
        if ok:
            logger.info("Bifrost: pushed updated key for provider %s", provider_name)
        return ok


def sync_env_provider_keys(attempts: int = 5, wait_s: float = 2.0) -> Dict[str, str]:
    """Remove keys whose env var is unset, then push keys set in the env.

    An older Bifrost config seeded each provider with a key reading
    ``env.<NAME>``. Bifrost keeps that key even when the variable is empty and
    load-balances onto it, so a real key added beside it fails a share of
    requests. The config no longer seeds them, but Bifrost never drops a key the
    file stops listing, so the ones already in its store are deleted here. Run
    on backend startup, before ``sync_all_provider_keys``.

    Returns ``{provider: "removed" | "pushed" | "removed, pushed" | "failed"}``
    for each provider that changed or failed to. Bifrost answers "database is
    locked" for a few seconds after its own start, so a pass with a failure is
    retried; every pass is safe to repeat.
    """
    results: Dict[str, str] = {}
    for attempt in range(attempts):
        if attempt:
            time.sleep(wait_s)
        done = _sync_env_provider_keys_once()
        results.update(done)
        if "failed" not in ", ".join(done.values()):
            break
    if results:
        logger.info("Bifrost env keys: %s", results)
    return results


def _sync_env_provider_keys_once() -> Dict[str, str]:
    from core.llm.bifrost.mirror import _cred_from_env
    from core.secrets_manager import get_secret

    results: Dict[str, str] = {}
    with httpx.Client(auth=management_auth()) as client:
        for provider in dict.fromkeys((*_SEEDED_PROVIDERS, *_ENV_PROVIDER_KEYS)):
            keys = _get_provider_keys(provider, client)
            if keys is None:
                continue
            done: List[str] = []
            live = [k for k in keys if not _cred_from_env(k)]
            stale = [k for k in keys if _cred_from_env(k)]
            for key in stale:
                if _delete_key(provider, key["id"], client):
                    if "removed" not in done:
                        done.append("removed")
                else:
                    # still there, so a pushed key would sit beside it
                    live.append(key)
                    done.append("failed")
            value = next(
                (v for v in map(get_secret, _ENV_PROVIDER_KEYS.get(provider, ())) if v),
                None,
            )
            if value and not live:
                pushed = _upsert_provider_key(
                    provider, client, key_value=value, models=["*"]
                )
                done.append("pushed" if pushed else "failed")
            if done:
                results[provider] = ", ".join(dict.fromkeys(done))
    return results


def sync_all_provider_keys() -> Dict[str, bool]:
    """Push each provider type's key, from the row ``credential_row`` picks.

    Run on backend startup so Bifrost picks up whatever is in the secrets
    store regardless of how it was started or whether its container was
    recreated. Best-effort — returns a per-provider dict of success flags.
    """
    # Deferred imports to keep this module import-cheap for code that only
    # needs ``push_provider_key`` (e.g. llm_providers.py).
    from core.storage.connection import get_db_manager
    from core.storage.models import LLMProviderConfig

    results: Dict[str, bool] = {}
    db_manager = get_db_manager()
    if db_manager._engine is None:
        db_manager.initialize()
    by_type: Dict[str, List[Dict[str, Any]]] = {}
    with db_manager.session_scope() as session:
        for row in (
            session.query(LLMProviderConfig)
            .filter(
                LLMProviderConfig.is_active.is_(True),
                LLMProviderConfig.api_key_ref.isnot(None),
            )
            .order_by(LLMProviderConfig.created_at)
        ):
            by_type.setdefault(row.provider_type, []).append(row_credential_view(row))
    # One key per type, and the host it was entered for (see ``credential_row``).
    for provider_type, rows in by_type.items():
        chosen, value = credential_row(rows)
        if chosen is None:
            continue
        results[chosen["provider_id"]] = push_provider_key(
            provider_type, value or "", chosen.get("base_url")
        )
    if results:
        ok = sum(1 for v in results.values() if v)
        logger.info("Bifrost sync: pushed %d/%d provider keys", ok, len(results))
    return results


def sync_provider_models(
    provider_type: str, model_ids: list[str], *, key_value: Optional[str]
) -> bool:
    """Update Bifrost's allow-list of routable models for ``provider_type``.

    Writes the allow-list through the provider's key, which is where Bifrost
    stores it, so every such write carries the credential. ``key_value`` is
    the caller's already-resolved secret for this provider type — it is passed
    in rather than looked up here so that discovery and this sync can never
    disagree about which secret backs a provider. A provider with no resolved
    secret has no allow-list to sync.

    Empty lists are skipped — wiping the allow-list to ``[]`` would cause
    Bifrost to reject every subsequent LLM call for that provider, which we
    never want just because an upstream API had a momentary hiccup.
    """
    if not provider_type:
        return False
    if not model_ids:
        logger.info(
            "Bifrost sync: skipping empty model list for provider %s "
            "(refusing to wipe allow-list)",
            provider_type,
        )
        return False
    # Self-hosted Ollama serves whatever the user pulled/built, and its key
    # holds a URL rather than a secret we own. The seeded wildcard already
    # covers it, so there is nothing to write.
    if provider_type in _UNMANAGED_PROVIDER_TYPES:
        logger.debug(
            "Bifrost sync: provider %s uses a static allow-list", provider_type
        )
        return True

    seen: set = set()
    normalized: List[str] = []
    for mid in model_ids:
        if not mid or mid in seen:
            continue
        seen.add(mid)
        normalized.append(mid)

    if not key_value:
        logger.warning(
            "Bifrost sync: no resolved secret for provider %s — "
            "skipping model allow-list sync",
            provider_type,
        )
        return False

    with httpx.Client(auth=management_auth()) as client:
        ok = _upsert_provider_key(
            provider_type, client, key_value=key_value, models=normalized
        )
        if ok:
            logger.info(
                "Bifrost: synced %d models for provider %s",
                len(normalized),
                provider_type,
            )
        return ok


def open_allow_list(provider_type: str, *, key_value: Optional[str]) -> bool:
    """Leave ``provider_type``'s key able to route without narrowing it.

    For a type whose only catalogue is Bifrost's own (``openrouter``): Bifrost
    lists that catalogue through the key's allow-list, so pushing the listing
    back as the allow-list could only freeze it where it stands -- and from an
    empty key both are empty, which is how a fresh install's OpenRouter routed
    nothing (#2290). The allow-list a key has is kept, an operator's narrowing
    included; only an empty one is rewritten, to ``*``.
    """
    if provider_type in _UNMANAGED_PROVIDER_TYPES:
        return True
    with httpx.Client(auth=management_auth()) as client:
        keys = _get_provider_keys(provider_type, client)
        if keys is None:
            return False
        if any(k.get("models") for k in keys):
            return True
        if not key_value:
            if keys:
                logger.warning(
                    "Bifrost: provider %s has a key that allows no model, and no "
                    "secret here to rewrite it with",
                    provider_type,
                )
            return False
        ok = _upsert_provider_key(provider_type, client, key_value=key_value)
        if ok:
            logger.info("Bifrost: opened the model allow-list for %s", provider_type)
        return ok


def _custom_openai_base_url(base_url: Optional[str]) -> Optional[str]:
    """Normalized Bifrost form, or None when the stock host should stay."""
    if not base_url or not str(base_url).strip():
        return None
    target = normalize_openai_compat_base_url(str(base_url))
    if not target:
        return None
    host = (urlparse(target).hostname or "").lower()
    if host in _STOCK_OPENAI_HOSTS:
        return None
    return target


def _get_provider_document(name: str, client: httpx.Client) -> Optional[Dict[str, Any]]:
    """Return ``name``'s provider document, or None if it is absent."""
    try:
        r = client.get(_provider_url(name), timeout=_DEFAULT_TIMEOUT)
        if r.status_code == 404:
            logger.debug("Bifrost: provider %s not configured", name)
            return None
        r.raise_for_status()
        doc = r.json()
        return doc if isinstance(doc, dict) else None
    except Exception as e:
        logger.warning("Bifrost: could not fetch provider %s: %s", name, e)
        return None


def _point_openai_host(
    client: httpx.Client, base_url: Optional[str], *, key_follows: bool
) -> bool:
    """Point Bifrost's ``openai`` host at ``base_url``, the stock cloud when empty.

    Bifrost holds one host and one key per type, and sends that key to that
    host. So a host change first drops whatever key the gateway holds: it was
    not entered for the new host. ``key_follows`` is the caller about to write
    the key that was; without one, a host change on a gateway that holds a key
    is refused rather than made. Anthropic ignores ``base_url`` here; Ollama's
    URL lives on its key.

    GET/PUT ``/api/providers/openai`` (the provider document, not ``/keys``).
    Other ``network_config`` fields are preserved; only writable provider
    fields are sent, never ``keys``. Failures are logged and return False.
    """
    target = _custom_openai_base_url(base_url)
    doc = _get_provider_document("openai", client)
    if doc is None:
        # Stock has nothing to write; a custom host cannot land if the provider
        # document is missing.
        return target is None
    network = dict(doc.get("network_config") or {})
    if _custom_openai_base_url(network.get("base_url")) == target:
        return True
    keys = _get_provider_keys("openai", client)
    if keys is None:
        return False
    if keys:
        if not key_follows:
            logger.warning(
                "Bifrost: not moving the openai host to %s — the gateway holds a "
                "key that was not entered for it",
                target or "default",
            )
            return False
        if not _delete_provider_keys("openai", client):
            return False
    if target is None:
        network.pop("base_url", None)
    else:
        network["base_url"] = target
    body = {k: v for k, v in doc.items() if k in _PROVIDER_WRITE_FIELDS}
    body["network_config"] = network
    url = _provider_url("openai")
    try:
        r = client.put(url, json=body, timeout=_DEFAULT_TIMEOUT)
        if r.status_code >= 400:
            logger.warning(
                "Bifrost: PUT %s returned %s: %s", url, r.status_code, r.text[:200]
            )
            return False
        logger.info(
            "Bifrost: set network_config.base_url for provider openai to %s",
            target or "default",
        )
        return True
    except Exception as e:
        logger.warning("Bifrost: PUT %s failed: %s", url, e)
        return False


def sync_provider_base_url(
    provider_type: str, base_url: Optional[str], *, key_follows: bool
) -> bool:
    """``_point_openai_host`` for the catalog sync; other types are left alone."""
    if provider_type != "openai":
        return True
    with httpx.Client(auth=management_auth()) as client:
        return _point_openai_host(client, base_url, key_follows=key_follows)


async def sync_all_provider_models() -> Dict[str, Any]:
    """Canonical refresh for every active LLM provider.

    Single source of truth — called at startup, on a schedule, from the
    refresh endpoints, and lazily on a dropdown cache miss. One call
    does everything:

    1. Fetches each provider's live upstream catalog via
       ``core.llm.providers.discovery``, and the gateway datasheet for every
       active provider type, whose rates price each call.
    2. Applies the configured extras (IDs upstream dropped from
       /v1/models but that still route — e.g. Claude 3.x).
    3. Populates ``_MODEL_LIST_CACHE[provider_id]`` in
       ``core.llm.providers.registry`` so the UI dropdown reads the same
       list the sync just computed.
    4. For OpenAI-compatible rows, writes ``network_config.base_url`` so
       the gateway uses the custom host rather than the stock OpenAI cloud.
    5. Unions per-provider-type across rows and PUTs that to Bifrost's
       allow-list via the admin API, so LLM traffic routes for every
       model the dropdown shows. A type whose catalogue is Bifrost's own
       keeps its allow-list instead (``open_allow_list``).

    Because all four surfaces (dropdown cache, live-meta cache, Bifrost
    host, Bifrost allow-list) are written in the same pass, they cannot drift.

    Concurrent calls are coalesced — if a sync is already running (e.g.
    the scheduled refresher kicked off at the same time as a dropdown
    cold-load), the second caller awaits the same future rather than
    issuing a duplicate round of upstream fetches.

    Best-effort — never raises. Returns a dict with per-provider-type
    Bifrost sync flags under ``bifrost``, custom-host flags under
    ``bifrost_base_url``, and the computed per-row model lists under
    ``models_by_provider`` for observability.
    """
    global _sync_in_flight
    if _sync_in_flight is not None and not _sync_in_flight.done():
        logger.debug("sync_all_provider_models: joining in-flight sync")
        return await _sync_in_flight

    loop = asyncio.get_running_loop()
    _sync_in_flight = loop.create_future()
    try:
        result = await _do_sync_all_provider_models()
        _sync_in_flight.set_result(result)
        return result
    except Exception as exc:
        _sync_in_flight.set_exception(exc)
        raise
    finally:
        # Release the slot so the next scheduled tick or CRUD event can
        # start a fresh sync.
        _sync_in_flight = None


async def _do_sync_all_provider_models() -> Dict[str, Any]:
    # Deferred imports to keep module load cheap.
    from core.llm.providers import discovery
    from core.llm.providers.registry import (
        _FALLBACK_MODELS_BY_PROVIDER,
        _LIVE_CATALOGUES,
        _MODEL_LIST_CACHE,
        _register_extras,
        attest_self_hosted,
        get_extra_model_ids,
        record_live_meta,
    )
    from core.storage.connection import get_db_manager
    from core.storage.models import LLMProviderConfig

    db_manager = get_db_manager()
    if db_manager._engine is None:
        db_manager.initialize()

    # A key configured in Bifrost alone has no row for the loop below to find.
    from core.llm.bifrost.mirror import reconcile_all

    await reconcile_all()

    # Group active providers by type and collect the rows we need to
    # fetch (we don't hold the session open across awaits).
    rows_by_type: Dict[str, list] = {}
    with db_manager.session_scope() as session:
        rows = (
            session.query(LLMProviderConfig)
            .filter(
                LLMProviderConfig.is_active.is_(True),
            )
            # ``credential_row`` breaks ties in this order.
            .order_by(LLMProviderConfig.created_at)
            .all()
        )
        for row in rows:
            # Detach enough state from the row so we can use it after the
            # session closes. The ORM row becomes unusable post-scope.
            rows_by_type.setdefault(row.provider_type, []).append(
                {
                    "provider_id": row.provider_id,
                    "provider_type": row.provider_type,
                    "base_url": row.base_url,
                    "api_key_ref": row.api_key_ref,
                    "is_default": bool(row.is_default),
                    "config": dict(row.config or {}),
                }
            )

    attest_self_hosted(
        (t, r["config"]) for t, type_rows in rows_by_type.items() for r in type_rows
    )

    bifrost_results: Dict[str, bool] = {}
    base_url_results: Dict[str, bool] = {}
    per_row_models: Dict[str, List[str]] = {}
    custom_providers = await bifrost_custom_providers()

    # Rates for every active type, on every run. The same read stands in for a
    # failed discovery below; otherwise it touches only the rates.
    datasheets = await record_gateway_rates(rows_by_type)

    for provider_type, provider_rows in rows_by_type.items():
        # Extras are per-provider-type; apply to every row of this type.
        extras = get_extra_model_ids(provider_type)
        _register_extras(provider_type, extras)

        type_union: List[str] = []
        type_seen: set = set()
        # Bifrost holds one key and one host per provider *type* while Vigil
        # can hold several rows of that type, so both come from one row.
        # Only a row Vigil owns may set them: a mirror row's secret and host
        # are Bifrost's own.
        owned = [r for r in provider_rows if not _is_mirror_row(r)]
        key_row, type_key = credential_row(owned)
        provider_rows.sort(key=lambda r: not r["is_default"])

        # Host before listing and allow-list: namespaced models are meaningless
        # if the gateway still talks to the stock OpenAI cloud, and a mirror row
        # lists through whatever host this leaves.
        if provider_type == "openai" and key_row is not None:
            base_url_results[provider_type] = sync_provider_base_url(
                provider_type, key_row.get("base_url"), key_follows=True
            )
        elif provider_type == "openai" and owned:
            # No row has a key to push, e.g. a keyless self-hosted server. Its
            # host is taken only while the gateway holds no key to send there;
            # an empty one says nothing and leaves the host set in Bifrost.
            hosted = next((r for r in owned if r.get("base_url")), None)
            if hosted is not None:
                base_url_results[provider_type] = sync_provider_base_url(
                    provider_type, hosted["base_url"], key_follows=False
                )

        gateway_host = None
        if provider_type == "openai" and len(owned) < len(provider_rows):
            gateway_host = await bifrost_custom_openai_host()

        for row_dict in provider_rows:
            row_ids: List[str] = []
            row_seen: set = set()
            upstream_ok = False
            row_key = _resolve_row_key(row_dict)

            # A server behind a host set in Bifrost alone. OpenAI's names are not
            # models it can run, so nothing may stand in for its catalogue.
            via_gateway = _is_mirror_row(row_dict) and (
                bool(gateway_host) or provider_type in custom_providers
            )

            try:
                if via_gateway:
                    meta = await list_gateway_models(provider_type)
                else:
                    meta = await _fetch_meta_for_row(row_dict, discovery, row_key)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "sync_all_provider_models: discovery failed for %s (%s): %s",
                    row_dict["provider_id"],
                    provider_type,
                    exc,
                )
                meta = None

            # A stand-in when the provider has a fetcher that could not answer,
            # and the real thing when it has none.
            stood_in = False
            if (
                meta is None
                and provider_type not in _HOST_OWNED_CATALOGUE
                and not via_gateway
            ):
                meta = datasheets.get(provider_type)
                stood_in = meta is not None and provider_type in _DISCOVERABLE

            if meta is not None:
                upstream_ok = True
                record_live_meta(provider_type, meta)
                for m in meta:
                    if m.id in row_seen:
                        continue
                    row_seen.add(m.id)
                    row_ids.append(m.id)

            # Upstream failed: union the bootstrap list so the dropdown
            # isn't empty while still carrying the extras below.
            if (not upstream_ok or stood_in) and not via_gateway:
                for mid in _FALLBACK_MODELS_BY_PROVIDER.get(provider_type, ()):
                    if mid not in row_seen:
                        row_seen.add(mid)
                        row_ids.append(mid)

            # Extras are unioned into the row list so the dropdown shows
            # them and the Bifrost allow-list contains them — same list,
            # same source.
            for mid in extras:
                if mid not in row_seen:
                    row_seen.add(mid)
                    row_ids.append(mid)

            # Single-writer: populate the dropdown cache with this row's
            # list. ``fetch_provider_models`` reads this same key.
            _MODEL_LIST_CACHE[row_dict["provider_id"]] = row_ids
            # A stood-in datasheet is not this provider's catalogue: ruling a
            # model out from it is the silent substitution ``can_serve`` exists
            # to avoid, and its list is missing whatever the bootstrap carries.
            if upstream_ok and not stood_in:
                _LIVE_CATALOGUES.add(row_dict["provider_id"])
            else:
                _LIVE_CATALOGUES.discard(row_dict["provider_id"])
            per_row_models[row_dict["provider_id"]] = row_ids

            # Contribute to the per-type union for Bifrost.
            for mid in row_ids:
                if mid in type_seen:
                    continue
                type_seen.add(mid)
                type_union.append(mid)

        if provider_type not in _DISCOVERABLE:
            # ``type_union`` is the gateway's catalogue read back through the
            # key's allow-list; see ``open_allow_list``.
            bifrost_results[provider_type] = open_allow_list(
                provider_type, key_value=type_key
            )
            continue

        if not type_union:
            # Preserve bootstrap: don't overwrite Bifrost's allow-list
            # with an empty list if every row failed and there are no
            # extras or fallback. A host move above dropped the key, though,
            # so put it back with its host.
            if provider_type == "openai" and key_row is not None:
                push_provider_key(
                    provider_type, type_key or "", key_row.get("base_url")
                )
            bifrost_results[provider_type] = False
            continue

        bifrost_results[provider_type] = sync_provider_models(
            provider_type, type_union, key_value=type_key
        )

    if bifrost_results:
        ok = sum(1 for v in bifrost_results.values() if v)
        logger.info(
            "Model catalog sync: pushed model lists for %d/%d provider types",
            ok,
            len(bifrost_results),
        )

    return {
        "bifrost": bifrost_results,
        "bifrost_base_url": base_url_results,
        "models_by_provider": per_row_models,
    }


def _is_mirror_row(row_dict: Dict[str, Any]) -> bool:
    return (row_dict.get("config") or {}).get("managed_by") == "bifrost"


def row_credential_view(row: Any) -> Dict[str, Any]:
    """The fields ``credential_row`` reads, off an ORM provider row."""
    return {
        "provider_id": row.provider_id,
        "provider_type": row.provider_type,
        "base_url": row.base_url,
        "api_key_ref": row.api_key_ref,
        "is_default": bool(row.is_default),
        "config": dict(row.config or {}),
    }


def credential_row(
    rows: List[Dict[str, Any]],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The row whose key Bifrost holds for a type, and that key.

    ``rows`` are the type's active rows. Mirror rows never count: Bifrost owns
    their secret. The default comes first, then the rest in order. A row that
    names a custom OpenAI host counts only with its own stored key: an
    env-held key was entered for the stock cloud, not for that host. Callers
    send the key with this row's host and no other.
    """
    for row in sorted(
        (r for r in rows if not _is_mirror_row(r)), key=lambda r: not r["is_default"]
    ):
        own_only = row["provider_type"] == "openai" and bool(
            _custom_openai_base_url(row.get("base_url"))
        )
        key = _resolve_row_key(row, own_only=own_only)
        if key:
            return row, key
    return None, None


def _resolve_row_key(
    row_dict: Dict[str, Any], *, own_only: bool = False
) -> Optional[str]:
    """Resolve one provider row's plaintext secret, or None.

    The row's own ``api_key_ref`` wins; the env-held names are a fallback for
    deployments that never wrote a per-row ref. This is the single resolver
    for both catalog discovery and the Bifrost allow-list push, so the two
    cannot disagree about which secret backs a provider.
    """
    from core.secrets_manager import get_secret

    provider_type = row_dict["provider_type"]
    api_key_ref = row_dict.get("api_key_ref")

    if api_key_ref:
        try:
            val = get_secret(api_key_ref)
            if val:
                return val
        except Exception as exc:  # noqa: BLE001
            # The error's type only: its text can carry what the store returned.
            logger.debug("A provider secret lookup failed (%s)", type(exc).__name__)
    if own_only:
        return None
    if provider_type == "anthropic":
        return get_secret("ANTHROPIC_API_KEY") or get_secret("CLAUDE_API_KEY")
    if provider_type == "openai":
        return get_secret("OPENAI_API_KEY")
    if provider_type == "openrouter":
        return get_secret("OPENROUTER_API_KEY")
    return None


async def _fetch_meta_for_row(
    row_dict: Dict[str, Any], discovery, key: Optional[str] = None
) -> Optional[list]:
    """Call the appropriate discovery function for one provider row.

    ``key`` is the row's resolved secret from ``_resolve_row_key``; it is
    passed in so the caller can reuse it for the Bifrost push instead of
    resolving twice.

    Returns ``None`` when the row isn't usable (e.g. no API key). The
    caller logs and skips.
    """
    provider_type = row_dict["provider_type"]
    base_url = row_dict.get("base_url")
    config = row_dict.get("config") or {}

    if provider_type == "anthropic":
        if not key:
            logger.info(
                "Bifrost sync: no Anthropic key available for %s — skipping",
                row_dict["provider_id"],
            )
            return None
        return await discovery.fetch_anthropic_models(key, base_url=base_url)

    if provider_type == "openai":
        # A key is required only for the real OpenAI cloud; a self-hosted
        # OpenAI-compatible server (vLLM, LM Studio) on a loopback/private
        # address is keyless. Pass the key through (may be None) and let
        # fetch_openai_models enforce it for the allowlisted cloud host only,
        # and allow_loopback so the SSRF IP gate doesn't reject an RFC1918
        # host — the same admin-gated trust anchor as the test and
        # discover-models endpoints, and mirroring the ollama branch below.
        # Without this, a self-hosted provider that discovers fine never syncs
        # into Bifrost. The caller wraps this in try/except and skips on error.
        return await discovery.fetch_openai_models(
            key,
            base_url=base_url,
            organization=config.get("organization"),
            allow_loopback=True,
        )

    if provider_type == "ollama":
        # ``base_url`` comes from a persisted provider row, which only a
        # ``platform.write`` admin can create/update (shape-validated at
        # save time). Self-hosted Ollama on a loopback/private address is
        # the expected deployment, so skip the SSRF IP gate here — the
        # same trust anchor as the admin-gated test and discover-models
        # endpoints. Without this, sync fails for any RFC1918 host even
        # though the UI dropdown populated fine.
        return await _list_ollama_models(base_url, discovery)

    logger.debug("Bifrost sync: no fetcher for provider_type %s", provider_type)
    return None


# ---------------------------------------------------------------------------
# Gateway catalogue (providers with no upstream fetcher)
# ---------------------------------------------------------------------------

# Bifrost's ``/api/models/details`` datasheet: the only catalogue for a provider
# ``discovery.py`` cannot query, or holds no key for (every mirrored row).
#
# Reading it is not a second LLM path: it is capability discovery against the
# gateway we already route through, the same carve-out ``discovery.py``
# documents for querying provider catalogues directly.

# Bifrost's ollama catalogue is the generic library, not what a host pulled.
_HOST_OWNED_CATALOGUE = frozenset({"ollama"})

# Types ``_fetch_meta_for_row`` has a real fetcher for. For anything else the
# datasheet is the only catalogue there will ever be, so it can be trusted as
# one; for these it is a stand-in for a fetch that failed or had no key.
_DISCOVERABLE = frozenset({"anthropic", "openai", "ollama"})

# What the row's ``default_model`` should floor to, per provider type. That
# field is only a floor — it is what the picker shows when discovery yields
# nothing (#409) and what dispatch uses when a caller names no model; the
# operator's real choice is the ``chat_default`` assignment. So it needs to be
# *a* working chat model, not the right one, and preferring a mid-tier general
# model keeps the floor cheap rather than pinning the priciest id in a
# 136-model catalogue. First one present wins; absent all of them, the
# catalogue's first entry.
_CATALOG_DEFAULT_PREFERENCE: Dict[str, tuple] = {
    "vertex": ("gemini-2.5-flash", "gemini-2.0-flash", "claude-sonnet-4-5"),
    # Mid-tier, rather than the opus the bootstrap list leads with or the haiku
    # the marker sweep would otherwise land on.
    "anthropic": ("claude-sonnet-4-6",),
    # An alias Google keeps pointed at a served model; the catalogue lists pins
    # retired for new keys (gemini-2.0/2.5-flash) that the marker sweep would pick.
    "gemini": ("gemini-flash-latest",),
    # A mid-tier model that calls tools well. In a ~500-model catalogue the
    # marker sweep lands on whichever "flash" id sorts first (a ByteDance Seed
    # model, on 14 Oct 2026).
    "openrouter": ("anthropic/claude-haiku-5.5", "anthropic/claude-haiku-4.5"),
}


def _is_chat_catalogue_entry(
    entry: Dict[str, Any], provider_type: Optional[str] = None
) -> bool:
    """True when a datasheet entry is a chat model rather than another modality.

    Vertex serves imagen, veo, chirp, OCR and embeddings out of the same
    catalogue. A chat model is one that can emit tokens, so the presence of
    ``max_output_tokens`` is the discriminator; embedding ids carry an input
    limit only and are also caught by name, since their families are the one
    set ``discovery.py`` already knows how to spot.

    Host-owned catalogues (Ollama) list local/self-hosted models without
    datasheet pricing or output token caps. Any non-embedding entry is treated
    as chat-capable.
    """
    name = entry.get("name") or ""
    if not name or is_embedding_model_id(name):
        return False
    ptype = provider_type or entry.get("provider") or ""
    if ptype in _HOST_OWNED_CATALOGUE:
        return True
    return bool(entry.get("max_output_tokens"))


def _rate(entry: Dict[str, Any], key: str) -> Optional[float]:
    """A datasheet rate, or None when absent or malformed — never a guessed 0.

    An operator pricing override does not replace the base rate on the wire:
    the gateway reports it beside it, under ``overridden_pricing``, and it wins.
    """
    value = (entry.get("overridden_pricing") or {}).get(key)
    if value is None:
        value = entry.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        return None
    return float(value)


async def _key_alias_names(client: httpx.AsyncClient, provider_type: str) -> set:
    """Model names the provider's keys alias (Bedrock inference profiles). Empty
    when the keys cannot be read: the catalogue still stands without them."""
    try:
        resp = await client.get(
            f"{_bifrost_base_url()}/api/providers/{provider_type}/keys"
        )
        resp.raise_for_status()
        keys = resp.json().get("keys") or []
    except (httpx.HTTPError, ValueError, AttributeError):
        return set()
    return {
        name
        for k in keys
        if isinstance(k, dict) and isinstance(k.get("aliases"), dict)
        for name in k["aliases"]
    }


async def fetch_catalogue_models(provider_type: str) -> Optional[List[Any]]:
    """Return Bifrost's own catalogue for ``provider_type`` as ``ModelMeta``.

    Returns None when the catalogue is unreachable or holds no chat models, so
    the caller falls back to its bootstrap list rather than caching a blank.
    """
    from core.llm.providers.discovery import ModelMeta

    url = f"{_bifrost_base_url()}/api/models/details"
    try:
        async with httpx.AsyncClient(
            timeout=_DEFAULT_TIMEOUT, auth=management_auth()
        ) as client:
            # Paged: Bedrock's sheet runs past 1000, and the key aliases an
            # operator maps to inference profiles sort in after the base ids.
            entries: List[Dict[str, Any]] = []
            while True:
                resp = await client.get(
                    url,
                    params={
                        "provider": provider_type,
                        "limit": 1000,
                        "offset": len(entries),
                    },
                )
                resp.raise_for_status()
                page = resp.json()
                batch = page.get("models") or []
                entries.extend(batch)
                if not batch or len(entries) >= (page.get("total") or 0):
                    break
            aliases = await _key_alias_names(client, provider_type)
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        logger.warning("Bifrost catalogue fetch failed for %s: %s", provider_type, exc)
        return None

    meta = [
        ModelMeta(
            id=e["name"],
            display_name=e["name"],
            context_window=int(e.get("max_input_tokens") or 0),
            # The list endpoint carries no capability flags (they live on the
            # per-model ``/parameters`` route, one call each). Tool use is the
            # one Vigil depends on and every chat family Vertex serves —
            # Claude, Gemini, Mistral, Llama — supports it, so default it True
            # for the same reason ``_anthropic_caps`` does. Thinking and vision
            # are left unset rather than guessed, since nothing depends on them.
            capabilities={"supports_tools": True},
            # The gateway's own rates, operator pricing overrides applied.
            input_cost_per_token=_rate(e, "input_cost_per_token"),
            output_cost_per_token=_rate(e, "output_cost_per_token"),
            cache_read_cost_per_token=_rate(e, "cache_read_input_token_cost"),
            cache_write_cost_per_token=_rate(e, "cache_creation_input_token_cost"),
        )
        for e in entries
        # An alias to a profile ARN has no datasheet, so no output cap; the
        # operator named it on a key, which says it is a model to offer.
        if e.get("name") in aliases
        or _is_chat_catalogue_entry(e, provider_type=provider_type)
    ]
    if not meta:
        logger.warning(
            "Bifrost catalogue for %s held no chat models (%d entries)",
            provider_type,
            len(entries),
        )
        return None
    return meta


async def bifrost_custom_openai_host() -> Optional[str]:
    """The OpenAI-compatible host Bifrost itself points at, or None for the stock cloud.

    Set in the gateway by an operator fronting MLX, vLLM or LM Studio. A mirror
    row carries no ``base_url``, so this is the only place that host is recorded.
    """

    def read() -> Optional[Dict[str, Any]]:
        with httpx.Client(auth=management_auth()) as client:
            return _get_provider_document("openai", client)

    doc = await asyncio.to_thread(read)
    network = (doc or {}).get("network_config") or {}
    return _custom_openai_base_url(network.get("base_url"))


async def bifrost_custom_providers() -> frozenset:
    """Names of the gateway's custom providers (``custom_provider_config`` set).

    Their model catalogue is whatever the host behind them lists, which only the
    gateway can read. Empty when it could not be asked.
    """

    def read() -> frozenset:
        try:
            with httpx.Client(auth=management_auth()) as client:
                r = client.get(
                    f"{_bifrost_base_url()}/api/providers", timeout=_DEFAULT_TIMEOUT
                )
                r.raise_for_status()
                providers = r.json().get("providers") or []
        except Exception as e:  # noqa: BLE001
            logger.warning("Bifrost: could not list providers: %s", e)
            return frozenset()
        return frozenset(
            p["name"]
            for p in providers
            if p.get("name") and p.get("custom_provider_config")
        )

    return await asyncio.to_thread(read)


async def list_gateway_models(provider_type: str) -> Optional[List[Any]]:
    """What the gateway lists for ``provider_type`` through its own host and keys.

    The catalogue of a server configured in Bifrost alone: its host may resolve
    only inside the compose network and its key lives in the gateway, so this
    process cannot list it directly. None when the gateway could not list it.
    """
    from core.llm.providers.discovery import ModelMeta

    url = f"{_bifrost_base_url()}/v1/models"
    try:
        async with httpx.AsyncClient(timeout=_DEFAULT_TIMEOUT) as client:
            resp = await client.get(url, params={"provider": provider_type})
            resp.raise_for_status()
            entries = resp.json().get("data") or []
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        logger.warning("Bifrost could not list %s models: %s", provider_type, exc)
        return None

    prefix = f"{provider_type}/"
    ids = [
        e["id"].removeprefix(prefix)
        for e in entries
        if isinstance(e, dict) and isinstance(e.get("id"), str)
    ]
    return [ModelMeta(id=i, display_name=i) for i in ids]


async def record_gateway_rates(
    provider_types: Iterable[str],
) -> Dict[str, Optional[List[Any]]]:
    """Read the datasheet for each type and record its rates in live meta.

    Rates only: the model list, ``_LIVE_CATALOGUES`` and capabilities are left
    to the full sync. Returns each type's datasheet (None when unreachable) so
    the sync can reuse it as a stand-in catalogue instead of reading it twice.
    """
    from core.llm.providers.registry import OPENROUTER_VENDORS, record_live_meta

    types = list(dict.fromkeys(provider_types))
    # An OpenRouter id OpenRouter's sheet lacks is priced from its vendor's.
    if "openrouter" in types:
        types += [v for v in OPENROUTER_VENDORS if v not in types]
    sheets = await asyncio.gather(*(fetch_catalogue_models(t) for t in types))
    for provider_type, meta in zip(types, sheets):
        if meta:
            record_live_meta(provider_type, meta, rates_only=True)
    return dict(zip(types, sheets))


async def refresh_gateway_rates() -> None:
    """Fill this process's rates for every active provider type.

    For processes that price calls but must not run ``sync_all_provider_models``
    (the LLM worker, the daemon): that sync writes allow-lists and keys to
    Bifrost, and the API is the only process that may. Never raises.
    """
    from core.llm.providers.registry import attest_self_hosted
    from core.storage.connection import get_db_manager
    from core.storage.models import LLMProviderConfig

    try:
        db_manager = get_db_manager()
        if db_manager._engine is None:
            db_manager.initialize()
        with db_manager.session_scope() as session:
            rows = [
                (t, dict(c or {}))
                for t, c in session.query(
                    LLMProviderConfig.provider_type, LLMProviderConfig.config
                ).filter(LLMProviderConfig.is_active.is_(True))
            ]
        attest_self_hosted(rows)
        await record_gateway_rates(dict.fromkeys(t for t, _ in rows))
        report_recovered(logger, _RATES_OUTAGE, "Gateway rate refresh works again")
    except Exception as exc:  # noqa: BLE001
        report_outage(
            logger,
            _RATES_OUTAGE,
            "Gateway rate refresh failed, LLM calls are recorded unpriced: %s",
            exc,
        )


async def run_gateway_rates_refresher() -> None:
    """``refresh_gateway_rates`` every catalog refresh interval, the cadence the
    API's full sync keeps. Callers await the first refresh themselves, so no
    call is priced before this process holds any rates."""
    interval_s = get_settings().model_catalog_refresh_interval_s
    while interval_s > 0:
        await asyncio.sleep(interval_s)
        await refresh_gateway_rates()


async def _list_ollama_models(
    base_url: Optional[str], discovery: Any = None
) -> Optional[List[Any]]:
    """List an Ollama server's pulled models, or None if none can be reached.

    A mirrored row carries no ``base_url`` of its own, and ``fetch_ollama_models``
    then defaults to loopback — right only for a single-machine install, and
    this process is as likely to be containerised as the gateway is. So a row
    without one falls to ``OLLAMA_URL`` before that default. The catalogue and
    the row's ``default_model`` both resolve through here; reading them from
    different endpoints gave a row a servable default and an empty picker.

    A server that answers with nothing pulled has answered: only a failure to
    reach one moves on to the next candidate.
    """
    if discovery is None:
        from core.llm.providers import discovery as discovery_module

        discovery = discovery_module

    candidates: List[Optional[str]] = [base_url] if base_url else []
    configured = (get_settings().ollama_url or "").strip()
    for candidate in (configured, None):
        if candidate and candidate in candidates:
            continue
        candidates.append(candidate)

    for candidate in candidates:
        try:
            return await discovery.fetch_ollama_models(candidate, allow_loopback=True)
        except Exception as exc:  # noqa: BLE001 - try the next endpoint
            logger.warning("Could not list Ollama models at %s: %s", candidate, exc)
    return None


def chat_capable_ids(models: Optional[List[Any]]) -> List[str]:
    """Ids of the pulled ``ModelMeta`` entries that can hold a chat, in order.

    ``fetch_ollama_models`` always sets ``is_embedding`` (Ollama's capability
    array, else the name heuristic), so that flag is authoritative when
    present; ``ModelMeta`` built anywhere else may omit it, and then the same
    name heuristic decides. Nothing is re-probed here.
    """
    ids: List[str] = []
    for m in models or []:
        is_embedding = (m.capabilities or {}).get("is_embedding")
        if is_embedding is None:
            is_embedding = is_embedding_model_id(m.id)
        if not is_embedding:
            ids.append(m.id)
    return ids


async def self_hosted_chat_models(provider_type: str) -> Optional[List[str]]:
    """Chat models the self-hosted server behind ``provider_type`` serves, in order.

    None when the type fronts no self-hosted server; empty when it does and the
    server could not be listed or serves no chat model. Taking a listing's index
    0 floored a host that led with ``nomic-embed-text`` to a model Bifrost
    refuses to chat with (#1003), hence the chat filter.
    """
    if provider_type in _HOST_OWNED_CATALOGUE:
        models = await _list_ollama_models(None)
    elif provider_type == "openai" and await bifrost_custom_openai_host():
        models = await list_gateway_models(provider_type)
    elif provider_type in await bifrost_custom_providers():
        models = await list_gateway_models(provider_type)
    else:
        return None
    return chat_capable_ids(models)


_NOT_LISTED: Any = object()


async def default_model_for_provider_type(
    provider_type: str, served: Optional[List[str]] = _NOT_LISTED
) -> Optional[str]:
    """Pick the ``default_model`` a mirrored provider row should floor to.

    None when no model can be named, and the caller then skips the row: a
    default is what a bad model falls back *to*, so nothing downstream can
    correct one. A missing row self-heals on the next sync; a wrong one does
    not. ``served`` is ``self_hosted_chat_models``' answer, when the caller
    already holds it.
    """
    from core.llm.providers.registry import _FALLBACK_MODELS_BY_PROVIDER

    if served is _NOT_LISTED:
        served = await self_hosted_chat_models(provider_type)
    if served is not None:
        if not served:
            logger.warning(
                "No pulled model to floor a mirrored %s row to — leaving it "
                "unmirrored until the server can be listed",
                provider_type,
            )
            return None
        return _preferred_floor(provider_type, served)

    bootstrap = _FALLBACK_MODELS_BY_PROVIDER.get(provider_type) or ()
    if bootstrap:
        return _preferred_floor(provider_type, list(bootstrap))

    meta = await fetch_catalogue_models(provider_type)
    if meta:
        return _preferred_floor(provider_type, [m.id for m in meta])

    logger.warning(
        "No catalogue or bootstrap model for provider type %s — leaving it "
        "unmirrored",
        provider_type,
    )
    return None


_MID_TIER_MARKERS = ("flash", "mini", "haiku", "lite", "small", "nano")


def _preferred_floor(provider_type: str, ids: List[str]) -> str:
    """Which of ``ids`` a mirrored row should floor its ``default_model`` to.

    One path for both sources. The bootstrap list used to be taken at face
    value, so anthropic floored to the priciest id it declares while the
    catalogue path was busy avoiding exactly that.
    """
    for preferred in _CATALOG_DEFAULT_PREFERENCE.get(provider_type, ()):
        if preferred in ids:
            return preferred
    for marker in _MID_TIER_MARKERS:
        for candidate in ids:
            if marker in candidate.lower():
                return candidate
    return ids[0]


def sync_after_ollama_start() -> dict:
    """Push the freshly-reachable Ollama catalog into Bifrost's live config.

    Starting Ollama alone accomplishes nothing user-visible: LLM traffic is
    dispatched through Bifrost, and ``infra/docker/bifrost/config.json`` is only
    a first-boot seed (live config lives in Bifrost's SQLite). Without this the
    button "succeeds" and no Ollama model is selectable.

    Passed as the ``post_start_sync`` argument to
    ``core.platform.ollama_supervisor.start`` by a composition root — platform
    supervises the process, this decides what a running Ollama means for the
    model catalog. Awaits the sync rather than firing it off so the caller can
    report ``bifrost_synced`` truthfully. Callers run in a threadpool thread
    with no running loop; if a loop *is* running we fall back to scheduling,
    since ``asyncio.run`` would raise.
    Best-effort throughout — a Bifrost still booting must not fail the start.
    """
    import asyncio

    try:
        from core.llm.providers.registry import invalidate_model_cache

        invalidate_model_cache()
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(sync_all_provider_models())
            return {"bifrost_synced": True}
        asyncio.get_running_loop().create_task(sync_all_provider_models())
        return {"bifrost_synced": False, "bifrost_sync_scheduled": True}
    except Exception as e:  # noqa: BLE001
        logger.warning("Bifrost model sync after Ollama start did not complete: %s", e)
        return {"bifrost_synced": False, "bifrost_sync_error": str(e)}
