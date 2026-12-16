"""Mirror Bifrost's providers into ``llm_provider_configs``.

Bifrost's config store holds the credentials and does the routing, but the rest
of Vigil indexes providers by ``llm_provider_configs`` row: the model picker
aggregates over those rows (``ModelRegistry.list_available_models``),
``ai_model_configs.provider_id`` FKs to one, and ``get_provider_spec`` resolves
dispatch through one. Two-store readiness (#761) taught the setup gate to read
Bifrost directly, but only the gate — so a key added in Bifrost alone put a
checkmark on the first setup step and left every surface past it reading a
table nothing had written: an empty picker, no assignment savable, no spec to
dispatch through.

A mirror row closes that. It is an index entry, not a second config: no
``api_key_ref`` (Bifrost holds the secret) and no ``base_url`` (the gateway
owns routing). One row per provider *type*, which is all the dispatch path
reads off it — Bifrost load-balances the keys within a provider itself.

Rows are written from two places, both of which converge on the same state:
the config proxy on an accepted key write, provider create or provider delete
(``services/api/routers/bifrost_config``), and ``reconcile_all`` on every catalogue sync, which backfills providers that
were configured before this existed.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any, Dict, List, Optional

import httpx

from core.config import get_settings
from core.llm.bifrost.auth import management_auth
from core.llm.outage import report_outage, report_recovered
from core.llm.residency import gateway_provider_residency

logger = logging.getLogger(__name__)

_UNREACHABLE = "bifrost-mirror-unreachable"

_TIMEOUT = 10.0

_MIRROR_PREFIX = "bifrost-"

# Bifrost reports two different things as ``list_models_failed``: a credential
# it rejected ("API key is invalid.") and one it could not check at all. Nothing
# in the status separates them, so both discriminators below are allowlists.
#
# Vertex cannot be list-verified under any auth Vigil offers: under an API key
# Bifrost refuses before trying, and under a service account or ADC the listing
# demands a quota project the gateway does not send while ``generateContent`` on
# the same credential works. The check is broken, not the credential — the same
# conclusion ``_UNMANAGED_PROVIDER_TYPES`` in admin.py reaches about vertex's
# catalogue. An express (API-key) key is therefore probed with a real call,
# pinned to that key (see ``_express_verdict``). A provider that CAN be listed
# and failed stays a real failure. A service-account key stays unverifiable:
# the probe only speaks for an API key.
#
# This module is the ONLY implementation. The console and scripts/reset-setup.sh
# used to restate it in TypeScript and in bash-embedded Python; all three drifted
# the moment vertex's second failure mode turned up, so both now read the verdict
# from ``GET /api/bifrost/routability`` (services/api/routers/bifrost_config.py).
_UNVERIFIABLE_PROVIDERS = frozenset({"vertex"})
_LIST_UNSUPPORTED = re.compile(r"not supported for list models", re.I)


def _list_check_unavailable(provider: Optional[str], description: str) -> bool:
    if provider and provider in _UNVERIFIABLE_PROVIDERS:
        return True
    return bool(_LIST_UNSUPPORTED.search(description))


def _cred_from_env(key: Dict[str, Any]) -> bool:
    """True when the credential points at an env var rather than being set.

    A first-boot seed's keys reference ``env.ANTHROPIC_API_KEY`` and friends,
    which on a fresh install are unset. Mirroring those would offer providers
    that cannot route and would green the setup step for an install nobody has
    configured — exactly what #761 exists to prevent.

    Bifrost >= 1.6 serialises a credential as ``{"value", "ref", "type"}``
    (``type`` is ``env`` or ``vault``); older gateways sent
    ``{"env_var", "from_env"}``. Both shapes are honoured. A reference alone is
    not enough: a *resolved* env credential comes back with a masked, non-empty
    ``value`` (Ollama's ``http***1434`` URL), and that emptiness is the only
    thing separating a placeholder from a working env-backed key.
    """
    for candidate in (
        key.get("value"),
        (key.get("vertex_key_config") or {}).get("auth_credentials"),
    ):
        if isinstance(candidate, dict) and _is_unresolved_ref(candidate):
            return True
    return False


def _is_unresolved_ref(cred: Dict[str, Any]) -> bool:
    ref = cred.get("ref")
    referenced = (
        cred.get("type") in ("env", "vault")
        or (isinstance(ref, str) and ref.startswith(("env.", "vault.")))
        or bool(cred.get("from_env"))
    )
    return referenced and not cred.get("value")


def key_is_routable(key: Dict[str, Any], provider: Optional[str] = None) -> bool:
    """True when a Bifrost key can actually route.

    ``success`` means Bifrost verified the credential upstream. Absent or
    ``unknown`` means it has not checked; an unlistable auth type means it never
    will. Both of those are taken on trust — there is no signal to be had — so a
    wrong credential fails on first use rather than here.
    """
    if not key.get("enabled", True):
        return False
    status = key.get("status")
    if status == "success":
        return True
    if not status or status == "unknown":
        return not _cred_from_env(key)
    if status == "list_models_failed" and _list_check_unavailable(
        provider, key.get("description") or ""
    ):
        return not _cred_from_env(key)
    return False


def _mirror_id(provider: str) -> str:
    return f"{_MIRROR_PREFIX}{provider}"


def _session_scope():
    from core.storage.connection import get_db_manager

    db = get_db_manager()
    if db._engine is None:
        db.initialize()
    return db.session_scope()


def _upsert_row(
    provider: str, default_model: str, servable: Optional[set] = None
) -> None:
    from core.storage.models import LLMProviderConfig

    with _session_scope() as session:
        row = session.get(LLMProviderConfig, _mirror_id(provider))
        if row is not None:
            row.is_active = True
            # Otherwise left alone: an operator may have retitled the row or
            # chosen its default_model, and re-adding a key must not stamp over
            # that. But a default the provider no longer serves is not a choice
            # -- an `ollama rm` of that model 404s every call that names none.
            if servable and row.default_model not in servable:
                logger.info(
                    "Mirror row %s defaulted to %s, which %s no longer serves — "
                    "moving it to %s",
                    _mirror_id(provider),
                    row.default_model,
                    provider,
                    default_model,
                )
                row.default_model = default_model
            return
        # ``llm_provider_default_per_type`` is unique on provider_type where
        # is_default, so claim the default only when the type has none.
        has_default = (
            session.query(LLMProviderConfig)
            .filter(
                LLMProviderConfig.provider_type == provider,
                LLMProviderConfig.is_default.is_(True),
            )
            .first()
            is not None
        )
        session.add(
            LLMProviderConfig(
                provider_id=_mirror_id(provider),
                provider_type=provider,
                name=f"{provider} (via Bifrost)",
                default_model=default_model,
                is_active=True,
                is_default=not has_default,
                config={"managed_by": "bifrost"},
            )
        )
        logger.info(
            "Mirrored Bifrost provider %s as %s (default_model=%s)",
            provider,
            _mirror_id(provider),
            default_model,
        )


def _deactivate_row(provider: str) -> None:
    """Retire the mirror once its provider has no routable key left.

    Deactivated, not deleted: ``ai_model_configs.provider_id`` is ON DELETE
    RESTRICT, so a row a component is still assigned to cannot be removed at
    all. ``is_active = False`` drops it from the picker and from the catalogue
    sync, which is the honest state either way.
    """
    from core.storage.models import LLMProviderConfig

    with _session_scope() as session:
        row = session.get(LLMProviderConfig, _mirror_id(provider))
        if row is not None and row.is_active:
            row.is_active = False
            logger.info("Retired mirror row %s — no routable key", _mirror_id(provider))


async def _get(path: str) -> Any:
    url = f"{get_settings().bifrost_url.rstrip('/')}/api/{path}"
    async with httpx.AsyncClient(timeout=_TIMEOUT, auth=management_auth()) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        return resp.json()


def is_key_less(provider_doc: Dict[str, Any]) -> bool:
    """True for a custom provider declared ``is_key_less``: its host takes no
    credential, so the absence of a key is not what keeps it from routing."""
    return bool((provider_doc.get("custom_provider_config") or {}).get("is_key_less"))


async def _routable_keys(provider: str) -> List[Dict[str, Any]]:
    keys = (await _get(f"providers/{provider}/keys")).get("keys") or []
    return [k for k in keys if key_is_routable(k, provider)]


def _bedrock_alias_ids(keys: List[Dict[str, Any]]) -> List[str]:
    """Offer configured profile aliases instead of guessing from foundation IDs.

    The console writes literal allow-list entries (or "*"). The assignment
    picker uses the alias name, not the profile resource ID sent to AWS.
    """
    from core.llm.providers.registry import is_chat_model

    ids: Dict[str, None] = {}
    for key in keys:
        if not key_is_routable(key, "bedrock"):
            continue
        allowed = {m.lower() for m in key.get("models") or []}
        denied = {m.lower() for m in key.get("blacklisted_models") or []}
        for alias in key.get("aliases") or {}:
            name = alias.lower()
            if (
                ("*" in allowed or name in allowed)
                and "*" not in denied
                and name not in denied
                and is_chat_model("bedrock", alias)
            ):
                ids[alias] = None
    return list(ids)


async def bedrock_alias_ids() -> List[str]:
    return _bedrock_alias_ids(await _routable_keys("bedrock"))


async def _provider_routable(provider_doc: Dict[str, Any]) -> bool:
    return is_key_less(provider_doc) or bool(await _routable_keys(provider_doc["name"]))


async def _apply(provider: str, *, routable: bool) -> None:
    if not routable:
        await asyncio.to_thread(_deactivate_row, provider)
        return
    from core.llm.bifrost.admin import (
        default_model_for_provider_type,
        self_hosted_chat_models,
    )

    if provider == "bedrock":
        served = await bedrock_alias_ids() or None
    else:
        served = await self_hosted_chat_models(provider)
    default_model = await default_model_for_provider_type(provider, served)
    if not default_model:
        logger.warning(
            "Not mirroring provider %s — no servable default_model to floor it to",
            provider,
        )
        return
    # The operator can remove profiles or self-hosted models. Don't floor to
    # a route that is no longer advertised.
    servable = set(served) if served else None
    await asyncio.to_thread(_upsert_row, provider, default_model, servable)


async def sync_provider(provider: str) -> None:
    """Bring one provider's mirror row in step with its Bifrost keys.

    Best-effort: a key write Bifrost has accepted must not be undone by
    bookkeeping. It does need a log line, because the symptom downstream is an
    empty model picker with nothing else to go on.
    """
    try:
        try:
            doc = await _get(f"providers/{provider}")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
            doc = None  # deleted in Bifrost: its row goes with it
        routable = doc is not None and await _provider_routable(doc)
        await _apply(provider, routable=routable)
    except Exception as exc:  # noqa: BLE001 - never fail an accepted write
        logger.warning("Could not mirror provider row for %s: %s", provider, exc)


async def reconcile_all() -> Optional[Dict[str, bool]]:
    """Mirror every Bifrost provider, backfilling ones configured earlier.

    Returns the per-provider routable verdict, or None when Bifrost could not
    be reached. Best-effort throughout — this rides on the catalogue sync and
    must never fail it.
    """
    try:
        providers = (await _get("providers")).get("providers") or []
    except Exception as exc:  # noqa: BLE001
        report_outage(
            logger,
            _UNREACHABLE,
            "Mirror reconcile skipped — Bifrost unreachable: %s",
            exc,
        )
        return None
    report_recovered(logger, _UNREACHABLE, "Bifrost reachable for mirror reconcile")

    verdicts: Dict[str, bool] = {}
    for p in providers:
        name = p.get("name")
        if not name:
            continue
        try:
            routable = await _provider_routable(p)
            await _apply(name, routable=routable)
            verdicts[name] = routable
        except Exception as exc:  # noqa: BLE001
            logger.warning("Mirror reconcile failed for %s: %s", name, exc)
    return verdicts


# Health labels the console renders beside a key. Derived here rather than in the
# browser so the "could not check" / "was refused" split — the distinction that
# needed fixing twice in one afternoon — has a single implementation.
HEALTH_HEALTHY = "healthy"
HEALTH_UNVERIFIED = "unverified"
HEALTH_UNVERIFIABLE = "unverifiable"
HEALTH_REJECTED = "rejected"
HEALTH_DISABLED = "disabled"
# A first-boot seed whose credential still points at an unset env var
# (``_cred_from_env``): nothing was ever configured here, which the console
# tells apart from a key it should show as unverified or rejected.
HEALTH_PLACEHOLDER = "placeholder"
# The express probe did not run (network, gateway down, timeout, or a pin
# that did not land on this key). Not a claim that the key is good.
HEALTH_NOT_CHECKED = "not_checked"

# Shown as the title of the Not checked chip. One sentence, no claim the key works.
NOT_CHECKED_TITLE = "Couldn't reach Vertex to check this key."

# Bifrost v2.2.1 pins one request to one stored key with ``x-bf-api-key-id``.
# ``POST /v1/responses/input_tokens`` is count_tokens (free; not a generate)
# and the response names the key that answered, so another key cannot stand in.
# Express keys only reach Gemini models, so the model is a Gemini one.
_PROBE_MODEL = "vertex/gemini-2.5-flash"
_PROBE_TTL_S = 600.0
_PROBE_TIMEOUT_S = 10.0
_REASON_LIMIT = 140
_INVALID_KEY = re.compile(
    r"api key not valid|invalid(?: api)? key|unauthenticated|permission denied",
    re.I,
)

# key id -> (monotonic time, verdict). A write drops the entry; see
# ``invalidate_express_probe``.
_express_probe_cache: Dict[str, tuple] = {}
_express_probe_locks: Dict[str, asyncio.Lock] = {}


def _secret_text(value: Any) -> str:
    if isinstance(value, dict):
        text = value.get("value")
        return text if isinstance(text, str) else ""
    return value if isinstance(value, str) else ""


def is_express_api_key(key: Dict[str, Any]) -> bool:
    """A Vertex key whose credential is an API key, not a service account.

    Bifrost picks the mode by whether ``value`` is set. A service account
    lives in ``vertex_key_config.auth_credentials`` and leaves ``value`` empty.
    """
    auth = _secret_text((key.get("vertex_key_config") or {}).get("auth_credentials"))
    if auth:
        return False
    return bool(_secret_text(key.get("value")))


def invalidate_express_probe(key_id: str) -> None:
    """Drop a cached probe. A key edit must not keep the previous verdict."""
    _express_probe_cache.pop(key_id, None)


def _probe_not_checked() -> Dict[str, Any]:
    # Routable, as an unverifiable key with a resolved credential already is:
    # the probe produced no evidence either way, so a missing network must not
    # take a previously trusted key out of rotation.
    return {
        "health": HEALTH_NOT_CHECKED,
        "routable": True,
        "description": NOT_CHECKED_TITLE,
    }


def _short_reason(message: str) -> str:
    text = " ".join(message.split())
    if not text:
        return "Vertex rejected this key."
    if len(text) <= _REASON_LIMIT:
        return text
    return text[: _REASON_LIMIT - 1].rstrip() + "…"


def _probe_message(payload: Any) -> str:
    if not isinstance(payload, dict):
        return ""
    err = payload.get("error")
    if isinstance(err, dict):
        message = err.get("message")
        return message if isinstance(message, str) else ""
    return ""


def _routing(payload: Any) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    extra = payload.get("extra_fields")
    if not isinstance(extra, dict):
        return {}
    info = extra.get("routing_info")
    return info if isinstance(info, dict) else {}


def classify_probe(response: httpx.Response, key_name: str) -> Dict[str, Any]:
    """Healthy, rejected, or not checked, from one pinned countTokens response."""
    try:
        payload = response.json()
    except ValueError:
        payload = {}
    routed = _routing(payload)
    provider = routed.get("provider")
    answered = routed.get("key")
    if isinstance(provider, str) and provider and provider != "vertex":
        return _probe_not_checked()
    if isinstance(answered, str) and answered and key_name and answered != key_name:
        return _probe_not_checked()
    message = _probe_message(payload)
    if response.status_code == 200 and not message:
        return {"health": HEALTH_HEALTHY, "routable": True, "description": None}
    if response.status_code in (401, 403) or _INVALID_KEY.search(message):
        return {
            "health": HEALTH_REJECTED,
            "routable": False,
            "description": _short_reason(message),
        }
    return _probe_not_checked()


async def _post_count_tokens(key_id: str) -> httpx.Response:
    """countTokens through Bifrost, pinned to ``key_id``.

    No admin credential: inference does not require one. The provider key
    stays in Bifrost; this request never carries it and nothing here logs
    the response body, which can echo upstream detail.
    """
    url = f"{get_settings().bifrost_url.rstrip('/')}/v1/responses/input_tokens"
    async with httpx.AsyncClient(timeout=_PROBE_TIMEOUT_S) as client:
        return await client.post(
            url,
            json={"model": _PROBE_MODEL, "input": "hi"},
            headers={"x-bf-api-key-id": key_id},
        )


async def _express_verdict(key: Dict[str, Any]) -> Dict[str, Any]:
    """Cached probe for one express key. A hit within the TTL does not call out."""
    key_id = key.get("id") or ""
    lock = _express_probe_locks.setdefault(key_id, asyncio.Lock())
    async with lock:
        now = time.monotonic()
        hit = _express_probe_cache.get(key_id)
        if hit is not None and now - hit[0] < _PROBE_TTL_S:
            return hit[1]
        try:
            response = await _post_count_tokens(key_id)
        except httpx.HTTPError:
            verdict = _probe_not_checked()
        else:
            verdict = classify_probe(response, key.get("name") or "")
        _express_probe_cache[key_id] = (time.monotonic(), verdict)
        return verdict


def key_health(key: Dict[str, Any], provider: Optional[str] = None) -> str:
    """One of the ``HEALTH_*`` labels for a key's Bifrost status."""
    if not key.get("enabled", True):
        # Its credential may be perfectly good; the key still routes nothing,
        # and badging it Healthy beside routable=false read as a contradiction.
        return HEALTH_DISABLED
    status = key.get("status")
    if status == "success":
        return HEALTH_HEALTHY
    if _cred_from_env(key):
        return HEALTH_PLACEHOLDER
    if not status or status == "unknown":
        return HEALTH_UNVERIFIED
    if status == "list_models_failed" and _list_check_unavailable(
        provider, key.get("description") or ""
    ):
        return HEALTH_UNVERIFIABLE
    return HEALTH_REJECTED


async def routability() -> Dict[str, Any]:
    """Every consumer's answer to "can this key route?", computed once.

    Shaped for a single round trip: the console needs a per-key verdict to badge
    the settings table, the setup gate needs only "is any provider routable",
    and the reset script needs both. A provider whose keys cannot be listed is
    reported as not routable rather than omitted, so a caller never has to tell
    "no keys" apart from "could not ask".
    """
    providers = (await _get("providers")).get("providers") or []
    key_verdicts: Dict[str, Any] = {}
    provider_verdicts: Dict[str, bool] = {}
    # Where each provider's calls go. Server-side objects carrying addresses;
    # path_health.routability_body hands out only their public form.
    residency: Dict[str, Any] = {}

    for p in providers:
        name = p.get("name")
        if not name:
            continue
        try:
            keys = (await _get(f"providers/{name}/keys")).get("keys") or []
        except Exception as exc:  # noqa: BLE001 - one provider must not fail all
            logger.warning("Routability: could not list keys for %s: %s", name, exc)
            provider_verdicts[name] = is_key_less(p)
            residency[name] = gateway_provider_residency(p, None)
            continue
        residency[name] = gateway_provider_residency(p, keys)
        routable_here = is_key_less(p)
        for k in keys:
            key_id = k.get("id")
            # An express key's list status cannot tell a bad key from a good
            # one. The probe can. Anything else keeps the list verdict.
            if (
                name == "vertex"
                and key_id
                and k.get("enabled", True)
                and is_express_api_key(k)
                and not _cred_from_env(k)
            ):
                probed = await _express_verdict(k)
                verdict = probed["routable"]
                health = probed["health"]
                description = probed["description"]
            else:
                verdict = key_is_routable(k, name)
                health = key_health(k, name)
                description = k.get("description") or None
            routable_here = routable_here or verdict
            if key_id:
                key_verdicts[key_id] = {
                    "provider": name,
                    "routable": verdict,
                    "health": health,
                    "description": description,
                }
        provider_verdicts[name] = routable_here

    return {
        "providers": provider_verdicts,
        "keys": key_verdicts,
        "residency": residency,
    }
