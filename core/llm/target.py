"""Which provider and model a run should be dispatched to.

Bifrost routes ``<provider>/<model>`` and matches a bare name to whichever
provider claims it first, so the pair has to travel together.
"""

from __future__ import annotations

import fnmatch
import functools
import logging
import re
import threading
import time
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Dict,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
)

import yaml

if TYPE_CHECKING:
    from core.llm.router.router import ProviderSpec


logger = logging.getLogger(__name__)

_substitutions_logged: Set[Tuple[str, str]] = set()
_fallbacks_logged: Set[Tuple[str, str, str]] = set()

# Vertex and Bedrock resell Claude, so this is an allowlist, not a test for
# Anthropic.
_SERVES_CLAUDE = frozenset({"anthropic", "vertex", "bedrock"})


def blank_model(value: object) -> Optional[str]:
    """A model id with surrounding whitespace removed. Blank is unset."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


# What every caller says when nothing resolves a model: chat, skills, and runs.
NO_PROVIDER_DETAIL: Dict[str, str] = {
    "code": "no_llm_provider_configured",
    "message": (
        "No LLM provider is configured. "
        "Add one in Settings › AI models, then try again."
    ),
    "settings_path": "/settings#llm-providers",
}


def provider_for(provider_id: Optional[str]):
    """Pick the provider a request should route through.

    A missing or unknown id falls back to the configured default rather than
    the Anthropic SDK, which 503s on an Ollama-only deployment.
    """
    from core.llm.router.router import get_default_provider_spec, get_provider_spec

    provider = None
    if provider_id:
        try:
            provider = get_provider_spec(provider_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("provider lookup failed for %s: %s", provider_id, exc)
            provider = None
    if provider is None:
        try:
            provider = get_default_provider_spec()
        except Exception as exc:  # noqa: BLE001
            logger.debug("default provider lookup failed: %s", exc)
            provider = None
    return provider


def model_for(
    provider,
    requested_model: Optional[str],
    fallback=None,
    component: str = "",
) -> str:
    """Model id to send: the requested one, else ``fallback``, else the provider's
    default, taking the first of them that the provider can serve.

    ``fallback`` is a model id or a ``(provider_id, model)`` pair; a pair on
    another provider is left to the gateway (``fallback_route``)."""
    model = requested_model or provider.default_model
    if can_serve(provider, model):
        return model

    if isinstance(fallback, tuple):
        fallback = fallback[1] if fallback[0] == provider.provider_id else None
    fallback = blank_model(fallback)
    if fallback and fallback != model and can_serve(provider, fallback):
        note_fallback(component, model, fallback)
        return fallback

    if model == provider.default_model:
        logger.warning(
            "Provider %s cannot serve its own default_model %s — sending it "
            "anyway; the gateway's error is the only signal left",
            provider.provider_id,
            model,
        )
        return model

    # Can fire per call; one line per pair is enough.
    if (provider.provider_id, model) not in _substitutions_logged:
        _substitutions_logged.add((provider.provider_id, model))
        logger.warning(
            "Provider %s cannot serve %s — falling back to %s",
            provider.provider_id,
            model,
            provider.default_model,
        )
    return provider.default_model


def note_fallback(component: str, model: str, fallback: str) -> None:
    """Record a call landing on a component's fallback. B12 journals changes
    only, so this is one WARNING per (component, model, fallback)."""
    key = (component, model, fallback)
    if key not in _fallbacks_logged:
        _fallbacks_logged.add(key)
        logger.warning(
            "%s: model %s is unavailable — using its fallback %s",
            component or "component",
            model,
            fallback,
        )


def component_fallback(component: str, assignments=None) -> Optional[Tuple[str, str]]:
    """``(provider_id, model)`` of the fallback on the assignment row
    ``component`` resolves to."""
    from core.llm.providers.registry import get_registry

    try:
        return get_registry().fallback_for_component(component, assignments)
    except Exception as exc:  # noqa: BLE001
        logger.debug("fallback lookup failed for %s: %s", component, exc)
        return None


def fallback_route(
    component: str, provider_type: Optional[str], model: Optional[str], assignments=None
) -> Optional[str]:
    """The component's fallback as Bifrost names it (``<provider_type>/<model>``),
    for the gateway to try when the call to ``provider_type``/``model`` fails.

    None when unset, when its provider is missing or inactive, or when it is
    the route already being called. Bifrost owns call-time failover (#1636);
    Vigil only names the alternative on each request."""
    from core.llm.router.router import get_provider_spec

    fallback = component_fallback(component, assignments)
    if fallback is None:
        return None
    try:
        # Not provider_for: an unknown row must not become the default provider.
        provider = get_provider_spec(fallback[0])
    except Exception as exc:  # noqa: BLE001
        logger.debug("fallback provider lookup failed for %s: %s", component, exc)
        provider = None
    if provider is None:
        return None
    route = f"{provider.provider_type}/{fallback[1]}"
    return None if route == f"{provider_type}/{model}" else route


def can_serve(provider, model: str) -> bool:
    """Whether ``provider`` can be expected to route ``model``.

    Without a catalogue everything but a ``claude-*`` id goes through:
    Bifrost's own error beats a silent substitution.
    """
    catalogue = _catalogue(provider)
    if catalogue is not None:
        return model in catalogue
    return not model.startswith("claude-") or provider.provider_type in _SERVES_CLAUDE


def _catalogue(provider) -> Optional[set]:
    """Model ids this provider is known to serve, or None when that isn't known."""
    try:
        from core.llm.providers.registry import catalogue_of

        cached = catalogue_of(provider.provider_id)
        return set(cached) if cached else None
    except Exception as exc:  # noqa: BLE001
        logger.debug("catalogue lookup failed for %s: %s", provider.provider_id, exc)
        return None


def resolve_dispatch(
    component: str, assignments=None
) -> Optional[Tuple["ProviderSpec", str]]:
    """The ``(provider, model)`` a component's assignment resolves to, ready to
    hand to ``LLMRouter.dispatch``. None leaves the caller its own default.

    ``assignments`` stands in for the stored rows, to resolve a change not yet saved."""
    from core.llm.providers.registry import get_registry

    try:
        resolved = get_registry().resolve_model_for_component(component, assignments)
    except Exception as exc:  # noqa: BLE001
        logger.warning("model assignment lookup failed for %s: %s", component, exc)
        return None
    if not resolved:
        return None

    provider_id, model_id = resolved
    provider = provider_for(provider_id)
    if provider is None:
        logger.warning(
            "%s resolves to provider %s, which has no row", component, provider_id
        )
        return None
    return provider, model_for(
        provider, model_id, component_fallback(component, assignments), component
    )


def resolve_component(component: str, assignments=None) -> Optional[Tuple[str, str]]:
    """The ``(provider_type, model)`` a component's assignment resolves to.

    ``provider_type`` because the row id means nothing to Bifrost. None leaves
    the caller its own default.
    """
    resolved = resolve_dispatch(component, assignments)
    if resolved is None:
        return None
    provider, model = resolved
    return provider.provider_type, model


class ModelChoiceRefused(ValueError):
    """A run's named model is not one this site can dispatch to; says why."""


def check_model_choice(choice: Any) -> Dict[str, str]:
    """A model a caller named for one hunt, checked against the configured providers.

    Returns ``{provider, provider_type, model[, effort]}`` (``provider`` is the row
    id). Raises ModelChoiceRefused when the provider is not an active configured one
    or its catalogue does not list the model. Never ``provider_for``: an unknown id
    must be refused, not become the default provider.
    """
    from core.llm.defaults import EFFORT_LEVELS
    from core.llm.providers.registry import is_chat_model
    from core.llm.router.router import get_provider_spec

    if not isinstance(choice, dict):
        raise ModelChoiceRefused("A model choice names a provider and a model")
    provider_id = blank_model(choice.get("provider"))
    model = blank_model(choice.get("model"))
    effort = blank_model(choice.get("effort"))
    if not provider_id or not model:
        raise ModelChoiceRefused("A model choice names a provider and a model")
    if effort is not None and effort not in EFFORT_LEVELS:
        raise ModelChoiceRefused(
            f"Effort {effort!r} is not one of {', '.join(EFFORT_LEVELS)}"
        )
    try:
        provider = get_provider_spec(provider_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("provider lookup failed for %s: %s", provider_id, exc)
        provider = None
    if provider is None:
        raise ModelChoiceRefused(
            f"{provider_id} is not an active provider configured in Settings › AI models"
        )
    if not can_serve(provider, model) or not is_chat_model(
        provider.provider_type, model
    ):
        raise ModelChoiceRefused(
            f"Provider {provider_id} does not list the model {model}"
        )
    return {
        "provider": provider_id,
        "provider_type": provider.provider_type,
        "model": model,
        **({"effort": effort} if effort else {}),
    }


def choice_route(choice: Optional[Dict[str, Any]]) -> Optional[str]:
    """A checked model choice as Bifrost names it, ``<provider_type>/<model>``."""
    if not choice:
        return None
    return f"{choice['provider_type']}/{choice['model']}"


def resolve_effort(component: str) -> Optional[str]:
    """The reasoning effort set on a component's assignment, or None for the
    model's own default."""
    from core.llm.providers.registry import get_registry

    try:
        return get_registry().effort_for_component(component)
    except Exception as exc:  # noqa: BLE001
        logger.warning("effort lookup failed for %s: %s", component, exc)
        return None


# ---- route profiles (#6328) --------------------------------------------------
# The request shapes a gateway route takes: the site layer (one system_config
# document an admin writes, never an upgrade) over route_profiles.yaml (the
# shipped layer) over the default.

_PROFILE_FILE = Path(__file__).with_name("route_profiles.yaml")

# The site layer's one system_config document: {"entries": [<entry>, ...]}, each
# entry in the shipped file's format.
SITE_KEY = "route_profiles.site"
_SITE_TTL = 15.0  # seconds a read is reused; a write in this process drops it
_SITE_RETRY = 5.0  # a failed read is tried again sooner

# Each kind's allowed values, the default first.
PROFILE_KINDS: Dict[str, Tuple[Any, ...]] = {
    "structured_answer": ("schema", "tool", "prompt"),
    "forced_tool": ("tool_choice", "only_tool", "prompt"),
    "answer_tools": ("tool_choice_none", "tools_offered"),
    "output_cap": ("max_tokens", "max_completion_tokens"),
    "effort": ("none", "reasoning", "output_config", "reasoning_effort"),
    "cache_marker": (False, True),
    "thinking_flag": (False, True),
}


class RouteProfileError(ValueError):
    """A route profile does not follow the profile format."""


def _specificity(pattern: str) -> Tuple[int, int]:
    """One model beats any glob; a glob with more literal characters beats one
    with fewer; ``*`` (every model) comes last."""
    if not any(c in pattern for c in "*?["):
        return (2, len(pattern))
    return (1, sum(c not in "*?[]" for c in pattern))


def _matches(entry: Dict[str, Any], provider: str, name: str) -> bool:
    return entry["provider"] == provider and fnmatch.fnmatchcase(name, entry["model"])


def _resolve(
    provider: str, name: str, layers: Sequence[Tuple[Sequence[Dict[str, Any]], str]]
) -> Dict[str, Any]:
    """A route's profile from ``(entries, layer name)`` pairs, the first layer
    that declares a kind winning it, then the default."""
    profile: Dict[str, Any] = {
        kind: {"value": values[0], "layer": "default"}
        for kind, values in PROFILE_KINDS.items()
    }
    taken: Set[str] = set()
    for entries, layer in layers:
        for entry in entries:
            if not _matches(entry, provider, name):
                continue
            for kind, shape in entry["shapes"].items():
                if kind not in taken:
                    taken.add(kind)
                    profile[kind] = {**shape, "layer": layer}
    return profile


def literal_name(pattern: str) -> str:
    """A model name ``pattern`` matches: its wildcards dropped."""
    return (
        re.sub(r"\[([^\]])[^\]]*\]", r"\1", pattern).replace("*", "").replace("?", "x")
    )


def _refuse_contradictions(
    entries: Sequence[Dict[str, Any]],
    beneath: Sequence[Dict[str, Any]],
    source: str,
) -> None:
    """Refuse a route that would declare both the thinking flag and an effort
    placement, since Python would send two contradicting reasoning fields.

    Judged on each route's effective profile (``entries`` winning per kind over
    ``beneath``), not the union of both layers, so an entry may loosen what the
    layer beneath declared. Overlapping patterns can land on one route, so each
    pattern, its wildcard-free name and each pair of them joined is tried."""
    for provider in {e["provider"] for e in (*entries, *beneath)}:
        models = [e["model"] for e in (*entries, *beneath) if e["provider"] == provider]
        lits = [literal_name(m) for m in models]
        names = dict.fromkeys(
            [*models, *lits, *(a + b for a in lits for b in lits if a != b)]
        )
        for name in names:
            p = _resolve(
                provider, name.lower(), [(entries, "site"), (beneath, "shipped")]
            )
            if p["thinking_flag"]["value"] is True and p["effort"]["value"] != "none":
                raise RouteProfileError(
                    f"{source}: the route {provider}/{name} would declare both the "
                    "thinking flag and an effort placement, which would send two "
                    "contradicting reasoning fields"
                )


def _load_profiles(
    text: str, source: str, beneath: Sequence[Dict[str, Any]] = ()
) -> List[Dict[str, Any]]:
    """Entries from profile text, checked against the format. ``beneath`` is the
    layer these entries will sit over, for the rule that spans both."""
    try:
        raw = yaml.safe_load(text) or []
    except yaml.YAMLError as exc:
        raise RouteProfileError(f"{source}: not readable as YAML: {exc}") from None
    return _parse_profiles(raw, source, beneath)


def _parse_profiles(
    raw: Any, source: str, beneath: Sequence[Dict[str, Any]] = ()
) -> List[Dict[str, Any]]:
    if not isinstance(raw, list):
        raise RouteProfileError(f"{source}: the top level must be a list of entries")
    entries: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    for i, entry in enumerate(raw):
        where = f"{source}[{i}]"
        if not isinstance(entry, dict) or set(entry) - {"provider", "model", "shapes"}:
            raise RouteProfileError(f"{where}: an entry has provider, model and shapes")
        provider, model, shapes = (
            entry.get("provider"),
            entry.get("model"),
            entry.get("shapes"),
        )
        if not isinstance(provider, str) or not provider.strip():
            raise RouteProfileError(f"{where}: provider must be a name")
        if not isinstance(model, str) or not model.strip():
            raise RouteProfileError(f"{where}: model must be a model id or pattern")
        if not isinstance(shapes, dict) or not shapes:
            raise RouteProfileError(f"{where}: shapes must declare at least one kind")
        # Provider names match exactly, as Bifrost's do; models case-insensitively.
        key = (provider.strip(), model.strip().lower())
        if key in seen:
            raise RouteProfileError(f"{where}: {provider}/{model} is declared twice")
        seen.add(key)
        declared: Dict[str, Dict[str, Any]] = {}
        for kind, shape in shapes.items():
            if kind not in PROFILE_KINDS:
                raise RouteProfileError(f"{where}: unknown kind {kind!r}")
            if not isinstance(shape, dict) or set(shape) != {"value", "claim"}:
                raise RouteProfileError(
                    f"{where}.{kind}: a shape has a value and a claim"
                )
            value, claim = shape["value"], shape["claim"]
            # `type(...) is` so True never passes for a string kind's value.
            if not any(
                type(value) is type(v) and value == v for v in PROFILE_KINDS[kind]
            ):
                raise RouteProfileError(
                    f"{where}.{kind}: {value!r} is not one of "
                    f"{', '.join(map(str, PROFILE_KINDS[kind]))}"
                )
            if not isinstance(claim, str) or not claim.strip():
                raise RouteProfileError(f"{where}.{kind}: the claim must say why")
            declared[kind] = {"value": value, "claim": claim.strip()}
        entries.append({"provider": key[0], "model": key[1], "shapes": declared})
    # Most specific first, so the first match per kind wins.
    entries.sort(key=lambda e: _specificity(e["model"]), reverse=True)
    _refuse_contradictions(entries, beneath, source)
    return entries


@functools.lru_cache(maxsize=1)
def _shipped_profiles() -> Tuple[Dict[str, Any], ...]:
    path = _PROFILE_FILE
    return tuple(_load_profiles(path.read_text(encoding="utf-8"), path.name))


def parse_site_text(text: str) -> List[Dict[str, Any]]:
    """The site layer's entries from profile text, or RouteProfileError saying why not.
    The format check runs over the combination with the shipped layer."""
    return _load_profiles(text, "site layer", _shipped_profiles())


def check_site_entries(raw: Any) -> List[Dict[str, Any]]:
    """The same check for entries already parsed (a set or promote merged into the document)."""
    return _parse_profiles(raw, "site layer", _shipped_profiles())


def site_text(entries: Sequence[Dict[str, Any]]) -> str:
    """The site layer as profile text, as the editor shows it."""
    return yaml.safe_dump(list(entries), sort_keys=False) if entries else ""


class SiteLayer(NamedTuple):
    entries: Tuple[Dict[str, Any], ...]
    # Why the layer could not be used; entries are then empty and routes run on
    # shipped and default.
    error: Optional[str]
    at: float


_site: Optional[SiteLayer] = None
_site_lock = threading.Lock()


def drop_site_cache() -> None:
    """The next read goes to the database (after a write in this process)."""
    global _site
    _site = None


def site_layer(fresh: bool = False) -> SiteLayer:
    """The site layer, read through a short cache. A failed read, or a stored
    document the format now refuses, leaves ``error`` set and no entries."""
    global _site
    held = _site
    if (
        not fresh
        and held
        and time.monotonic() - held.at < (_SITE_RETRY if held.error else _SITE_TTL)
    ):
        return held
    with _site_lock:
        held = _site
        if (
            not fresh
            and held
            and time.monotonic() - held.at < (_SITE_RETRY if held.error else _SITE_TTL)
        ):
            return held
        try:
            from core.storage.config_service import ConfigService

            # read_system_config raises on a failed read; "not set" is None.
            doc = ConfigService().read_system_config(SITE_KEY)
            raw = (doc or {}).get("entries", [])
            held = SiteLayer(
                tuple(_parse_profiles(raw, "site layer", _shipped_profiles())),
                None,
                time.monotonic(),
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("site route profiles unreadable, using shipped: %s", exc)
            why = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
            held = SiteLayer((), why, time.monotonic())
        _site = held
        return held


def route_profile(
    provider_type: Optional[str],
    model: Optional[str],
    site: Optional[SiteLayer] = None,
) -> Dict[str, Any]:
    """The effective profile for the route ``<provider_type>/<model>``: every kind,
    each saying its value and the layer it came from (site, shipped or default).
    ``site`` stands in for the cached site layer."""
    site = site or site_layer()
    return _resolve(
        (provider_type or "").strip(),
        (model or "").strip().lower(),
        [(site.entries, "site"), (_shipped_profiles(), "shipped")],
    )


def shipped_profile(
    provider_type: Optional[str], model: Optional[str]
) -> Dict[str, Any]:
    """The route's profile from the shipped layer alone, to show beside a site entry."""
    return _resolve(
        (provider_type or "").strip(),
        (model or "").strip().lower(),
        [(_shipped_profiles(), "shipped")],
    )


def entry_matches(entry: Dict[str, Any], provider_type: str, model: str) -> bool:
    return _matches(entry, provider_type.strip(), model.strip().lower())
