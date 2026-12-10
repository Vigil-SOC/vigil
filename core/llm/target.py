"""Which provider and model a run should be dispatched to.

Bifrost routes ``<provider>/<model>`` and matches a bare name to whichever
provider claims it first, so the pair has to travel together.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Dict, Optional, Set, Tuple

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
    fallback: Optional[str] = None,
    component: str = "",
) -> str:
    """Model id to send: the requested one, else ``fallback``, else the provider's
    default, taking the first of them that the provider can serve."""
    model = requested_model or provider.default_model
    if can_serve(provider, model):
        return model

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


def component_fallback(component: str, assignments=None) -> Optional[str]:
    """The fallback model of the assignment row ``component`` resolves to."""
    from core.llm.providers.registry import get_registry

    try:
        return get_registry().fallback_for_component(component, assignments)
    except Exception as exc:  # noqa: BLE001
        logger.debug("fallback lookup failed for %s: %s", component, exc)
        return None


def can_serve(provider, model: str) -> bool:
    """Whether ``provider`` can be expected to route ``model``.

    Without a catalogue everything but a ``claude-*`` id goes through:
    Bifrost's own error beats a silent substitution.
    """
    catalogue = _catalogue(provider)
    if catalogue is not None:
        return model in catalogue
    return not model.startswith("claude-") or provider.provider_type in _SERVES_CLAUDE


def first_servable(provider, candidates) -> Optional[str]:
    """The first non-blank candidate ``provider`` can serve, else None."""
    return next((c for c in candidates if c and can_serve(provider, c)), None)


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


def resolve_effort(component: str) -> Optional[str]:
    """The reasoning effort set on a component's assignment, or None for the
    model's own default."""
    from core.llm.providers.registry import get_registry

    try:
        return get_registry().effort_for_component(component)
    except Exception as exc:  # noqa: BLE001
        logger.warning("effort lookup failed for %s: %s", component, exc)
        return None
