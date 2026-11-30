"""How the investigation model in force is priced, for the reports that state spend."""

from __future__ import annotations

import logging
from typing import Optional

from sqlalchemy.orm import Session

from core.llm.providers.registry import _SELF_HOSTED_TYPES, get_registry
from core.storage.models import LLMProviderConfig

logger = logging.getLogger(__name__)


def model_price(session: Session) -> tuple[str, Optional[str]]:
    """``(pricing_source, provider_type)``: exact, zero or unknown."""
    try:
        resolved = get_registry().resolve_model_for_component("investigation")
        if resolved is None:
            return "unknown", None
        provider_id, model_id = resolved
        row = session.get(LLMProviderConfig, provider_id)
        provider_type = row.provider_type if row is not None else None
        if not provider_type:
            return "unknown", None
        return get_registry().get_pricing_source(model_id, provider_type), provider_type
    except Exception as exc:  # noqa: BLE001 - an unread price is not $0
        logger.error("could not read the model price: %s", type(exc).__name__)
        return "unknown", None


def is_local(provider_type: Optional[str]) -> bool:
    return provider_type == "ollama" or (
        provider_type is not None and provider_type in _SELF_HOSTED_TYPES
    )
