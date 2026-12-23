"""One-shot completions on whichever provider Settings assigns.

For drafting features (workflow, agent and integration generators) that only
need text back, on any provider rather than Anthropic only. This resolves the
component's assignment with ``resolve_dispatch`` and sends the call through
``LLMRouter`` like condensing and hunt claims do.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

NOT_CONFIGURED = "No AI provider is configured. Add one in Settings → AI."


class NoProviderConfigured(Exception):
    """Nothing is assigned to the component and no default provider is active."""


CUT_SHORT = "The model's reply was cut short before it finished; nothing was used."


class ReplyCutShort(Exception):
    """The model stopped at its output limit, so its reply is incomplete."""


async def complete(
    *,
    message: str,
    system_prompt: Optional[str] = None,
    context: Optional[List[Dict[str, Any]]] = None,
    max_tokens: int = 4096,
    component: str = "chat_default",
    caller: str = "oneshot",
    served: Optional[str] = None,
) -> str:
    """The model's text reply. Raises ``NoProviderConfigured`` when nothing can
    serve ``component`` and ``ReplyCutShort`` when the reply hit ``max_tokens``;
    dispatch errors propagate to the caller. ``caller`` and
    ``served`` go on the call's ``llm_interaction_logs`` row."""
    from core.llm.router.router import LLMRouter
    from core.llm.target import fallback_route, resolve_dispatch, resolve_effort

    # The assignment lookup reads the database; keep it off the event loop
    # so the API answers while a draft is written (#3180).
    resolved = await asyncio.to_thread(resolve_dispatch, component)
    if resolved is None:
        raise NoProviderConfigured(NOT_CONFIGURED)
    provider, model = resolved
    effort = await asyncio.to_thread(resolve_effort, component)
    fallback = await asyncio.to_thread(
        fallback_route, component, provider.provider_type, model
    )
    messages = list(context or []) + [{"role": "user", "content": message}]
    result = await LLMRouter().dispatch(
        provider=provider,
        model=model,
        system_prompt=system_prompt,
        messages=messages,
        max_tokens=max_tokens,
        effort=effort,
        caller=caller,
        served=served,
        fallback=fallback,
    )
    if result.get("finish_reason") == "length":
        raise ReplyCutShort(CUT_SHORT)
    return (result.get("content") or "").strip()
