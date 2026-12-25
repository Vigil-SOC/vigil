from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from core.config import get_settings
from core.llm.cost.calls import CallQuote, quote_call
from core.llm.defaults import EFFORT_LEVELS
from core.llm.router.format import (
    anthropic_messages_to_openai,
    anthropic_tools_to_openai,
)
from core.llm.security import (
    PromptInjectionBlocked,
    personal_data_masking,
    redact_credentials,
    scan_for_injection,
    wrap_tool_result,
)
from core.llm.target import route_profile
from core.telemetry import record_budget_unenforced, record_llm_call

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProviderSpec:
    """Minimal view of a row from llm_provider_configs.

    Kept as a plain dataclass (not the ORM model) so this module doesn't
    import the SQLAlchemy session into the worker hot path.
    """

    provider_id: str
    provider_type: str
    base_url: Optional[str]
    api_key_ref: Optional[str]
    default_model: str
    config: Dict[str, Any]


def _reasoning_fields(
    profile: Dict[str, Any], enable_thinking: bool, effort: Optional[str]
) -> Dict[str, Any]:
    """The request fields a route's profile puts reasoning in.

    The thinking flag is Ollama's ``reasoning_effort``: omitted, a reasoning model
    may think implicitly and spend the reply's budget, so the caller's choice is
    always sent. The ``reasoning_effort`` placement is that same top-level OpenAI
    field carrying the assigned level; the other placements are not OpenAI fields,
    so they ride in ``extra_body``. An unset or unrecognised effort sends nothing.
    """
    fields: Dict[str, Any] = {}
    if profile["thinking_flag"]["value"]:
        fields["reasoning_effort"] = "medium" if enable_thinking else "none"
    placement = profile["effort"]["value"]
    if effort in EFFORT_LEVELS and placement == "reasoning":
        fields["extra_body"] = {"reasoning": {"effort": effort}}
    elif effort in EFFORT_LEVELS and placement == "output_config":
        fields["extra_body"] = {"output_config": {"effort": effort}}
    elif effort in EFFORT_LEVELS and placement == "reasoning_effort":
        fields["reasoning_effort"] = effort
    return fields


def _bifrost_url() -> str:
    return get_settings().bifrost_url.rstrip("/")


def served_by(extra: Any) -> Optional[Tuple[str, str]]:
    """``(provider_type, model)`` that answered when Bifrost fell back, from a
    reply's ``extra_fields``; None when it did not (or does not say)."""
    if not isinstance(extra, dict):
        return None
    routing = extra.get("routing_info") or {}
    # Only Bifrost's own flag: a resolved alias or dated id is not a fallback.
    if routing.get("is_fallback") is not True:
        return None
    provider = extra.get("provider") or routing.get("provider")
    model = extra.get("resolved_model_used") or routing.get("model")
    return (str(provider), str(model)) if provider and model else None


def _block_on_injection() -> bool:
    return get_settings().prompt_injection_block


def call_row(
    *,
    interaction_id: str,
    model: str,
    provider_type: str,
    caller: str,
    served: Optional[str],
    outcome: str,
    error: Optional[str],
    attempts: List[Dict[str, Any]],
    tokens: Dict[str, int],
    reported: bool,
    quote: CallQuote,
    stop_reason: Optional[str],
    duration_ms: int,
    sent: Optional[Tuple[List[Dict[str, Any]], Optional[str]]] = None,
):
    """The one definition of a facts-only ``llm_interaction_logs`` row.

    Written by ``_record_call`` and by investigation replay (which carries the
    price the agent ledger already set). No reply is stored (#5903); the request
    only when ``sent`` is given (triage: masked, 30 days), else ``[]`` and NULL.
    ``tokens`` holds the four ``*_tokens`` columns.
    """
    from core.storage.models import LLMInteractionLog

    return LLMInteractionLog(
        interaction_id=interaction_id,
        model=model[:80],
        request_messages=sent[0] if sent else [],
        system_prompt=sent[1] if sent else None,
        tool_calls=[],
        tool_results=[],
        stop_reason=stop_reason,
        cost_usd=quote.cost_usd,
        input_cost_per_token=quote.input_cost_per_token,
        output_cost_per_token=quote.output_cost_per_token,
        cache_read_cost_per_token=quote.cache_read_cost_per_token,
        cache_write_cost_per_token=quote.cache_write_cost_per_token,
        rates_fetched_at=quote.rates_fetched_at,
        duration_ms=duration_ms,
        error=error,
        caller=caller[:200],
        served=served[:500] if served else None,
        provider_type=provider_type,
        outcome=outcome,
        attempts=attempts,
        usage_reported=reported,
        **tokens,
    )


def _record_call(
    *,
    provider: ProviderSpec,
    model: str,
    caller: str,
    served: Optional[str],
    interaction_id: str,
    outcome: str,
    error: Optional[str],
    attempts: List[Dict[str, Any]],
    result: Optional[Dict[str, Any]],
    duration_s: float,
    sent: Optional[Tuple[List[Dict[str, Any]], Optional[str]]] = None,
) -> None:
    """Price the call, count it on the GenAI instruments and write its one
    ``llm_interaction_logs`` row. Runs in a thread; never raises.

    Only triage keeps its input: ``sent`` is the masked messages and system prompt
    ``dispatch`` held after ``_pre_dispatch_sanitize`` (already masked, never masked
    again). Every other caller, and no reply, keeps ``[]`` and NULL.

    Priced on the bare model that answered (the requested one, unless the
    gateway fell back), as the catalog is keyed by it. A call whose provider
    reported no usage is unpriced (NULL), never a priced zero.
    """
    result = result or {}
    provider_type = result.get("served_provider") or provider.provider_type
    model = result.get("served_model") or model
    reported = bool(result.get("usage_reported"))
    tokens = {
        k: int(result.get(k) or 0)
        for k in (
            "input_tokens",
            "output_tokens",
            "cache_read_tokens",
            "cache_creation_tokens",
        )
    }
    kept = sent if caller == "triage" else None
    quote = CallQuote.unpriced()
    try:
        if reported:
            quote = quote_call(model, provider_type, **tokens)
        record_llm_call(
            model=model,
            provider=provider_type,
            duration_s=duration_s,
            cost_usd=quote.cost_usd,
            outcome=outcome,
            **tokens,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("pricing an LLM call failed: %s", exc)
    try:
        from core.storage.connection import get_db_manager

        row = call_row(
            interaction_id=interaction_id,
            model=model,
            provider_type=provider_type,
            caller=caller,
            served=served,
            outcome=outcome,
            error=error,
            attempts=attempts,
            tokens=tokens,
            reported=reported,
            quote=quote,
            stop_reason=result.get("finish_reason") or None,
            duration_ms=int(duration_s * 1000),
            sent=kept,
        )
        with get_db_manager().session_scope() as session:
            session.add(row)
    except Exception as exc:  # noqa: BLE001 -- the record never fails the call
        logger.error(
            "LLM call record not written (caller=%s, interaction %s): %s",
            caller,
            interaction_id,
            exc,
        )


def _model_span(provider: ProviderSpec, model: str):
    """A span for this call when nothing above it opened one (the worker does)."""
    try:
        from opentelemetry import trace

        from core.telemetry import get_tracer

        if trace.get_current_span().get_span_context().is_valid:
            return None
        span = get_tracer("vigil.llm.router").start_span("llm.dispatch")
        span.set_attribute("gen_ai.system", provider.provider_type)
        span.set_attribute("gen_ai.request.model", model)
        return span
    except Exception:  # noqa: BLE001
        return None


def end_span(span, error: Optional[str]) -> None:
    """End a model span, with error status when the call failed."""
    if span is None:
        return
    try:
        if error:
            from opentelemetry.trace import Status, StatusCode

            span.set_status(Status(StatusCode.ERROR, error[:200]))
        span.end()
    except Exception:  # noqa: BLE001
        pass


def _normalize_openai_tool_calls(tool_calls: Any) -> Optional[List[Dict[str, Any]]]:
    if not tool_calls:
        return None
    normalized: List[Dict[str, Any]] = []
    for tc in tool_calls:
        fn = getattr(tc, "function", None)
        name = getattr(fn, "name", None) if fn is not None else None
        raw_args = getattr(fn, "arguments", None) if fn is not None else None
        try:
            parsed = json.loads(raw_args) if raw_args else {}
        except (json.JSONDecodeError, TypeError):
            parsed = {}
        normalized.append(
            {
                "id": getattr(tc, "id", None),
                "name": name,
                "input": parsed if isinstance(parsed, dict) else {},
            }
        )
    return normalized or None


def _wrap_tool_results_in_messages(
    messages: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Walk Anthropic-shape messages and wrap every ``tool_result`` block.

    The wrapper is idempotent (see ``core.llm.security.wrap_tool_result``)
    so messages already wrapped upstream won't be double-wrapped here.
    """

    out: List[Dict[str, Any]] = []
    for msg in messages:
        content = msg.get("content")
        if not isinstance(content, list):
            out.append(msg)
            continue
        new_content: List[Any] = []
        rewritten = False
        for block in content:
            if not isinstance(block, dict) or block.get("type") != "tool_result":
                new_content.append(block)
                continue
            tool_use_id = block.get("tool_use_id")
            inner = block.get("content")
            wrapped_inner: Any
            if isinstance(inner, str):
                wrapped_inner = wrap_tool_result(
                    inner, source="router", tool=str(tool_use_id or "unknown")
                )
            elif isinstance(inner, list):
                wrapped_inner = []
                for sub in inner:
                    if (
                        isinstance(sub, dict)
                        and sub.get("type") == "text"
                        and isinstance(sub.get("text"), str)
                    ):
                        wrapped_inner.append(
                            {
                                **sub,
                                "text": wrap_tool_result(
                                    sub["text"],
                                    source="router",
                                    tool=str(tool_use_id or "unknown"),
                                ),
                            }
                        )
                    else:
                        wrapped_inner.append(sub)
            else:
                wrapped_inner = inner
            new_content.append({**block, "content": wrapped_inner})
            rewritten = True
        out.append({**msg, "content": new_content} if rewritten else msg)
    return out


def _scan_messages_for_injection(messages: List[Dict[str, Any]]) -> List[str]:
    """Run pattern scan over text content in *messages*; return matched names."""

    patterns: List[str] = []
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str):
            patterns.extend(scan_for_injection(content).patterns)
        elif isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "text" and isinstance(block.get("text"), str):
                    patterns.extend(scan_for_injection(block["text"]).patterns)
    return patterns


def bifrost_headers(interaction_id: Optional[str] = None) -> Dict[str, str]:
    """Log-correlation and budget-VK headers every Bifrost call carries.

    The VK is attached only when enforcement is on.
    """
    headers: Dict[str, str] = {}
    if interaction_id:
        headers["x-bf-lh-vigil-interaction-id"] = interaction_id
    reason = "budget_unavailable"
    try:
        from core.llm.cost.budget import enforcement_status

        reason, vk = enforcement_status()
        if vk:
            headers["x-bf-vk"] = vk
    except Exception as exc:
        logger.warning(
            "budget_service unavailable (%s); proceeding without x-bf-vk "
            "(LLM spend is unenforced)",
            exc,
        )
    if "x-bf-vk" not in headers:
        record_budget_unenforced(reason)
    return headers


def _pre_dispatch_sanitize(
    messages: List[Dict[str, Any]],
    system_prompt: Optional[str],
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Issue #87 chokepoint: wrap tool_results, log injection patterns,
    optionally block when ``PROMPT_INJECTION_BLOCK=true``.

    Returns the (possibly rewritten) ``messages`` and the system prompt. Sign-in
    values (core/llm/credentials.json), and personal data when its setting is on
    (core/llm/personal_data.json), in the system prompt and in every message's
    content and tool-call arguments are masked in the copy sent; the caller's
    own records are untouched, and nothing else in a prompt is edited.
    """

    # The setting read once, so one request is masked alike.
    personal = personal_data_masking()
    system_prompt = redact_credentials(system_prompt, personal)
    messages = [
        {
            **m,
            **{
                k: redact_credentials(m[k], personal)
                for k in ("content", "tool_calls")
                if k in m
            },
        }
        for m in messages
    ]
    wrapped = _wrap_tool_results_in_messages(messages)

    msg_patterns = _scan_messages_for_injection(messages)
    sys_patterns = scan_for_injection(system_prompt).patterns

    if msg_patterns or sys_patterns:
        logger.info(
            "prompt_injection scan",
            extra={
                "event": "prompt_injection.scan",
                "message_patterns": msg_patterns,
                "system_prompt_patterns": sys_patterns,
                "block_mode": _block_on_injection(),
            },
        )
        if _block_on_injection():
            blocked = PromptInjectionBlocked(msg_patterns + sys_patterns)
            # What was masked, so the failed call's record never holds the original.
            blocked.masked = (messages, system_prompt)
            raise blocked

    return wrapped, system_prompt


class LLMRouter:
    """Dispatches chat completions through the Bifrost gateway.

    The router does NOT own the DB session. Callers construct a
    ``ProviderSpec`` from an ``LLMProviderConfig`` row (via
    ``provider_spec_from_row``) and pass it in. This keeps the worker
    hot path free of DB imports and makes unit-testing trivial.
    """

    def __init__(self, bifrost_url: Optional[str] = None):
        self.bifrost_url = (bifrost_url or _bifrost_url()).rstrip("/")

    # ---- path selection --------------------------------------------------

    # ---- dispatch --------------------------------------------------------

    async def dispatch(
        self,
        *,
        provider: ProviderSpec,
        messages: List[Dict[str, Any]],
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        max_tokens: int = 4096,
        temperature: Optional[float] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
        enable_thinking: bool = False,
        thinking_budget: int = 10000,
        interaction_id: Optional[str] = None,
        effort: Optional[str] = None,
        caller: str = "unknown",
        served: Optional[str] = None,
        fallback: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Send a chat completion through Bifrost's OpenAI-format ``/v1``.

        ``fallback`` (``<provider_type>/<model>``, ``target.fallback_route``) is
        handed to Bifrost as the request's ``fallbacks``: the gateway tries it
        when this call fails, and the row records whichever answered.

        ``interaction_id`` (a fresh UUID when unset) rides the
        ``x-bf-lh-vigil-interaction-id`` header, so Bifrost's log entry and
        Vigil's ``llm_interaction_logs`` row can be matched (#185).

        Every call writes that one row in ``finally``: who asked (``caller``),
        for what (``served``, e.g. ``finding:<id>``), how it ended and each
        request it took. A call cancelled (ARQ's job timeout) records
        ``stopped``. The write is shielded so a second cancel can't drop it, and
        a write that fails is logged, never raised.
        """
        from core.llm.gateway_retry import through_gateway

        model = model or provider.default_model
        interaction_id = interaction_id or str(uuid.uuid4())
        attempts: List[Dict[str, Any]] = []
        result: Optional[Dict[str, Any]] = None
        outcome, error = "failed", None
        sent = None  # what the model was given, masked; None until sanitised
        span = _model_span(provider, model)
        started = time.monotonic()
        try:
            try:
                messages, system_prompt = _pre_dispatch_sanitize(
                    messages, system_prompt
                )
            except PromptInjectionBlocked as blocked:
                sent = getattr(blocked, "masked", None)
                raise
            sent = (messages, system_prompt)
            extra_headers = bifrost_headers(interaction_id) or None
            # One schema out (ADR 0011). Anthropic used to take Bifrost's /anthropic
            # passthrough to keep extended thinking and cache_control; both were
            # traded away, and by #632 nothing asked for either. A factory rather
            # than a coroutine, because a retry needs a fresh one.
            result = await through_gateway(
                lambda: self._dispatch_bifrost_openai(
                    provider=provider,
                    messages=messages,
                    system_prompt=system_prompt,
                    model=model,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    tools=tools,
                    enable_thinking=enable_thinking,
                    extra_headers=extra_headers,
                    effort=effort,
                    fallback=fallback,
                ),
                log=attempts,
            )
            outcome = "ok"
            return result
        except asyncio.CancelledError:
            outcome, error = "stopped", "cancelled before the model answered"
            raise
        except BaseException as exc:
            error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            end_span(span, error)
            try:
                await asyncio.shield(
                    asyncio.to_thread(
                        _record_call,
                        provider=provider,
                        model=model,
                        caller=caller,
                        served=served,
                        interaction_id=interaction_id,
                        outcome=outcome,
                        error=error,
                        attempts=attempts,
                        result=result,
                        duration_s=time.monotonic() - started,
                        sent=sent,
                    )
                )
            except Exception as exc:  # noqa: BLE001 -- e.g. the executor is shut down
                logger.error("LLM call record not written (caller=%s): %s", caller, exc)

    # ---- backends --------------------------------------------------------

    async def _dispatch_bifrost_openai(
        self,
        *,
        provider: ProviderSpec,
        messages: List[Dict[str, Any]],
        system_prompt: Optional[str],
        model: str,
        max_tokens: int,
        temperature: Optional[float],
        tools: Optional[List[Dict[str, Any]]],
        enable_thinking: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
        effort: Optional[str] = None,
        fallback: Optional[str] = None,
    ) -> Dict[str, Any]:
        from openai import AsyncOpenAI  # lazy — avoids hard dep for tests

        # Callers (the daemon tool loop, workflows) build conversations in
        # Anthropic shape — assistant tool_use blocks, user tool_result blocks,
        # and tools with `input_schema`. Translate both to OpenAI shape so the
        # multi-turn tool loop round-trips; string-content messages and already
        # OpenAI-shaped tools pass through untouched.
        oai_messages: List[Dict[str, Any]] = []
        if system_prompt:
            oai_messages.append({"role": "system", "content": system_prompt})
        oai_messages.extend(anthropic_messages_to_openai(messages))

        client = AsyncOpenAI(
            base_url=f"{self.bifrost_url}/v1",
            api_key="bifrost",  # Bifrost ignores this; per-provider keys are in its config
            # through_gateway is the retry policy, as the agent harness's limiter
            # is; the SDK's own retries would hide requests from the attempt log.
            max_retries=0,
        )
        kwargs: Dict[str, Any] = {
            "model": f"{provider.provider_type}/{model}",
            "messages": oai_messages,
            "max_tokens": max_tokens,
        }
        # The route's declared shapes (core/llm/route_profiles.yaml).
        kwargs.update(
            _reasoning_fields(
                route_profile(provider.provider_type, model), enable_thinking, effort
            )
        )
        if fallback:
            # Bifrost's own field, so it rides in extra_body with any effort.
            kwargs["extra_body"] = {
                **kwargs.get("extra_body", {}),
                "fallbacks": [fallback],
            }
        if temperature is not None:
            kwargs["temperature"] = temperature
        if tools:
            kwargs["tools"] = anthropic_tools_to_openai(tools)
        if extra_headers:
            kwargs["extra_headers"] = extra_headers

        try:
            resp = await client.chat.completions.create(**kwargs)
            choice = resp.choices[0].message
            # "length" with little or no content is a reasoning model that spent
            # max_tokens thinking: a caller can tell it from a reply that ended.
            finish_reason = getattr(resp.choices[0], "finish_reason", None)
            usage = getattr(resp, "usage", None)
            # OpenAI exposes prompt-cache hits via usage.prompt_tokens_details.cached_tokens.
            # OpenAI bills cached tokens at a discounted rate but doesn't bill a
            # separate "cache creation" tier the way Anthropic does — so we
            # populate cache_read_tokens and leave cache_creation_tokens at 0.
            # Without this extraction the cost-per-call math under-credits OpenAI
            # cache hits (full input rate instead of the discounted cache rate),
            # which is the asymmetry #184 acceptance #2 calls out.
            cache_read = 0
            if usage is not None:
                details = getattr(usage, "prompt_tokens_details", None)
                if details is not None:
                    cache_read = getattr(details, "cached_tokens", 0) or 0
            prompt_tokens = getattr(usage, "prompt_tokens", None)
            completion_tokens = getattr(usage, "completion_tokens", None)
            # Who answered: the fallback's provider and model when Bifrost fell back.
            answered = served_by((resp.model_extra or {}).get("extra_fields"))
            result = {
                "content": choice.content or "",
                "finish_reason": finish_reason,
                # Normalize OpenAI tool-call objects to {id, name, input} dicts
                # so _adapt_router_result_to_raw can build Anthropic tool_use
                # blocks without touching SDK-object internals. Arguments arrive
                # as a JSON string; parse to a dict (empty on malformed JSON).
                "tool_calls": _normalize_openai_tool_calls(
                    getattr(choice, "tool_calls", None)
                ),
                "model": resp.model,
                "input_tokens": prompt_tokens or 0,
                "output_tokens": completion_tokens or 0,
                "cache_read_tokens": cache_read,
                "cache_creation_tokens": 0,
                # False when a count is missing: the call is then left unpriced.
                "usage_reported": prompt_tokens is not None
                and completion_tokens is not None,
                "provider": answered[0] if answered else provider.provider_type,
                "path": "bifrost",
            }
            if answered and answered != (provider.provider_type, model):
                result["served_provider"], result["served_model"] = answered
                from core.llm.target import note_fallback

                note_fallback(
                    "gateway", f"{provider.provider_type}/{model}", "/".join(answered)
                )
            return result
        finally:
            # AsyncOpenAI holds an httpx connection pool; close it so file
            # descriptors / connections don't leak per call (chat()'s
            # non-streaming path routes through here).
            await client.close()


# ---------------------------------------------------------------------------
# DB-facing helpers — importable without circular deps
# ---------------------------------------------------------------------------


def provider_spec_from_row(row) -> ProviderSpec:
    """Convert an LLMProviderConfig ORM row into a ProviderSpec."""
    return ProviderSpec(
        provider_id=row.provider_id,
        provider_type=row.provider_type,
        base_url=row.base_url,
        api_key_ref=row.api_key_ref,
        default_model=row.default_model,
        config=dict(row.config or {}),
    )


def get_provider_spec(provider_id: Optional[str]) -> Optional[ProviderSpec]:
    """One provider's dispatch spec, or None when it cannot be dispatched to.

    Inactive rows are refused, matching ``get_default_provider_spec``. A saved
    ``ai_model_configs`` assignment outlives the row it names — the FK is ON
    DELETE RESTRICT, so retiring a provider deactivates it rather than deleting
    it — and without this an assignment kept dispatching to a provider whose
    credential the gateway no longer has. The caller then falls back to the
    configured default, as it does for an assignment naming no row at all.
    """
    try:
        from core.storage.connection import get_db_session
        from core.storage.models import LLMProviderConfig
    except Exception as exc:
        logger.debug("provider spec DB lookup skipped: %s", exc)
        return None

    session = get_db_session()
    try:
        if provider_id:
            row = session.get(LLMProviderConfig, provider_id)
            if row is not None and not row.is_active:
                logger.info("Provider %s is inactive — not dispatchable", provider_id)
                row = None
        else:
            row = (
                session.query(LLMProviderConfig)
                .filter(
                    LLMProviderConfig.provider_type == "anthropic",
                    LLMProviderConfig.is_default.is_(True),
                    LLMProviderConfig.is_active.is_(True),
                )
                .first()
            )
        if row is None:
            return None
        return provider_spec_from_row(row)
    finally:
        session.close()


def get_default_provider_spec() -> Optional[ProviderSpec]:
    try:
        from core.storage.connection import get_db_session
        from core.storage.models import LLMProviderConfig
    except Exception as exc:  # noqa: BLE001
        logger.debug("default provider spec DB lookup skipped: %s", exc)
        return None

    session = get_db_session()
    try:
        # Single-default is enforced per provider_type, so multiple rows can
        # carry is_default=True across types (e.g. an Anthropic default AND an
        # Ollama default). Order by created_at so the pick is stable across
        # runs/DBs instead of relying on undefined SQL row order.
        row = (
            session.query(LLMProviderConfig)
            .filter(
                LLMProviderConfig.is_active.is_(True),
                LLMProviderConfig.is_default.is_(True),
            )
            .order_by(LLMProviderConfig.created_at)
            .first()
        )
        if row is None:
            row = (
                session.query(LLMProviderConfig)
                .filter(LLMProviderConfig.is_active.is_(True))
                .order_by(LLMProviderConfig.created_at)
                .first()
            )
        if row is None:
            return None
        return provider_spec_from_row(row)
    except Exception as exc:  # noqa: BLE001
        logger.debug("default provider spec lookup failed: %s", exc)
        return None
    finally:
        session.close()
