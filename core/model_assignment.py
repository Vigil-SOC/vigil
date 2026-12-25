"""Saving which model a component calls: the one write AI models, the
supervisory page and Vigil's automatic model changes share.

Here, not in the AI config router, so the supervisory tick
(:mod:`core.supervisory.model_change`) writes through it too: core may not
import the deployables. Permission checks stay with the routes, where a person
makes the request.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field

from core.llm.defaults import EFFORT_LEVELS
from core.llm.providers.registry import (
    FALLBACK_KEY,
    FALLBACK_PROVIDER_KEY,
    catalogue_of,
    fallback_of,
    is_valid_component,
)
from core.llm.target import blank_model
from core.response.ceiling import investigation_model, judge_after_commit
from core.storage.config_service import write_config_audit
from core.storage.models import AIModelConfig, LLMProviderConfig

logger = logging.getLogger(__name__)


class ComponentAssignmentUpdate(BaseModel):
    provider_id: str
    model_id: str
    # effort, fallback_model_id and fallback_provider_id (absent: provider_id).
    settings: Dict[str, Any] = Field(default_factory=dict)


class AssignmentRefused(Exception):
    """A write the assignment refuses on its own terms: an unknown component, a
    provider that is missing or inactive, or a fallback it can't keep."""


def audited(row: Optional[AIModelConfig]) -> Optional[Dict[str, str]]:
    """What the audit diffs: provider and model, plus the fallback and its
    provider when set."""
    if row is None:
        return None
    pair = {"provider_id": row.provider_id, "model_id": row.model_id}
    fallback = fallback_of(row.provider_id, row.settings)
    if fallback:
        pair[FALLBACK_PROVIDER_KEY], pair[FALLBACK_KEY] = fallback
    return pair


def _settings_with_fallback(
    db: Any, payload: ComponentAssignmentUpdate, row: Optional[AIModelConfig]
) -> Dict[str, Any]:
    """The settings to store. A payload that omits the fallback keeps the stored
    one (so a model-only PUT can't wipe it), still on the provider it named. An
    explicit null or blank clears it.

    The fallback may be on another provider, stored as ``FALLBACK_PROVIDER_KEY``;
    unset means the row's own provider, so it is only written when it differs."""
    settings = dict(payload.settings)
    given = FALLBACK_KEY in settings
    if given:
        model = blank_model(settings[FALLBACK_KEY])
        provider_id = blank_model(settings.get(FALLBACK_PROVIDER_KEY))
        fallback = (provider_id or payload.provider_id, model) if model else None
    else:
        fallback = fallback_of(row.provider_id, row.settings) if row else None
        # A model change can land on the stored fallback; that's no fallback at all.
        if fallback == (payload.provider_id, payload.model_id):
            fallback = None
    settings.pop(FALLBACK_KEY, None)
    settings.pop(FALLBACK_PROVIDER_KEY, None)
    if fallback:
        provider_id, model = fallback
        if fallback == (payload.provider_id, payload.model_id):
            raise AssignmentRefused("fallback must differ from the model")
        if given and provider_id != payload.provider_id:
            other = db.get(LLMProviderConfig, provider_id)
            if other is None or not other.is_active:
                raise AssignmentRefused(
                    f"fallback provider {provider_id} is missing or not active"
                )
            # The gateway routes by provider type, so this would be the same call.
            own = db.get(LLMProviderConfig, payload.provider_id)
            if model == payload.model_id and own.provider_type == other.provider_type:
                raise AssignmentRefused(
                    "fallback must differ from the model: both providers "
                    f"route as {other.provider_type}/{model}"
                )
        known = catalogue_of(provider_id)
        if known and model not in known:
            raise AssignmentRefused(f"provider {provider_id} cannot serve {model}")
        if provider_id != payload.provider_id:
            settings[FALLBACK_PROVIDER_KEY] = provider_id
        settings[FALLBACK_KEY] = model
    return settings


def audit(
    db: Any,
    component: str,
    action: str,
    before: Optional[Dict[str, str]],
    after: Optional[Dict[str, str]],
    actor: str,
) -> None:
    """One audit entry on the caller's session, so it commits or rolls back
    with the change (ConfigService.record_audit opens its own session)."""
    write_config_audit(
        db,
        config_type="ai_model",
        config_key=component,
        action=action,
        old_value=before,
        new_value=after,
        changed_by=actor,
    )


# The rows the investigation model resolves through (it inherits chat_default).
_INVESTIGATION_ROWS = ("investigation", "chat_default")


def judge_on_commit(db: Any, component: str) -> None:
    """After the write commits, judge Act workflows if the investigation model
    moved. Captures the model in force now; never fails the write."""
    if component not in _INVESTIGATION_ROWS:
        return
    try:
        judge_after_commit(db, investigation_model())
    except Exception:  # noqa: BLE001
        logger.exception("model change judgement not scheduled for %s", component)


def write_assignment(
    db: Any, component: str, payload: ComponentAssignmentUpdate, actor: str
) -> AIModelConfig:
    """Save ``component`` as ``payload`` on ``db``, as ``actor`` (a user id, or
    ``system`` for Vigil). Schedules the Act judgement for after the commit,
    writes the audit entry with the row, and leaves the commit to the caller.
    Raises ``AssignmentRefused``."""
    if not is_valid_component(component):
        raise AssignmentRefused(f"unknown component: {component}")
    provider = db.get(LLMProviderConfig, payload.provider_id)
    if provider is None:
        raise AssignmentRefused(f"provider not found: {payload.provider_id}")
    if not provider.is_active:
        raise AssignmentRefused(f"provider {payload.provider_id} is not active")

    judge_on_commit(db, component)
    row = db.get(AIModelConfig, component)
    before = audited(row)
    settings = _settings_with_fallback(db, payload, row)
    if row is None:
        row = AIModelConfig(
            component=component,
            provider_id=payload.provider_id,
            model_id=payload.model_id,
            settings=settings,
            updated_by=actor,
        )
        db.add(row)
    else:
        row.provider_id = payload.provider_id
        row.model_id = payload.model_id
        row.settings = settings
        row.updated_by = actor
    # Keep the provider mirror's fallback floor aligned with the operator's default.
    if component == "chat_default" and provider.default_model != payload.model_id:
        provider.default_model = payload.model_id
    after = audited(row)
    if before != after:
        audit(db, component, "update" if before else "create", before, after, actor)
    # Flush so server-side defaults (updated_at) land before we read them back;
    # the caller's unit of work owns the commit.
    db.flush()
    db.refresh(row)
    return row


# An effort card's value: ``<provider_id>/<model_id> · effort <level>``, where
# ``default`` is no effort set. A model card's value carries no effort part.
EFFORT_MARK = " · effort "
NO_EFFORT = "default"


def split_effort(value: str) -> tuple[str, Optional[str]]:
    """``value`` without its effort part, and the effort word (None when absent)."""
    head, mark, effort = str(value).strip().rpartition(EFFORT_MARK)
    return (head, effort.strip()) if mark else (str(value).strip(), None)


def with_effort(value: str, effort: Optional[str]) -> str:
    return f"{value}{EFFORT_MARK}{effort or NO_EFFORT}"


def split_model(value: str) -> tuple[str, str]:
    """``<provider_id>/<model_id>`` split on the first slash; a model id may hold more."""
    provider_id, _, model_id = str(value).strip().partition("/")
    return provider_id, model_id


def assign_value(db: Any, component: str, value: str, actor: str) -> AIModelConfig:
    """Set ``component`` to ``value`` (``<provider_id>/<model_id>``, with an
    effort part on an effort card) through :func:`write_assignment`. The
    fallback, and the effort when the value names none, stay as they would on a
    save that changes only the model."""
    value, effort = split_effort(value)
    provider_id, model_id = split_model(value)
    if not provider_id or not model_id:
        raise AssignmentRefused(f"{value} does not name a provider and a model")
    # Its own row, else the one it inherits, read on the write's own session;
    # an inherited fallback would cross over.
    source = db.get(AIModelConfig, component) or db.get(AIModelConfig, "chat_default")
    kept = {
        k: v
        for k, v in ((source.settings if source else None) or {}).items()
        if k not in (FALLBACK_KEY, FALLBACK_PROVIDER_KEY)
    }
    if effort is not None:
        if effort not in (*EFFORT_LEVELS, NO_EFFORT):
            raise AssignmentRefused(
                f"effort {effort} is not one of {', '.join(EFFORT_LEVELS)}"
            )
        kept.pop("effort", None)
        if effort != NO_EFFORT:
            kept["effort"] = effort
    payload = ComponentAssignmentUpdate(
        provider_id=provider_id, model_id=model_id, settings=kept
    )
    return write_assignment(db, component, payload, actor)
