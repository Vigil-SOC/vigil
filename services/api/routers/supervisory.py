"""The Supervisory model page: its read, and a person applying, undoing or dismissing a suggestion.

Apply and undo write through the same code Settings uses (the autonomy
ceiling, the orchestrator settings, a model assignment), so every check those
make still holds: the permission for the direction, the environment lock, a
stop, INTENT.md managed keys, the bounds, and for a model platform.write, an
active provider and the Act judgement. The setting and its history entry are one
transaction: both land, or neither does.
"""

import logging
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from core.api.v1.autonomy_router import CeilingBody, write_ceiling
from core.auth.current_user import get_current_user
from core.auth.permissions import deny_unless, missing_permission, permission_gate
from core.daemon_config import DaemonConfig
from core.orchestrator_settings import OrchestratorSettingsConfig
from core.response.config import applied_intent, settle_pending
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.storage.unit_of_work import unit_of_work
from core.supervisory import store
from core.supervisory.page import (
    first_error,
    flag,
    orchestrator_fields,
    page,
    split_model,
    validator,
)
from core.supervisory.settings import settings
from services.api.middleware.auth import get_current_active_user
from services.api.routers.ai_config import (
    AssignmentRefused,
    ComponentAssignmentUpdate,
    write_assignment,
)
from services.api.routers.config import save_orchestrator_config

logger = logging.getLogger(__name__)

router = APIRouter()
router.dependencies.append(permission_gate("ai_autonomy.read"))

ROUTER_META = RouterMeta(
    prefix="/api",
    tags=["supervisory"],
    auth=Auth.REQUIRED,
)

_WRITE = [permission_gate("ai_autonomy.write")]


class DismissBody(BaseModel):
    reason: Literal[store.DISMISS_REASONS]  # type: ignore[valid-type]


class HistoryEntryResponse(BaseModel):
    id: str
    at: str
    key: str
    # "from" is a Python keyword.
    from_: str = Field(alias="from")
    to: str
    outcome: Literal["applied", "dismissed", "undone"]
    note: str
    improved: bool | None = None
    undoable: bool | None = None

    model_config = ConfigDict(populate_by_name=True)


# Plain def: the read is synchronous, so FastAPI runs it in its threadpool.
@router.get("/supervisory")
def get_supervisory(current_user: Annotated[User, Depends(get_current_user)]):
    """What Proposed calibrations has to learn from, its suggestions, the
    settings it watches, and why agent runs stopped early. Also the /mcp tool
    ``get_supervisory``.

    The state and the check times come from the daemon's scheduled check
    (``core.supervisory.worker``).
    """
    return JSONResponse(page(_may_change_models(current_user)))


def _may_change_models(user: User) -> bool:
    """Whether ``user`` holds platform.write, which a model change needs."""
    return missing_permission(user.user_id, _MODEL_WRITE) is None


@router.post(
    "/supervisory/suggestions/{suggestion_id}/dismiss",
    dependencies=_WRITE,
    response_model=HistoryEntryResponse,
    response_model_by_alias=True,
    response_model_exclude_unset=True,
)
def dismiss_suggestion(
    suggestion_id: str,
    body: DismissBody,
    current_user: Annotated[User, Depends(get_current_user)],
) -> HistoryEntryResponse:
    """Dismiss a suggestion with one of the page's reasons. Returns its history entry.

    The same change is not suggested again for 30 days, whatever the reason.
    """
    principal_id = getattr(current_user, "principal_id", None) or getattr(
        current_user, "user_id", None
    )
    try:
        entry = store.dismiss(
            suggestion_id,
            body.reason,
            current_user.username,
            principal_id and str(principal_id),
        )
        return HistoryEntryResponse.model_validate(entry)
    except store.StoreRefusal as refusal:
        raise HTTPException(status_code=refusal.status, detail=refusal.detail) from None


@router.post(
    "/supervisory/suggestions/{suggestion_id}/apply",
    dependencies=_WRITE,
    response_model=HistoryEntryResponse,
    response_model_by_alias=True,
    response_model_exclude_unset=True,
)
def apply_suggestion(
    suggestion_id: str,
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> HistoryEntryResponse:
    """Change the setting to the suggested value, when it still has the value the
    suggestion started from. Returns the history entry."""
    with unit_of_work() as locked:
        row = _refusing(store.locked_live, locked, suggestion_id)
        if row.setting_key.startswith("investigate."):
            store.lock_orchestrator_row(locked)
        written = _change(
            row.setting_key, row.from_value, row.to_value, locked, current_user
        )
        entry = _record(locked, row, "applied", current_user)
    settle_pending(written, str(current_user.user_id))
    entry["undoable"] = _undo_possible(entry, current_user)
    # Shaped after the commit, so nothing here can roll back a recorded change.
    return HistoryEntryResponse.model_validate(entry)


@router.post(
    "/supervisory/history/{history_id}/undo",
    dependencies=_WRITE,
    response_model=HistoryEntryResponse,
    response_model_by_alias=True,
    response_model_exclude_unset=True,
)
def undo_apply(
    history_id: str,
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> HistoryEntryResponse:
    """Put the setting back to its value before an apply, when nothing has
    changed it since. Returns the new history entry.

    The same change is not suggested again for 30 days.
    """
    with unit_of_work() as locked:
        _entry, row = _refusing(store.locked_applied, locked, history_id)
        if row.setting_key.startswith("investigate."):
            store.lock_orchestrator_row(locked)
        written = _change(
            row.setting_key, row.to_value, row.from_value, locked, current_user
        )
        entry = _record(locked, row, "undone", current_user)
    settle_pending(written, str(current_user.user_id))
    return HistoryEntryResponse.model_validate(entry)


def _undo_possible(entry: dict, user: User) -> bool:
    """Whether the apply just recorded can be put back, read fresh after it landed."""
    try:
        applied = applied_intent(fresh=True)
        config = DaemonConfig.from_env()
        rows = settings(applied, config, _may_change_models(user))
        current = {r["key"]: r for r in rows}
        return store.can_undo(
            entry["key"],
            entry["to"],
            entry["from"],
            current,
            applied,
            validator(config.orchestrator),
        )
    except Exception:  # noqa: BLE001
        # The apply is recorded; the page's next read says whether it can be undone.
        logger.warning("could not tell whether %s can be undone", entry["key"])
        return False


def _refusing(fn, *args):
    try:
        return fn(*args)
    except store.StoreRefusal as refusal:
        raise HTTPException(status_code=refusal.status, detail=refusal.detail) from None


def _record(locked, row, outcome: str, user: User) -> dict:
    principal_id = getattr(user, "principal_id", None) or getattr(user, "user_id", None)
    return store.record(
        locked, row, outcome, user.username, principal_id and str(principal_id)
    )


_CEILING_FIELDS = {
    "act.reversible": "act_reversible",
    "act.irreversible": "act_irreversible",
    "act.four_eyes": "four_eyes",
}
# Which model a component calls is a platform setting, as in AI models.
_MODEL_WRITE = "platform.write"


def _change(key: str, expected: str, value: str, session, user: User) -> dict:
    """Write ``value`` to ``key`` in ``session`` through Settings' own code, if
    it is ``expected`` now. Returns what to settle in INTENT.md once committed."""
    if key not in store.APPLICABLE:
        raise HTTPException(status_code=409, detail=f"Vigil can't change {key}")
    if key.startswith("model."):
        deny_unless(user.user_id, _MODEL_WRITE)
    now = next((r for r in settings() if r["key"] == key), None)
    if now is None or not store.same_value(now["value"], expected):
        shown = now["value"] if now else "unknown"
        raise HTTPException(
            status_code=409,
            detail=f"{key} is {shown} now, not {expected}: it changed since",
        )
    if key.startswith("model."):
        _assign(key.removeprefix("model."), value, session, user)
        return {}
    if key in _CEILING_FIELDS:
        flag_ = _flag(value)
        write_ceiling(
            CeilingBody(**{_CEILING_FIELDS[key]: flag_}), session, user, joined=True
        )
        return {key: flag_}
    try:
        body = _orchestrator_body(key, value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=first_error(exc)) from None
    return save_orchestrator_config(body, user, session)


def _assign(component: str, value: str, session, user: User) -> None:
    """Set ``component`` to ``value`` (``<provider_id>/<model_id>``) through AI
    models' own write. Effort and the fallback stay as they would on a save
    that changes only the model."""
    from core.llm.providers.registry import FALLBACK_KEY
    from core.storage.models import AIModelConfig

    provider_id, model_id = split_model(value)
    if not provider_id or not model_id:
        raise HTTPException(
            status_code=409, detail=f"{value} does not name a provider and a model"
        )
    # Its own row, else the one it inherits, read on the write's own session;
    # an inherited fallback would cross over.
    source = session.get(AIModelConfig, component) or session.get(
        AIModelConfig, "chat_default"
    )
    kept = {
        k: v
        for k, v in ((source.settings if source else None) or {}).items()
        if k != FALLBACK_KEY
    }
    payload = ComponentAssignmentUpdate(
        provider_id=provider_id, model_id=model_id, settings=kept
    )
    try:
        write_assignment(session, component, payload, user)
    except AssignmentRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


def _orchestrator_body(key: str, value: str) -> OrchestratorSettingsConfig:
    """The orchestrator row a one-click write sends: every field from the
    effective values, so the write changes only ``key``; ValueError when the
    model refuses it."""
    field = key.removeprefix("investigate.")
    # A saved row overrides env, and model defaults would overwrite env-set values.
    data = orchestrator_fields(DaemonConfig.from_env().orchestrator)
    data[field] = _flag(value) if field == "enabled" else value
    return OrchestratorSettingsConfig(**data)


def _flag(value: str) -> bool:
    try:
        return flag(value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
