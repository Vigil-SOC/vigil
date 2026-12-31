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

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from core.api.v1.autonomy_router import CeilingBody, write_binding, write_ceiling
from core.auth.current_user import get_current_user, is_machine_request
from core.auth.permissions import deny_unless, missing_permission, permission_gate
from core.daemon_config import DaemonConfig
from core.deps import provide_mcp_registry
from core.integrations import bindings
from core.integrations.mcp.registry import MCPRegistry
from core.orchestrator_settings import OrchestratorSettingsConfig
from core.response.config import applied_intent, settle_pending
from core.routing import Auth, RouterMeta
from core.storage.models import User
from core.storage.unit_of_work import unit_of_work
from core.supervisory import fact_binding, procedure, store, tool_record
from core.supervisory.checks import agent_needs
from core.supervisory.model_change import ModelChangeRefused, change_model
from core.supervisory.page import (
    first_error,
    flag,
    orchestrator_fields,
    page,
    validator,
)
from core.supervisory.settings import settings
from services.api.middleware.auth import get_current_active_user
from services.api.routers.config import save_orchestrator_config

logger = logging.getLogger(__name__)

# The page and its writes need ai_autonomy.read; the tool record needs only
# platform.read, as its /mcp tool does. Both mount through ``router`` below.
_autonomy = APIRouter(dependencies=[permission_gate("ai_autonomy.read")])
_platform = APIRouter(dependencies=[permission_gate("platform.read")])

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
    by_vigil: bool | None = None
    why: str | None = None
    # applied only: {version, model} at the apply, and the follow-up's result.
    context: dict | None = None
    result: dict | None = None

    model_config = ConfigDict(populate_by_name=True)


# Plain def: the read is synchronous, so FastAPI runs it in its threadpool.
@_autonomy.get("/supervisory")
def get_supervisory(
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    registry: Annotated[MCPRegistry, Depends(provide_mcp_registry)],
):
    """What Proposed calibrations has to learn from, its suggestions, the
    settings it watches, and why agent runs stopped early. Also the /mcp tool
    ``get_supervisory``.

    The state and the check times come from the daemon's scheduled check
    (``core.supervisory.worker``).
    """
    binding = fact_binding.checker(
        str(current_user.user_id),
        registry.tool_servers(),
        applied_intent(fresh=True),
        is_machine_request(current_user, request),
    )
    return JSONResponse(
        page(
            _may_change_models(current_user),
            _may_save_agents(current_user),
            binding=binding,
        )
    )


@_platform.get("/supervisory/tool-record")
def get_tool_record():
    """Each workflow's tools over the run judge's window: runs that held each,
    calls, failed calls, cited calls and median time, and the calls of turns
    1-3 by entity kind. Also the /mcp tool ``get_tool_record``."""
    return JSONResponse(tool_record.record())


def _may_change_models(user: User) -> bool:
    """Whether ``user`` holds platform.write, which a model change needs."""
    return missing_permission(user.user_id, _MODEL_WRITE) is None


def _may_save_agents(user: User) -> bool:
    """Whether ``user`` holds the Agents screen's save permission, which taking
    a need out of an operator agent needs."""
    return missing_permission(user.user_id, agent_needs.SAVE_PERMISSION) is None


@_autonomy.post(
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


@_autonomy.post(
    "/supervisory/suggestions/{suggestion_id}/apply",
    dependencies=_WRITE,
    response_model=HistoryEntryResponse,
    response_model_by_alias=True,
    response_model_exclude_unset=True,
)
def apply_suggestion(
    suggestion_id: str,
    current_user: Annotated[User, Depends(get_current_active_user)],
    registry: Annotated[MCPRegistry, Depends(provide_mcp_registry)],
) -> HistoryEntryResponse:
    """Change the setting to the suggested value, when it still has the value the
    suggestion started from. Returns the history entry."""
    with unit_of_work() as locked:
        row = _refusing(store.locked_live, locked, suggestion_id)
        if row.setting_key.startswith("investigate."):
            store.lock_orchestrator_row(locked)
        listed = registry.tool_servers()
        replaced = (
            procedure.entry_now(locked, row.setting_key)
            if row.setting_key.startswith(store.PROCEDURE)
            else None
        )
        written = _change(
            row.setting_key,
            row.from_value,
            row.to_value,
            locked,
            current_user,
            listed,
            registry,
            (row.card or {}).get("workflow_version"),
        )
        entry = _record(locked, row, "applied", current_user, replaced)
    settle_pending(written, str(current_user.user_id))
    entry["undoable"] = _undo_possible(entry, current_user, listed)
    # Shaped after the commit, so nothing here can roll back a recorded change.
    return HistoryEntryResponse.model_validate(entry)


@_autonomy.post(
    "/supervisory/history/{history_id}/undo",
    dependencies=_WRITE,
    response_model=HistoryEntryResponse,
    response_model_by_alias=True,
    response_model_exclude_unset=True,
)
def undo_apply(
    history_id: str,
    current_user: Annotated[User, Depends(get_current_active_user)],
    registry: Annotated[MCPRegistry, Depends(provide_mcp_registry)],
) -> HistoryEntryResponse:
    """Put the setting back to its value before an apply, when nothing has
    changed it since. Returns the new history entry.

    The same change is not suggested again for 30 days; if its follow-up read
    worse, not while the Vigil version and the function's model are the same.
    """
    with unit_of_work() as locked:
        _entry, row = _refusing(store.locked_applied, locked, history_id)
        if row.setting_key.startswith("investigate."):
            store.lock_orchestrator_row(locked)
        written = _change(
            row.setting_key,
            row.to_value,
            row.from_value,
            locked,
            current_user,
            registry.tool_servers(),
            registry,
            (row.card or {}).get("workflow_version"),
            (_entry.context or {}).get("replaced"),
        )
        entry = _record(locked, row, "undone", current_user)
    settle_pending(written, str(current_user.user_id))
    return HistoryEntryResponse.model_validate(entry)


def _undo_possible(entry: dict, user: User, listed: dict[str, str]) -> bool:
    """Whether the apply just recorded can be put back, read fresh after it landed."""
    try:
        applied = applied_intent(fresh=True)
        if entry["key"].startswith(store.FACTS):
            check = fact_binding.checker(str(user.user_id), listed, applied)
            return store.can_undo(
                entry["key"], entry["to"], entry["from"], {}, applied, binding=check
            )
        if entry["key"].startswith(store.PROCEDURE):
            return store.can_undo(entry["key"], entry["to"], entry["from"], {}, applied)
        config = DaemonConfig.from_env()
        rows = settings(applied, config, _may_change_models(user))
        current = {r["key"]: r for r in rows}
        if entry["key"].startswith(store.AGENT_NEED):
            current.update(agent_needs.current([entry["key"]], _may_save_agents(user)))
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


def _record(locked, row, outcome: str, user: User, replaced=None) -> dict:
    principal_id = getattr(user, "principal_id", None) or getattr(user, "user_id", None)
    return store.record(
        locked,
        row,
        outcome,
        user.username,
        principal_id and str(principal_id),
        replaced=replaced,
    )


_CEILING_FIELDS = {
    "act.reversible": "act_reversible",
    "act.irreversible": "act_irreversible",
    "act.four_eyes": "four_eyes",
}
# Which model a component calls is a platform setting, as in AI models.
_MODEL_WRITE = "platform.write"


def _change(
    key: str,
    expected: str,
    value: str,
    session,
    user: User,
    listed: dict[str, str],
    registry=None,
    workflow_version: int | None = None,
    restore: dict | None = None,
) -> dict:
    """Write ``value`` to ``key`` in ``session`` through Settings' own code, if
    it is ``expected`` now. Returns what to settle in INTENT.md once committed.
    ``listed`` is the live catalogue, tool name to server; ``workflow_version``
    the version a procedure was drafted at, ``restore`` the entry its apply
    replaced, which an undo puts back."""
    if not store.applicable(key):
        raise HTTPException(status_code=409, detail=f"Vigil can't change {key}")
    if key.startswith(store.FACTS):
        _change_binding(
            fact_binding.tool_of(key), expected, value, session, user, listed
        )
        return {}
    if key.startswith(store.PROCEDURE):
        # Only this Phase's entry in workflow.procedures, in this transaction.
        try:
            procedure.write(
                session,
                key,
                expected,
                value,
                user.username,
                workflow_version,
                str(user.user_id),
                restore,
            )
        except procedure.Refused as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from None
        return {}
    if key.startswith(store.AGENT_NEED):
        # The Agents screen's save, in its own transaction: the manifest is
        # saved before the history row, which a failure after it leaves out.
        deny_unless(user.user_id, agent_needs.SAVE_PERMISSION)
        try:
            agent_needs.write(key, expected, value, user, registry)
        except agent_needs.NeedChangeRefused as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from None
        return {}
    if key.startswith("model."):
        # The one model write the tick's automatic changes use too.
        deny_unless(user.user_id, _MODEL_WRITE)
        try:
            change_model(session, key, expected, value, str(user.user_id))
        except ModelChangeRefused as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {}
    now = next((r for r in settings() if r["key"] == key), None)
    if now is None or not store.same_value(now["value"], expected):
        shown = now["value"] if now else "unknown"
        raise HTTPException(
            status_code=409,
            detail=f"{key} is {shown} now, not {expected}: it changed since",
        )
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


def _change_binding(
    tool: str, expected: str, value: str, session, user: User, listed: dict[str, str]
) -> None:
    """A tool's binding to ``value`` through the class-row binding save, if it is
    ``expected`` now. A fact read is checked as the save checks it."""
    classified, now = fact_binding.stored_now(session, tool)
    try:
        before, after = fact_binding.parse(expected), fact_binding.parse(value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if now != fact_binding.canonical(before):
        raise HTTPException(
            status_code=409,
            detail=f"{tool}'s binding changed since: it is not the one this change starts from",
        )
    if not classified:
        raise HTTPException(
            status_code=409, detail=f"{tool} has no class yet; classify it first"
        )
    if after and after.get("facts"):
        server = after.get("server")
        if server not in set(listed.values()):
            raise HTTPException(
                status_code=409,
                detail=f"{server} is not connected; connect it to read facts from {tool}",
            )
        try:
            bindings.requested_facts(tool, server, after["facts"], listed)
        except bindings.InvalidBinding as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    write_binding(session, user, tool, before, after, listed)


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


router = APIRouter()
router.include_router(_autonomy)
router.include_router(_platform)
