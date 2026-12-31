"""Read and write the autonomy ceiling (#2918) — the frozen part (#4018).

The one ceiling API: the stored flags, the implied read/write/propose state,
whether the environment has locked the act flags, and four-eyes. ``/tools``
lists and sets each outside tool's effect class (#3304). Per-workflow tiers
(``PUT /api/autonomy/workflows/{id}``, #3624) stay console wiring in
``services/api/routers/autonomy.py``; ``CeilingResponse.workflows`` is an open
map, not frozen entry by entry.

Inactive accounts are refused by the auth dependency the mount adds to every
route, so the handlers read the caller with ``get_current_user``.
"""

import asyncio
import logging
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from core.auth.current_user import get_current_user, is_machine_request
from core.auth.permissions import deny_unless, permission_gate
from core.deps import provide_approvals, provide_mcp_registry, provide_restarter
from core.integrations import bindings
from core.integrations.mcp.registry import (
    MCPRegistry,
    live_mcp_tools,
    remote_servers,
)
from core.response.approval_service import (
    ActionNotFound,
    ApprovalService,
    NotHeld,
    left_offer,
    stop_interrupted,
)
from core.response.ceiling import (
    ON_TIGHTER_SWITCHES,
    RELEASED_PER_HOUR_MAX,
    CeilingRefusal,
    CeilingWriteError,
    _raises,
    ceiling_read,
    loosens,
    own_tool_names,
    raises_cap,
    read_ceiling,
    resume_ceiling,
    store_tool_binding,
    store_tool_class,
    tool_definition_hash,
    update_ceiling,
)
from core.response.config import managed_tool_key, managed_widening
from core.routing import Auth, RouterMeta, UnitOfWorkSession
from core.storage.models import ToolEffectClass, User

router = APIRouter()
logger = logging.getLogger(__name__)

ROUTER_META = RouterMeta(
    prefix="/api/v1/autonomy",
    tags=["autonomy"],
    auth=Auth.REQUIRED,
    legacy_prefixes=("/api/autonomy",),
)

_READ = [permission_gate("ai_autonomy.read")]
_WRITE = [permission_gate("ai_autonomy.write")]
_DECIDE = [permission_gate("ai_decisions.approve")]


class CeilingBody(BaseModel):
    """A partial edit of the stored ceiling. Omitted flags stay as they are.

    ``stopped`` is not a field here. Stop is ``POST /api/orchestrator/kill``
    and resume is ``POST /api/autonomy/resume``.
    """

    act_reversible: Optional[bool] = None
    act_irreversible: Optional[bool] = None
    four_eyes: Optional[bool] = None
    # Declared crown jewels left for a person (#5227). Off is a loosening.
    hold_crown_jewels: Optional[bool] = None
    # Step-score factors in force (#5277). Off is a loosening.
    confidence_precedent: Optional[bool] = None
    confidence_blind_spots: Optional[bool] = None
    confidence_run_quality: Optional[bool] = None
    confidence_proven_detection: Optional[bool] = None
    confidence_detector_score: Optional[bool] = None
    confidence_seen_before: Optional[bool] = None
    confidence_rule_guide: Optional[bool] = None
    confidence_outside_influence: Optional[bool] = None
    # Proposals the ceiling releases per hour (#5274). A higher number is a raise.
    released_per_hour: Optional[int] = Field(
        default=None, ge=0, le=RELEASED_PER_HOUR_MAX, strict=True
    )
    # Vigil applies model cards itself (#6062). On is a loosening.
    auto_model_changes: Optional[bool] = None
    # Vigil applies procedure cards itself (#7755). Off is a lowering.
    auto_procedures: Optional[bool] = None
    # Agent runs read tool output through the guarded reader (#7700). Off is a loosening.
    guarded_reader: Optional[bool] = None


class HeldAction(BaseModel):
    """One approved outside action a stop is still holding."""

    action_id: str
    action_type: str = ""
    title: str = ""
    target: str = ""
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    restricted: bool = False
    # When an earlier attempt with no recorded answer started: a release will not
    # send this act, as that attempt may have reached the tool (#6977).
    unanswered_at: Optional[str] = None


class CeilingResponse(BaseModel):
    act_reversible: bool
    act_irreversible: bool
    stopped: bool
    read: bool
    write: bool
    propose: bool
    environment_locked: bool
    four_eyes: bool
    # Latest stop. Null when autonomy is not stopped.
    stopped_by: Optional[str] = None
    stopped_at: Optional[str] = None
    stopped_by_label: Optional[str] = None
    # Workflow id to its own entry: tier, floor, bar (#5276), max_priority (#5770),
    # evidence, by, at (#3624),
    # plus by_label, the principal's name read now (#3642).
    workflows: Dict[str, Dict[str, Any]] = {}
    # Approved outside actions a stop is holding, including after resume.
    held: List[HeldAction] = []
    # On holds a model's act on a declared crown jewel or OT machine for a person (#5227, #7205).
    hold_crown_jewels: bool
    # Crown jewels in the applied site revision; 0 when none is declared.
    crown_jewels: int
    # Declared roles whose name marks OT in the applied site revision (#7205).
    ot_roles: int
    # Each on counts its factor in the step score (#5277); off leaves it out.
    confidence_precedent: bool
    confidence_blind_spots: bool
    confidence_run_quality: bool
    confidence_proven_detection: bool
    confidence_detector_score: bool
    confidence_seen_before: bool
    confidence_rule_guide: bool
    confidence_outside_influence: bool
    # Proposals the ceiling releases in any 60 minutes; 0 releases none (#5274).
    released_per_hour: int
    # On, the supervisory tick applies a qualifying model card itself and undoes
    # it when the follow-up reads worse (#6062).
    auto_model_changes: bool
    # On, the supervisory tick applies open procedure cards itself (#7755).
    auto_procedures: bool
    # On, agent runs read tool output through the guarded reader: the deciding
    # model does not read text the subject wrote (#7700).
    guarded_reader: bool


# On is the tighter value for these; off is a person's loosening.
_ON_TIGHTER = ("hold_crown_jewels", *ON_TIGHTER_SWITCHES)


def _view() -> CeilingResponse:
    return CeilingResponse(**ceiling_read())


def _http(exc: CeilingRefusal) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.detail)


@router.get("", dependencies=_READ, response_model=CeilingResponse)
def get_ceiling() -> CeilingResponse:
    try:
        return _view()
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Could not read the autonomy ceiling"
        ) from exc


@router.put("", dependencies=_READ, response_model=CeilingResponse)
def put_ceiling(
    body: CeilingBody,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
) -> CeilingResponse:
    """Edit the ceiling. The permission depends on the direction.

    Only lowering act flags or the hourly cap, turning automatic model changes
    or procedures off, or turning the crown-jewel hold, a step-score factor or the guarded
    reader on, is ``ai_autonomy.stop``. Raising a flag or the cap, turning
    automatic model changes or procedures on, changing four-eyes, or turning the hold, a
    factor or the guarded reader off is ``ai_autonomy.write``.
    """
    return write_ceiling(body, session, current_user)


def write_ceiling(
    body: CeilingBody, session: Session, current_user: User, *, joined: bool = False
) -> Optional[CeilingResponse]:
    """``put_ceiling``'s checks and write. ``joined`` writes in ``session`` and
    returns nothing: the caller commits, then settles INTENT.md's pending keys."""
    try:
        current = read_ceiling()
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Could not read the autonomy ceiling"
        ) from exc
    lowers = (
        not _raises(current.act_reversible, body.act_reversible)
        and not _raises(current.act_irreversible, body.act_irreversible)
        and not _raises(current.auto_model_changes, body.auto_model_changes)
        and not _raises(current.auto_procedures, body.auto_procedures)
        and body.four_eyes in (None, current.four_eyes)
        and all(
            getattr(body, k) in (None, True, getattr(current, k)) for k in _ON_TIGHTER
        )
        and not raises_cap(current.released_per_hour, body.released_per_hour)
    )
    perm = "ai_autonomy.stop" if lowers else "ai_autonomy.write"
    deny_unless(current_user.user_id, perm, session)
    edit = body.model_dump()
    if lowers:
        # A restated "on" is dropped, so a flag switched off since the read
        # above is not turned back on under ai_autonomy.stop.
        # The hold and the factors are the other way round: on is the lower,
        # a restated off drops.
        # The cap passes as it is; update_ceiling drops it if a lower since
        # the read above makes it a raise.
        edit = {
            k: (
                (None if v is False else v)
                if k in _ON_TIGHTER
                else v if k == "released_per_hour" else (None if v is True else v)
            )
            for k, v in edit.items()
        }
    try:
        update_ceiling(
            user_id=str(current_user.user_id),
            caller_is_service=is_machine_request(current_user),
            lowers_only=lowers,
            session=session if joined else None,
            **edit,
        )
        return None if joined else _view()
    except CeilingRefusal as exc:
        raise _http(exc) from exc
    except CeilingWriteError as exc:
        raise HTTPException(
            status_code=500, detail="Failed to save the autonomy ceiling"
        ) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Could not read the autonomy ceiling"
        ) from exc


class InterruptedCase(BaseModel):
    """An open case Needs you lists as interrupted by the emergency Stop."""

    case_id: str
    title: str = ""
    run_id: Optional[str] = None
    investigation_id: Optional[str] = None


class InterruptedCaseless(BaseModel):
    """A run with no case the Stop interrupted. Named, never started again."""

    run_id: str
    name: str = ""
    finished_at: Optional[str] = None


class InterruptedResponse(BaseModel):
    cases: List[InterruptedCase] = []
    caseless: List[InterruptedCaseless] = []


class ResumeBody(BaseModel):
    # Start again each case's run the emergency Stop interrupted (#7021).
    restart_interrupted: bool = False
    # The cases the person was offered (GET /interrupted). Only these start; one
    # that no longer waits is answered in not_started with why. Absent: every one.
    case_ids: Optional[List[str]] = Field(default=None, max_length=500)


class RestartedRun(BaseModel):
    case_id: Optional[str] = None
    title: str = ""
    investigation_id: Optional[str] = None
    # Why it did not start; empty for one that did.
    reason: str = ""


class ResumeResponse(CeilingResponse):
    # With restart_interrupted: the runs started again, and those that were not, with why.
    started: List[RestartedRun] = []
    not_started: List[RestartedRun] = []


@router.get("/interrupted", dependencies=_READ, response_model=InterruptedResponse)
def get_interrupted() -> InterruptedResponse:
    """What resume's "start the interrupted runs again" covers: the open cases
    Needs you lists from the emergency Stop, and its interrupted runs with no case,
    which are named and not started again."""
    try:
        return InterruptedResponse(**stop_interrupted())
    except Exception as exc:
        logger.exception("could not read the Stop's interrupted runs")
        raise HTTPException(
            status_code=503, detail="Could not read the interrupted runs"
        ) from exc


async def _restart(
    restarter, offered: Optional[List[str]]
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Started and not started. Runs after the resume landed, so a failure here
    is said in the answer rather than refusing a resume that happened."""
    try:
        cases = (await asyncio.to_thread(stop_interrupted))["cases"]
        left: List[Dict[str, Any]] = []
        if offered is not None:
            listed = {c["case_id"] for c in cases}
            cases = [c for c in cases if c["case_id"] in set(offered)]
            left = await asyncio.to_thread(
                left_offer, [one for one in offered if one not in listed]
            )
        if not cases:
            return [], left
        if restarter is None:
            why = "The orchestrator is not available"
            return [], [{**c, "reason": why} for c in cases] + left
        done = await restarter(cases)
        return done["started"], done["not_started"] + left
    except Exception:  # noqa: BLE001
        logger.exception("could not start the interrupted runs again")
        why = "The interrupted runs could not be started; start each from its case"
        return [], [{"reason": why}]


@router.post("/resume", dependencies=_WRITE, response_model=ResumeResponse)
async def post_resume(
    body: Optional[ResumeBody] = None,
    current_user: User = Depends(get_current_user),
    restarter=Depends(provide_restarter),
) -> ResumeResponse:
    """Restore the act flags minus anything lowered during the stop.

    Executes nothing. With ``restart_interrupted``, after the resume, each open
    case's run the emergency Stop interrupted starts again as whoever started it,
    whether or not automatic investigation is on; it stays as it is. A closed or
    parked case, or one held back by capacity or the hourly budget, is answered
    in ``not_started`` with why.
    """
    restart = bool(body and body.restart_interrupted)
    offered = body.case_ids if body else None
    try:
        if restart:
            # Starting a run is the same act as POST /api/v1/agent-runs.
            await asyncio.to_thread(deny_unless, current_user.user_id, "ai_chat.use")
        await asyncio.to_thread(
            lambda: resume_ceiling(
                user_id=str(current_user.user_id),
                caller_is_service=is_machine_request(current_user),
            )
        )
        started: List[Dict[str, Any]] = []
        not_started: List[Dict[str, Any]] = []
        if restart:
            started, not_started = await _restart(restarter, offered)
        view = await asyncio.to_thread(ceiling_read)
        return ResumeResponse(**view, started=started, not_started=not_started)
    except CeilingRefusal as exc:
        raise _http(exc) from exc
    except CeilingWriteError as exc:
        raise HTTPException(
            status_code=500, detail="Failed to save the autonomy ceiling"
        ) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Could not read the autonomy ceiling"
        ) from exc


def _principal(user: User) -> Optional[str]:
    return getattr(user, "principal_id", None) or getattr(user, "user_id", None)


# A released row runs at once, as the person who released it (#5059), unless an
# earlier attempt has no recorded answer: it may be in force, so it is not sent (#6977).
async def _run_released(
    actions, user: User, registry: MCPRegistry
) -> List[Dict[str, Any]]:
    from core.auth.tool_principal import Claims
    from core.response import containment
    from core.response.approval_service import sent_on_release

    principal = _principal(user)
    claims = Claims(
        username=user.username,
        person_id=principal and str(principal),
        agent_id=None,
        run_id=None,
        origin="person",
    )
    registry = await containment.live_registry(registry)
    report: List[Dict[str, Any]] = []
    for action in actions:
        sent, why = sent_on_release(action)
        entry = {
            "action_id": action.action_id,
            "title": action.title,
            "target": action.target,
            "sent": sent,
            "reason": why,
        }
        report.append(entry)
        if not sent:
            continue
        try:
            done = await containment.carry_out(action, claims, registry)
            if done.held:
                entry.update(sent=False, reason="autonomy is stopped again; it is held")
            elif done is action:  # carry_out claimed nothing
                entry.update(sent=False, reason="another call already holds it")
        except Exception:  # noqa: BLE001 — the rest still run
            logger.exception("released action %s not run", action.action_id)
            entry.update(sent=False, reason="it could not be run")
    return report


class ReleasedAct(BaseModel):
    """One act a release un-held: whether it was sent, and if not, why."""

    action_id: str
    title: str = ""
    target: str = ""
    sent: bool
    reason: str = ""


class ReleaseResponse(CeilingResponse):
    released: List[ReleasedAct] = []


@router.post("/held/release", dependencies=_DECIDE, response_model=ReleaseResponse)
async def post_release_held(
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
    registry: MCPRegistry = Depends(provide_mcp_registry),
) -> ReleaseResponse:
    """Clear the hold on every held action this person may decide, and send them,
    except an act with an unanswered start: it returns to "Interrupted" and is
    reported as not sent.

    Each released row writes one trail entry.
    """
    try:
        released = service.release_held(current_user.username, _principal(current_user))
        report = await _run_released(released, current_user, registry)
        return ReleaseResponse(**_view().model_dump(), released=report)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail="Failed to release the held actions"
        ) from exc


@router.post(
    "/held/{action_id}/release",
    dependencies=_DECIDE,
    response_model=ReleaseResponse,
)
async def post_release_action(
    action_id: str,
    service: ApprovalService = Depends(provide_approvals),
    current_user: User = Depends(get_current_user),
    registry: MCPRegistry = Depends(provide_mcp_registry),
) -> ReleaseResponse:
    """Clear the hold on one action and send it, as the person releasing it, unless
    an earlier attempt has no recorded answer: then it is not sent (#6977)."""
    try:
        updated = service.release_action(
            action_id, current_user.username, _principal(current_user)
        )
    except NotHeld as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ActionNotFound:
        raise HTTPException(
            status_code=404, detail=f"Approval not found: {action_id}"
        ) from None
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Approval not found: {action_id}")
    report = await _run_released([updated], current_user, registry)
    try:
        return ReleaseResponse(**_view().model_dump(), released=report)
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Could not read the autonomy ceiling"
        ) from exc


EffectClass = Literal["read", "read_unverified", "reversible", "irreversible"]


class ToolClassBody(BaseModel):
    # Required for a tool with no class yet (or withdrawn); omitted keeps the class.
    effect_class: Optional[EffectClass] = None
    # The definition hash the person saw (#5300). On a mismatch the answer is
    # 409 with the current definition; null says none was shown. Omitted, what
    # Vigil holds now is pinned.
    definition_hash: Optional[str] = None
    # The capability it answers (#5312) or the act it carries (#5313). Omitted
    # leaves it; null puts the shipped binding back; {} binds nothing;
    # {"capability": name} or {"act": kind, ...} binds it;
    # {"emulation": true} binds it as an emulator.
    binding: Optional[bindings.BindingBody] = None


class ToolBinding(BaseModel):
    # A capability, or an act with its carrier as stored (#5313). "emulation"
    # for an emulator (#5315), which emulation also says.
    capability: Optional[str] = None
    server: Optional[str] = None
    emulation: bool = False
    act: Optional[str] = None
    carrier: Optional[Dict[str, Any]] = None
    # The fact read in force on a capability binding, as validated (#5422).
    facts: Optional[Dict[str, Any]] = None


class ToolDefinition(BaseModel):
    """A tool as its server lists it: what a model reads, and what is pinned."""

    name: str
    description: str = ""
    inputSchema: Dict[str, Any] = {}


class ToolClassEntry(BaseModel):
    """One outside tool. ``effect_class`` is None while it is unclassified or
    withdrawn."""

    name: str
    effect_class: Optional[EffectClass] = None
    classified_by: Optional[str] = None
    classified_at: Optional[str] = None
    # The definition the registry holds now, as its server lists it, and its hash.
    definition: Optional[ToolDefinition] = None
    definition_hash: Optional[str] = None
    # A remote server's tool: classifying it pins its definition (#5300).
    remote: bool = False
    pinned_hash: Optional[str] = None
    # Its definition no longer matches the pin; offered to no agent until a
    # person classifies it again. The pinned definition is then shown too.
    withdrawn: bool = False
    pinned_definition: Optional[ToolDefinition] = None
    # The capability it answers in force, and whether that is the shipped file's
    # or a person's ("person" with no binding: a person bound nothing). The
    # shipped binding is shown whichever is in force.
    binding: Optional[ToolBinding] = None
    binding_source: Optional[Literal["file", "person"]] = None
    shipped_binding: Optional[ToolBinding] = None


def _binding(b: Optional[bindings.Binding]) -> Optional[ToolBinding]:
    if b is None:
        return None
    if b.carrier:
        return ToolBinding(
            server=b.server,
            act=b.carrier["act"],
            carrier=bindings.stored_carrier(b.carrier),
        )
    emulator = b.capability == bindings.EMULATION
    return ToolBinding(
        capability=b.capability, server=b.server, emulation=emulator, facts=b.facts
    )


def _server(name: str, remote: frozenset) -> bool:
    return any(name.startswith(f"{server}_") for server in remote)


def _state(
    row: Optional[ToolEffectClass], held: Optional[dict]
) -> tuple[bool, Optional[dict]]:
    """Whether the row is withdrawn, and the tool's current definition.

    A held definition that is not the pin counts as withdrawn before the
    registry has written it, as the registry already withholds it.
    """
    if row is None:
        return False, held
    # A withdrawn row with nothing held now shows the definition it changed to.
    current = held or row.changed_definition
    withdrawn = row.changed_definition is not None or bool(
        row.pinned_hash and held and tool_definition_hash(held) != row.pinned_hash
    )
    return withdrawn, current if withdrawn else held


def _entry(
    row: Optional[ToolEffectClass],
    name: str,
    held: Optional[dict],
    remote: frozenset,
) -> ToolClassEntry:
    withdrawn, current = _state(row, held)
    shipped = bindings.shipped().get(name)
    raw = row.binding if row is not None else None
    in_force = shipped if raw is None else bindings.from_row(name, raw)
    return ToolClassEntry(
        name=name,
        effect_class=None if row is None or withdrawn else row.effect_class,
        classified_by=row.classified_by if row is not None else None,
        classified_at=(
            row.classified_at.isoformat()
            if row is not None and row.classified_at
            else None
        ),
        definition=current,
        definition_hash=tool_definition_hash(current) if current else None,
        remote=_server(name, remote),
        pinned_hash=row.pinned_hash if row is not None else None,
        withdrawn=withdrawn,
        pinned_definition=row.pinned_definition if withdrawn else None,
        binding=_binding(in_force),
        binding_source="person" if raw is not None else ("file" if shipped else None),
        shipped_binding=_binding(shipped),
    )


@router.get("/capabilities", dependencies=_READ, response_model=List[str])
def list_capabilities() -> List[str]:
    """The capabilities a person may bind an outside tool to."""
    return list(bindings.BINDABLE)


def _exposed(registry: MCPRegistry) -> set[str]:
    """Outside tool names the connected servers offer now."""
    own = own_tool_names()
    return {t["name"] for t in live_mcp_tools(registry) if t["name"] not in own}


@router.get("/tools", dependencies=_READ, response_model=List[ToolClassEntry])
def list_tool_classes(
    session: UnitOfWorkSession,
    registry: MCPRegistry = Depends(provide_mcp_registry),
) -> List[ToolClassEntry]:
    """Every stored class, and each unclassified name a connected server exposes,
    with the definition the registry holds for it."""
    exposed = _exposed(registry)  # refreshes the registry, writing any withdrawal
    rows = {row.tool_name: row for row in session.query(ToolEffectClass).all()}
    held, remote = registry.held_definitions(), remote_servers()
    names = rows.keys() | exposed
    return [_entry(rows.get(n), n, held.get(n), remote) for n in sorted(names)]


@router.put("/tools/{name}", dependencies=_READ, response_model=ToolClassEntry)
def put_tool_class(
    name: str,
    body: ToolClassBody,
    session: UnitOfWorkSession,
    current_user: User = Depends(get_current_user),
    registry: MCPRegistry = Depends(provide_mcp_registry),
) -> ToolClassEntry:
    """Set one tool's class, its binding, or both. The permission depends on
    the direction.

    Loosening, or classifying an unclassified or withdrawn name, is a person's
    ``ai_autonomy.write`` and is refused while stopped; so is binding a tool to
    a capability or an act, or putting back a shipped binding that binds one. Tightening,
    and binding nothing, is ``ai_autonomy.stop``, which a service account may
    hold. A person's classification of a remote server's tool pins the
    definition held now.
    """
    own = name in own_tool_names()
    # The row first: a withdrawn tool is not exposed, but it is still classifiable.
    row = None if own else session.get(ToolEffectClass, name)
    if row is None and (own or name not in _exposed(registry)):
        raise HTTPException(status_code=404, detail="No outside tool by that name")
    remote = remote_servers()
    held = registry.held_definitions().get(name)
    withdrawn, current = _state(row, held)
    before = None if row is None or withdrawn else row.effect_class
    after = body.effect_class or before
    if after is None:
        raise HTTPException(
            status_code=422,
            detail="effect_class is required: the tool has no class yet",
        )
    bind_before = row.binding if row is not None else None
    bind_after = bind_before
    listed = registry.tool_servers()
    try:
        if "binding" in body.model_fields_set:
            shipped = bindings.shipped().get(name)
            server = (
                listed.get(name)
                or (bind_before or {}).get("server")
                or (shipped.server if shipped else None)
            )
            bind_after = bindings.requested_binding(name, body.binding, server, listed)
        reclass = after != before
        rebind = bind_after != bind_before
        if rebind:
            bindings.refuse_clash(name, bind_after)
    except bindings.Unbound as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except bindings.InvalidBinding as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not reclass and not rebind:
        return _entry(row, name, held, remote)
    machine = is_machine_request(current_user)
    # Only a person pins: a machine's tightening leaves the pin, and a withdrawal.
    pin = current if (withdrawn or _server(name, remote)) and not machine else None
    if (reclass and loosens(before, after)) or (
        rebind and bindings.binding_loosens(name, bind_after)
    ):
        _may_loosen(session, current_user)
    else:
        deny_unless(current_user.user_id, "ai_autonomy.stop", session)
    # A tool INTENT.md names (#5811): a local change may only narrow it.
    key = managed_tool_key(name, listed.get(name))
    if key:
        requested: Dict[str, Any] = {}
        if reclass:
            requested["class"] = after
            if pin is not None:
                requested["definition_hash"] = tool_definition_hash(pin)
        if rebind:
            requested["binding"] = bind_after
        refused = managed_widening(key, requested)
        if refused:
            raise HTTPException(status_code=409, detail=refused)
    shown = "definition_hash" in body.model_fields_set
    if shown and ((current and tool_definition_hash(current)) != body.definition_hash):
        raise HTTPException(
            status_code=409,
            detail={
                "message": "The tool's definition changed since it was shown",
                "definition": current,
                "definition_hash": tool_definition_hash(current) if current else None,
            },
        )
    actor = current_user.principal_id
    if reclass:
        store_tool_class(session, name, before, after, actor, pin=pin)
    if rebind:
        store_tool_binding(session, name, bind_before, bind_after, actor)
    return _entry(session.get(ToolEffectClass, name), name, held, remote)


def _may_loosen(session: Session, user: User) -> None:
    """What loosening a tool's class or binding needs: a person's
    ``ai_autonomy.write``, and autonomy not stopped."""
    deny_unless(user.user_id, "ai_autonomy.write", session)
    if is_machine_request(user):
        raise HTTPException(
            status_code=403,
            detail="A service account or API token cannot loosen a tool's class "
            "or bind it to a capability or an act",
        )
    try:
        stopped = read_ceiling().stopped
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Could not read the autonomy ceiling"
        ) from exc
    if stopped:
        raise HTTPException(status_code=409, detail="Stopped: resume first")


def write_binding(
    session: Session,
    user: User,
    name: str,
    before: Optional[dict],
    after: Optional[dict],
    listed: Dict[str, str],
) -> None:
    """``put_tool_class``'s binding save on its own, in ``session``: the clash
    check, the permission for the direction, INTENT.md's managed tool, then
    :func:`store_tool_binding` with its trail entry. A supervisory card that
    adds a fact read (#6227) applies and undoes through this."""
    try:
        bindings.refuse_clash(name, after)
    except bindings.InvalidBinding as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if bindings.binding_loosens(name, after):
        _may_loosen(session, user)
    else:
        deny_unless(user.user_id, "ai_autonomy.stop", session)
    key = managed_tool_key(name, listed.get(name))
    refused = key and managed_widening(key, {"binding": after})
    if refused:
        raise HTTPException(status_code=409, detail=refused)
    store_tool_binding(session, name, before, after, user.principal_id)
