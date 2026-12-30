# The one way the TypeScript agent layer reaches a Python tool. Bounds are applied
# here rather than after serialisation, which would malform the result.

from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import nullcontext
from datetime import datetime
from typing import Any, ContextManager, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from core.agents.attribution import (
    TrailWriteError,
    append_now,
    attributed,
    bound_claims,
    current_claims,
    effectful,
    note_tool,
)
from core.agents.integration_tools import resolve_integration_call
from core.agents.internal_auth import accepted, authorise, authorise_run
from core.agents.mcp_tools import MCPFailure, execute_mcp_tool, split_tool_name
from core.agents.search_ceiling import SearchAfterClose, cap_search_args
from core.agents.tool_registry import (
    MANIFEST,
    READ_PERMISSION_WRITES,
    execute_backend_tool,
    read_tools,
    required_permission,
)
from core.auth import sign_ins, tool_principal
from core.auth.permissions import permission_refusal
from core.auth.principals import SYSTEM_PRINCIPAL_ID
from core.auth.tool_principal import SYSTEM_UNDO, Claims
from core.cases.case_access import lost_reader, run_home
from core.deps import provide_mcp_registry
from core.detections import weakness_retests, weaknesses
from core.exceptions import CaseClosed
from core.integrations import bindings
from core.integrations.mcp.registry import MCPRegistry
from core.integrations.mcp.surface import acting_as
from core.llm.tool_schemas import CALL_INTEGRATION_TOOL
from core.response import capture, containment, containment_tests, emulation
from core.response.approval_service import (
    ActionStatus,
    ApprovalService,
    NotUndoable,
    accepted_by,
)
from core.response.ceiling import (
    STOPPED,
    direct_act_refusal,
    execution_held,
    gated_tools,
    tool_definition_hash,
    unattended_refusal,
)
from core.routing import Auth, RouterMeta
from core.skills.skill_library import READ_SKILL_TOOL
from core.skills.skill_usage import record_skill_read
from core.storage.unit_of_work import unit_of_work
from core.workflows.redecision_hold import redecision_close

router = APIRouter()

ROUTER_META = RouterMeta(
    prefix="/internal/tools",
    tags=["internal-tools"],
    auth=Auth.ROUTER_MANAGED,
    reason=(
        "A shared secret: the caller is the agent layer, not a session. Reachability\n"
        "is the NetworkPolicy's job since ADR 0014, not a loopback check."
    ),
)
logger = logging.getLogger(__name__)

SOURCE_SYSTEM = "vigil"


class Bounds(BaseModel):
    max_rows: int = Field(..., gt=0)
    timeout_ms: int = Field(..., gt=0)


class InvokeRequest(BaseModel):
    tool: str
    args: Dict[str, Any] = Field(default_factory=dict)
    bounds: Bounds
    # An API-signed token for the session's user (core/auth/tool_principal.py) and
    # ToolPrincipal in contracts/tool.ts: a person's, or a run's with no username
    # when no person started it. Absent is refused (#3306).
    principal: Optional[str] = None
    # The Vigil agent this call runs for, when one does (#1560). It rides the
    # turn rather than the harness because a compose run shares one harness
    # across phases run by different agents. Absent means unattributed: a
    # skill read is still counted, with no agent to credit.
    agent_id: Optional[str] = None
    # Set when the agent layer is running a call a person already approved.
    # A direct-action tool is refused without them: the token alone is not
    # an approval, and the row is what names the call and its arguments.
    run_id: Optional[str] = None
    checkpoint_id: Optional[str] = None
    # Or an approved row that names this call itself: a containment (#5059).
    action_id: Optional[str] = None


# owner only where the kind's own default (facts.json failure_owners) is wrong;
# source, the system the call was tried against, once the tool resolved to one.
def _failure(
    kind: str,
    *,
    owner: Optional[str] = None,
    source: Optional[str] = None,
    **detail: Any,
) -> Dict[str, Any]:
    failure = {"kind": kind, **detail, **({"owner": owner} if owner else {})}
    return {
        "ok": False,
        "failure": failure,
        **({"sourceSystem": source} if source else {}),
    }


NOT_IN_TRY = "not taken in a try"


def _not_in_try(body: InvokeRequest, registry: MCPRegistry) -> bool:
    """Whether a try of an unsaved agent (#5674) must refuse this call: one of
    Vigil's own tools gated by more than a read permission, or an outside tool
    whose stored class is not a read. An integration call is judged as the tool
    it names; one that names nothing reachable is refused."""
    tool = body.tool
    if tool == CALL_INTEGRATION_TOOL:
        try:
            tool, _ = resolve_integration_call(registry, body.args)
        except MCPFailure:
            return True
    return tool not in read_tools([tool])


async def _note_skill_read(body: InvokeRequest) -> None:
    """Count one skill use (#1560), after the read is known to have succeeded.

    Only a read of the skill body counts: a follow-up read of a supporting
    file is the same use, not another one. Runs with no agent behind them
    record an unattributed read rather than an invented id. A failed insert
    is logged and swallowed — the usage log must never fail the tool call it
    is counting — and the write runs off the event loop.
    """
    if body.tool != READ_SKILL_TOOL or body.args.get("file"):
        return
    name = body.args.get("name")
    if not isinstance(name, str) or not name:
        return
    try:
        await asyncio.to_thread(record_skill_read, name, body.agent_id)
    except Exception:  # noqa: BLE001
        logger.exception("recording the read of skill %s failed", name)


# Where a tool that answers an envelope keeps the rows. Read as one object the whole
# envelope is one row, so max_rows never bites however much came back.
_ENVELOPE_ROWS = ("results", "rows", "events", "items", "data")


# Whatever the ladder returned, as rows (None is refused before this, #6340). A
# bare mapping is one row, so a single object is not read as an empty result.
def _rows(result: Any) -> List[Any]:
    if isinstance(result, list):
        return result
    if isinstance(result, dict):
        # An envelope reporting a failure is not an empty result: unwrapping it to its
        # own empty rows list reads as "the query ran and found nothing", which is the
        # one answer a hunt must not confuse with "the query could not be run".
        if result.get("error"):
            return [result]
        for field in _ENVELOPE_ROWS:
            held = result.get(field)
            if isinstance(held, list):
                return held
    return [result]


# A package a tool sent as an embedded blob (#7656) reaches a run as what it is,
# never its bytes: from a compromised host, and too large for any context.
def _blob_summary(row: Any) -> Any:
    if not (isinstance(row, dict) and isinstance(row.get("blob"), str)):
        return row
    return {
        "type": "resource",
        "name": row.get("name"),
        "mime_type": row.get("mime_type"),
        "size": len(row["blob"]) * 3 // 4 - row["blob"][-2:].count("="),
        "note": "a package, not shown: Vigil keeps a capture it asked for as case evidence",
    }


# The ladder reports a failure in-band rather than raising, so that shape is read
# back out here.
def _errored(result: Any) -> Optional[str]:
    if isinstance(result, dict) and isinstance(result.get("error"), str):
        return result["error"]
    return None


# What Vigil stored from a weakness test's answer (#7381), on the first object
# that holds weaknesses, so the agent reads it with the answer it came from.
def _with_note(result: Any, note: Dict[str, Any]) -> Any:
    items = result if isinstance(result, list) else [result]
    for i, item in enumerate(items):
        if isinstance(item, dict) and isinstance(item.get("weaknesses"), list):
            noted = {**item, "vigil_stored": note}
            if not isinstance(result, list):
                return noted
            return [*result[:i], noted, *result[i + 1 :]]
    return result


# The names a row cap travels under: "limit" alone misses splunk_execute's max_results,
# and the MCP servers are the ones that answer in bulk.
_ROW_CAP_ARGS = ("limit", "max_results", "max_count")


# The cap reaches the tool rather than only its answer, and a caller asking for less
# keeps its own number. What ignores the cap is still truncated below.
#
# Only names the call already carries are lowered: setting all of them would hand a
# tool a keyword its signature does not take. When the call names none, a cap is
# attached only if the tool's schema already declares one — get_finding takes
# finding_id alone, and injecting limit made every point-read invalid_args.
def _schema_row_caps(
    tool: str, registry: Optional["MCPRegistry"] = None
) -> Optional[Dict[str, Dict[str, Any]]]:
    """The row-cap arguments ``tool`` declares, each with its schema, or None if
    nothing describes it.

    MANIFEST covers the backend tools. An MCP tool is described by the registry
    instead, and looking only in MANIFEST reported every one of them as
    undescribed -- which is how ``limit`` came to be sent to tools that do not
    take one.
    """
    properties = _schema_properties(tool, registry)
    if properties is None:
        return None
    return {name: properties[name] for name in _ROW_CAP_ARGS if name in properties}


def _schema_properties(
    tool: str, registry: Optional["MCPRegistry"] = None
) -> Optional[Dict[str, Any]]:
    """The arguments ``tool``'s input schema declares, or None if nothing describes it."""
    spec = MANIFEST.get(tool)
    if spec is None and registry is not None:
        try:
            spec = next(
                (t for t in registry.get_all_tools() if t.get("name") == tool), None
            )
        except Exception:  # noqa: BLE001 - an unreadable registry describes nothing
            spec = None
    if spec is None:
        return None
    return (spec.get("input_schema") or spec.get("inputSchema") or {}).get(
        "properties"
    ) or {}


def _scoped(
    args: Dict[str, Any],
    tool: str,
    limits: "emulation.Emulation",
    registry: Optional["MCPRegistry"] = None,
) -> Dict[str, Any]:
    """An emulator's call as sent: the hostname and target in their listed
    spelling, a workload as its listed ``<ns>/<name>``, and the listed hosts in ``allowed_hosts`` when the schema declares
    that argument, as ``_bounded`` fills a declared row cap. Never sent
    otherwise: it would be a keyword the tool does not take."""
    scoped = {**args}
    for field in ("hostname", "target"):
        name = str(args.get(field) or "").strip()
        listed = limits.listed(name) if name else None
        if listed:
            scoped[field] = listed
    workload = str(args.get("workload") or "").strip()
    if workload and (listed := limits.listed_workload(workload)):
        scoped["workload"] = listed
    declared = (_schema_properties(tool, registry) or {}).get("allowed_hosts")
    if declared is None:
        return scoped
    kind = declared.get("type") if isinstance(declared, dict) else None
    hosts = limits.hosts
    scoped["allowed_hosts"] = ", ".join(hosts) if kind == "string" else list(hosts)
    return scoped


def _targeted(
    args: Dict[str, Any],
    tool: str,
    limits: "emulation.Emulation",
    registry: Optional["MCPRegistry"] = None,
) -> Dict[str, Any]:
    """A weakness_test call as sent: a target named exactly in its listed
    spelling (a URL as asked), and the listed targets in ``allowed_targets``
    only when the schema declares it, as ``_scoped`` sends ``allowed_hosts``."""
    scoped = {**args}
    target = str(args.get("target") or "").strip()
    listed = limits.listed_target(target) if target else None
    if listed and listed.lower() == target.lower():
        scoped["target"] = listed
    declared = (_schema_properties(tool, registry) or {}).get("allowed_targets")
    if declared is None:
        return scoped
    kind = declared.get("type") if isinstance(declared, dict) else None
    targets = limits.test_targets
    scoped["allowed_targets"] = (
        ", ".join(targets) if kind == "string" else list(targets)
    )
    return scoped


# A server that bounds its own row cap refuses a call past it rather than answering
# fewer rows: mcp-shodan 1.0.34 takes max_results up to 100, and the 200 a chat turn
# carries made every shodan_search invalid.
def _ceiling(max_rows: int, schema: Optional[Dict[str, Any]]) -> int:
    maximum = (schema or {}).get("maximum")
    if isinstance(maximum, (int, float)) and not isinstance(maximum, bool):
        return min(max_rows, int(maximum))
    return max_rows


def _bounded(
    args: Dict[str, Any],
    max_rows: int,
    tool: str,
    registry: Optional["MCPRegistry"] = None,
) -> Dict[str, Any]:
    declared = _schema_row_caps(tool, registry) or {}
    named = [name for name in _ROW_CAP_ARGS if name in args]
    if named:
        lowered = {}
        for name in named:
            ceiling = _ceiling(max_rows, declared.get(name))
            value = args[name]
            lowered[name] = min(value, ceiling) if isinstance(value, int) else ceiling
        return {**args, **lowered}

    if not declared:
        # Nothing describes a row cap on this tool, or it has none. Sending one
        # anyway is a keyword its signature does not take; what it answers is
        # still truncated below, so the cap is not lost by not being sent.
        return {**args}
    name = next(iter(declared))
    return {**args, name: _ceiling(max_rows, declared[name])}


# The telemetry plane the rows came out of, which is what a hunt counts corroboration
# over. One label for everything leaves a worker's own typed string as the only domain.
def _source_system(tool: str, registry: MCPRegistry) -> str:
    try:
        split = split_tool_name(tool, registry.get_active_servers())
    except Exception:  # noqa: BLE001 — a registry that cannot be read names no server
        return SOURCE_SYSTEM
    return SOURCE_SYSTEM if split is None else split[0]


def _definition_hash(tool: str, registry: MCPRegistry) -> Optional[str]:
    """The hash of the definition the registry holds for ``tool``, as the pin hashes it.

    None when nothing is held under that name: no hash is better than a made-up one.
    """
    try:
        held = registry.held_definitions().get(tool)
    except Exception:  # noqa: BLE001 — a registry that cannot be read holds nothing
        return None
    return None if held is None else tool_definition_hash(held)


def _norm_args(value: Any) -> Any:
    """A shape two JSON parsers can agree on.

    ``1`` and ``1.0`` are the same argument. A bool is not a number, and key
    order is not part of the call.
    """
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, list):
        return [_norm_args(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _norm_args(item) for key, item in sorted(value.items())}
    return str(value)


def _args_match(stored: Any, sent: Dict[str, Any]) -> bool:
    if not isinstance(stored, str):
        return False
    try:
        parsed = json.loads(stored or "{}")
    except (ValueError, TypeError):
        return False
    if not isinstance(parsed, dict):
        return False
    return _norm_args(parsed) == _norm_args(sent)


def _direct_action_refusal(
    body: InvokeRequest, tool: str, args: Dict[str, Any]
) -> Optional[str]:
    """Why this direct-action call may not run, or None when an approval covers it.

    The agent layer parks the call and a person approves that checkpoint. This
    repeats the check: a caller that holds the internal token and names the
    tool itself does not get to skip it. A reversible, irreversible or
    unclassified outside tool needs the approval; a read, and Vigil's own
    tools, are not this function's concern.
    """
    if tool not in gated_tools([tool]):
        return None
    if body.action_id:
        return _approved_row_refusal(body.action_id, tool, args)
    if not body.run_id or not body.checkpoint_id:
        return f"{tool} changes the estate and no approval covers this call"
    try:
        found = _checkpoint_action(body, tool, args)
    except Exception:  # noqa: BLE001 — unreadable is not approved
        logger.exception("could not read approvals for %s", body.run_id)
        return f"{tool} changes the estate and its approval could not be read"
    if found is None:
        return f"{tool} changes the estate and no approval covers this call"
    return None


def _checkpoint_action(body: InvokeRequest, tool: str, args: Dict[str, Any]):
    """The approved checkpoint row that names this exact call, or None."""
    for action in ApprovalService().list_actions(
        status=ActionStatus.APPROVED, workflow_run_id=body.run_id
    ):
        params = action.parameters or {}
        if (
            str(params.get("checkpoint_id") or "") == body.checkpoint_id
            and params.get("tool") == tool
            and _args_match(params.get("args"), args)
        ):
            return action
    return None


def _note_checkpoint_call(
    body: InvokeRequest,
    claims: Claims,
    tool: str,
    args: Dict[str, Any],
    result: Any,
    handled: bool,
    error: Optional[str],
) -> None:
    """What a person-approved call answered, on the checkpoint row they approved:
    its permitted-by is already their acceptance, so the call is one row (#7016).
    Never raises: the call has been made."""
    try:
        action = _checkpoint_action(body, tool, args)
        if action is None:
            return
        if handled and error is None:
            error = _errored(result)
        elif error is None:
            error = f"no such tool: {tool}"
        ApprovalService().update_row(
            action.action_id,
            ActionStatus.APPROVED.value,
            None,
            {
                "tool": tool,
                "run_by": claims.username,
                "permitted": accepted_by(action.approved_by),
                "state": "failed" if error else "done",
                **(
                    {"error": error}
                    if error
                    else {
                        "answer": _blob_summary(
                            next((r for r in _rows(result) if isinstance(r, dict)), {})
                        )
                    }
                ),
            },
        )
    except Exception:  # noqa: BLE001
        logger.exception("result of %s not recorded on its approval", tool)


def _admits_capture(action: Any, tool: str) -> bool:
    """Whether ``tool`` is the capture ask, read or fetch of the carrier that
    carried ``action``, an isolation recorded requested or done (#7656): what
    permitted the isolation permits its capture."""
    from core.response.capture import _entry, _wants

    if action is None or not _wants(action):
        return False
    entry = _entry((action.execution_result or {}).get("vendor"))
    return entry is not None and tool in bindings.capture_tools(entry)


def _capture_admitted(action_id: Optional[str], tool: str) -> bool:
    if not action_id:
        return False
    try:
        return _admits_capture(ApprovalService().get_action(action_id), tool)
    except Exception:  # noqa: BLE001 — unreadable admits nothing
        logger.exception("could not read approval %s", action_id)
        return False


def _approved_row_refusal(
    action_id: str, tool: str, args: Dict[str, Any]
) -> Optional[str]:
    """None when ``action_id`` is an approved, unheld row naming this exact call,
    claimed for running (core/response/containment.py carry_out); or, once that
    isolation is recorded, a call of its carrier's capture tools."""
    try:
        action = ApprovalService().get_action(action_id)
    except Exception:  # noqa: BLE001 — unreadable is not approved
        logger.exception("could not read approval %s", action_id)
        return f"{tool} changes the estate and its approval could not be read"
    params = (action.parameters or {}) if action is not None else {}
    if _admits_capture(action, tool):
        return None
    if (
        action is not None
        and action.status == ActionStatus.APPROVED.value
        and not action.held
        and (action.execution_result or {}).get("state") == "running"
        and not params.get("checkpoint_id")
        and params.get("tool") == tool
        and _args_match(params.get("args"), args)
    ):
        return None
    return f"{tool} changes the estate and no approval covers this call"


def _stopped(tool: str) -> bool:
    """A stop refuses every gated outside call, whoever makes it (#5059)."""
    return tool in gated_tools([tool]) and execution_held()


class RunBeforeClose(CaseClosed):
    """A run's act refused because its case closed after the run started (#7150)."""

    def __init__(self, case_id: str, closed_at: str, tool: str):
        super().__init__(case_id, closed_at=closed_at)
        self.message = (
            f"{tool} was not called: case {case_id} was closed at {closed_at}, "
            "after this run started, and a run from before a close cannot act. "
            "A new run on the case can."
        )


def _on_current_case(run_id: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """A run a merge moved that names a case it was moved off names the case it
    is on now (#7105), to read or to write. Any other case is left as named."""
    named = {
        one
        for value in args.values()
        for one in (value if isinstance(value, list) else [value])
        if isinstance(one, str)
    }
    if not named:
        return args
    with unit_of_work() as session:
        home = run_home(session, run_id)
    if home is None or not named & set(home.moved_from):
        return args

    def swap(one: Any) -> Any:
        return home.home if isinstance(one, str) and one in home.moved_from else one

    return {
        key: [swap(one) for one in value] if isinstance(value, list) else swap(value)
        for key, value in args.items()
    }


def _closed_before(
    body: InvokeRequest, claims: Claims, tool: str, args: Dict[str, Any]
) -> Optional[RunBeforeClose]:
    """The refusal for a run started before its case's last close, else None. A
    checkpoint a person approved before the close still runs."""
    from core.cases.close_stop import before_close

    found = before_close(claims.run_id)
    if found is None:
        return None
    case_id, closed_at = found
    if body.checkpoint_id and body.run_id:
        try:
            action = _checkpoint_action(body, tool, args)
        except Exception:  # noqa: BLE001 — unreadable is not approved
            logger.exception("could not read approvals for %s", body.run_id)
            action = None
        approved_at = action and action.approved_at
        if (
            approved_at
            and datetime.fromisoformat(approved_at.replace("Z", "+00:00")).replace(
                tzinfo=None
            )
            < closed_at
        ):
            return None
    when = closed_at.isoformat() + "Z"
    try:
        from core.storage.service import OPEN
        from core.workflows.run_bridge_router import _add_activity

        _add_activity(
            case_id,
            "agent_act_after_close",
            f"Run {claims.run_id} tried {tool} after the case closed; it was refused.",
            {"run_id": claims.run_id, "tool": tool, "closed_at": when},
            write=OPEN,  # Vigil's note about the close: never sealed (#6967)
        )
    except Exception:  # noqa: BLE001 — the act is refused either way
        logger.exception("refusal of %s not noted on case %s", tool, case_id)
    return RunBeforeClose(case_id, when, tool)


class ClosedCase(CaseClosed):
    """A run's direct containment or release refused: its case is closed. The
    message says how to go on, by whose conclusion stands."""

    def __init__(self, case_id: str, closed_at: Optional[str], message: str):
        super().__init__(case_id, closed_at=closed_at)
        self.message = message


def _closed_for_direct(claims: Claims, tool: str, args: Dict[str, Any]):
    """The refusal for a run no person started that calls a containment or
    release tool on a closed case, else None. Nothing is written but a note on
    the case: no action row, no Not taken. Every case the call's row would be
    written on must be closed, read under the case lock."""
    from core.cases.close_stop import last_close
    from core.cases.closure import (
        CHALLENGE_TOOL,
        api_category,
        conclusion_author,
        person_concluded,
    )
    from core.response.approval_service import _cases_closed, _lock_case_statuses
    from core.storage.models import CaseClosureInfo

    run = containment.unattended(claims)
    found = containment.direct_cases(tool, args, run) if run else None
    if found is None:
        return None
    cases, target = found
    with unit_of_work() as session:
        if not _cases_closed(_lock_case_statuses(session, cases), cases):
            return None
        closure = session.get(CaseClosureInfo, cases[0])
        concluded = person_concluded(session, closure)
        stands = (
            f"{api_category(closure.closure_category)}, by {conclusion_author(closure)}"
            if concluded
            else None
        )
    case_id = cases[0]
    closed = last_close(case_id)
    when = closed.isoformat() + "Z" if closed else None
    head = f"{tool} was not called: case {case_id} is closed"
    if stands:
        how = (
            f", and a person's conclusion stands on it ({stands}). If your evidence "
            f"says it is wrong, call {CHALLENGE_TOOL} on the case with the conclusion "
            f"you would reach and that evidence, then call {tool} again. If you "
            "agree with the conclusion, a person has to reopen the case."
        )
    else:
        how = (
            f". Call update_case with status open and a reason, then call {tool} again."
        )
    try:
        from core.storage.service import OPEN
        from core.workflows.run_bridge_router import _add_activity

        _add_activity(
            case_id,
            "agent_act_on_closed_case",
            f"Run {claims.run_id} tried {tool} on {target}, but the case is closed; "
            "it was refused.",
            {"run_id": claims.run_id, "tool": tool, "target": target},
            write=OPEN,  # Vigil's note about the close: never sealed (#6967)
        )
    except Exception:  # noqa: BLE001 — the act is refused either way
        logger.exception("refusal of %s not noted on case %s", tool, case_id)
    return ClosedCase(case_id, when, head + how + " Nothing was changed.")


class Denied(Exception):
    """Not allowed for whom the call runs as. A run parks on the reason."""


def _denial(claims: Claims, tool: str, args: Dict[str, Any]) -> Optional[str]:
    """Why the call that runs may not run for whom it runs as, or None (#3306).

    A person is held to their live role, a run no person started to the
    autonomy ceiling. An integration call is checked as the tool it names.
    """
    if claims is SYSTEM_UNDO:
        # Only an approved row's exact call: _direct_action_refusal holds it to that.
        return None
    permission = required_permission(tool)
    if claims.username:
        # An outside tool names no permission of its own; reaching an
        # integration takes integrations.read, as finding its tools does.
        from core.response.ceiling import own_tool_names

        needed = permission or (
            None if tool in own_tool_names() else "integrations.read"
        )
        refusal = permission_refusal(needed) if needed else None
        return None if refusal is None else refusal["error"]
    writes = not (permission or "").endswith(".read") or tool in READ_PERMISSION_WRITES
    return unattended_refusal(tool, writes=writes, run_id=claims.run_id, args=args)


def _note_unbound(tool: str) -> None:
    """A call that names nobody has no claims to record it against."""
    try:
        append_now(
            {
                "action": "agent.tool.outcome",
                "actor": SYSTEM_PRINCIPAL_ID,
                "tool": tool,
                "outcome": "denied",
                "reason": "no principal",
            }
        )
    except TrailWriteError:
        logger.exception("refusal of unbound %s was not recorded", tool)


def _recording(tool: str, body: InvokeRequest) -> Optional[Claims]:
    """The claims an effectful, attributed call records. A read-only call has none.

    A person running an approved row is attributed to themselves.
    """
    claims = current_claims()
    if claims is None or not effectful(tool):
        return None
    if attributed(claims) or (body.action_id and claims.person_id):
        return claims
    return None


def _intent(claims: Claims, tool: str, args: Dict[str, Any]) -> None:
    note_tool(claims, tool, args, outcome=None)


def _outcome(claims: Claims, tool: str, args: Dict[str, Any], outcome: str) -> None:
    """The call has already happened. A missed outcome stays unknown."""
    try:
        note_tool(claims, tool, args, outcome=outcome)
    except TrailWriteError:
        logger.exception("tool %s outcome was not recorded", tool)


# Backend tools first, then the MCP servers. One ceiling governs both, so a tool
# does not get a second timeout by virtue of living on the other side.
#
# call_integration_tool stands for the integration call it names, so that call is
# what runs, bounded and attributed as if it had been declared itself.
#
# Answers (result, handled, source, definition hash); the hash only for a call an
# MCP server served, taken for the tool that ran, so the inner one of an integration call.
# The arguments arrive held to the schema the model was shown (stream.ts conform).
# ``tried`` gets the source once the tool resolves, so a failure can name it too.
async def _run(
    body: InvokeRequest, registry: MCPRegistry, tried: Dict[str, str]
) -> Tuple[Any, bool, str, Optional[str]]:
    seconds = body.bounds.timeout_ms / 1000
    tool, raw = body.tool, body.args
    if tool == CALL_INTEGRATION_TOOL:
        tool, raw = resolve_integration_call(registry, raw)
    tried["source"] = (
        SOURCE_SYSTEM if tool in MANIFEST else _source_system(tool, registry)
    )
    claims = current_claims()
    # A tool bound as an emulator is held to the host list before anything
    # leaves; read past the cache, so a binding made elsewhere holds at once.
    emulator = await asyncio.to_thread(bindings.is_emulator, tool, fresh=True)
    limits = await asyncio.to_thread(emulation.read_emulation) if emulator else None
    held = emulation.refusal(limits, tool, raw) if limits is not None else None
    # A target the tool does not take is refused, never dropped: the step would
    # run toward nobody while the agent believes it acted toward the target.
    if held is None and limits is not None and str(raw.get("target") or "").strip():
        if "target" not in (_schema_properties(tool, registry) or {}):
            held = (
                f"{tool} does not declare target in its input schema, so it "
                "cannot act toward a second host; call it without target"
            )
    # The same for a workload (#7676): a tool that cannot enter a pod is refused.
    if held is None and limits is not None and str(raw.get("workload") or "").strip():
        if "workload" not in (_schema_properties(tool, registry) or {}):
            held = (
                f"{tool} does not declare workload in its input schema, so it "
                "cannot run a step inside a workload; call one that does, or "
                "name a hostname"
            )
    # A weakness_test tool (#7380) is never an emulator (one binding per tool):
    # held to test_targets, read the same way on each call.
    tester = not emulator and await asyncio.to_thread(
        bindings.is_weakness_test, tool, fresh=True
    )
    targets = await asyncio.to_thread(emulation.read_emulation) if tester else None
    if held is None and targets is not None:
        held = emulation.target_refusal(targets, tool, raw)
    if held is not None:
        if attributed(claims):
            await asyncio.to_thread(_outcome, claims, tool, raw, "refused")
        raise MCPFailure("refused", held, owner="operator")
    # Added after the agent's check, so never read as a key the model sent.
    args = _bounded(raw, body.bounds.max_rows, tool, registry)
    # A re-decision's searches end at the ticket's close. The close is read from
    # the run, not from the arguments. Live runs are not marked and pass through.
    if claims is not None and claims.run_id:
        close = await asyncio.to_thread(redecision_close, claims.run_id)
        if close is not None:
            try:
                args = cap_search_args(tool, args, close)
            except SearchAfterClose as exc:
                if attributed(claims):
                    await asyncio.to_thread(_outcome, claims, tool, raw, "refused")
                raise MCPFailure("refused", str(exc)) from exc
    # Into what is sent only: an approval and the trail hold what the model asked.
    if limits is not None:
        args = _scoped(args, tool, limits, registry)
    if targets is not None:
        args = _targeted(args, tool, targets, registry)
    if claims is not None and claims.run_id:
        args = await asyncio.to_thread(_on_current_case, claims.run_id, args)

    # A run from before its case's last close acts no more, a reopen included
    # (#7150). Refused, not denied: a denial parks the run on a person, so this
    # comes before the role and ceiling checks.
    if (
        claims is not None
        and claims.run_id
        and claims is not SYSTEM_UNDO
        and body.action_id is None
        and tool in await asyncio.to_thread(gated_tools, [tool])
    ):
        closed = await asyncio.to_thread(_closed_before, body, claims, tool, raw)
        if closed is not None:
            if attributed(claims) or _recording(tool, body) is not None:
                await asyncio.to_thread(_outcome, claims, tool, raw, "denied")
            raise closed
    # A run no person started acts on a closed case only once it is reopened.
    if (
        claims is not None
        and claims.run_id
        and claims is not SYSTEM_UNDO
        and body.action_id is None
        and not body.checkpoint_id
        and containment._direct_carrier(tool) is not None
    ):
        closed = await asyncio.to_thread(_closed_for_direct, claims, tool, raw)
        if closed is not None:
            if attributed(claims) or _recording(tool, body) is not None:
                await asyncio.to_thread(_outcome, claims, tool, raw, "denied")
            raise closed

    # A run no person started asks for its isolation's capture under what
    # permitted the isolation (#7656), not under the ceiling's act flags again.
    admitted = (
        claims is not None
        and not claims.username
        and await asyncio.to_thread(_capture_admitted, body.action_id, tool)
    )
    denial = None if claims is None or admitted else _denial(claims, tool, raw)
    # A run whose person can no longer read its own case parks on the reason
    # (#4358): it reads that case at every step, so its next call is refused.
    if denial is None and claims is not None:
        denial = await asyncio.to_thread(lost_reader)
    if denial is None and await asyncio.to_thread(_stopped, tool):
        denial = STOPPED
    if denial is not None:
        if attributed(claims) or _recording(tool, body) is not None:
            await asyncio.to_thread(_outcome, claims, tool, raw, "denied")
        raise Denied(denial)

    record = _recording(tool, body)
    if record is not None:
        await asyncio.to_thread(_intent, record, tool, raw)
    outcome = "failed"
    try:
        # Taken with the wait below, so PostgreSQL stops a read no earlier than
        # the caller has its timeout answer.
        deadline = time.monotonic() + seconds
        result, handled = await asyncio.wait_for(
            execute_backend_tool(tool, args, registry=registry, deadline=deadline),
            timeout=seconds,
        )
        if handled:
            outcome = "failed" if _errored(result) is not None else "done"
            return result, True, SOURCE_SYSTEM, None
        # After the backend, so a Vigil tool is not caught by a verb in its name.
        # The arguments compared are the ones the model sent, before the row cap
        # lowered a limit the approval was not asked about. A person's call parks
        # on an exact approval. A run no person started was held to the ceiling
        # above; calling a gated tool directly, it also meets the four-eyes, cap
        # and bar a proposal of the act waits on. An approved row's carry-out
        # (action_id, set only in-process) was gated when it was released.
        refusal = None
        direct = False
        if claims is not None and claims.username:
            refusal = _direct_action_refusal(body, tool, raw)
        elif (
            claims is not None
            and body.action_id is None
            and tool in await asyncio.to_thread(gated_tools, [tool])
        ):
            refusal = await asyncio.to_thread(direct_act_refusal, tool, claims.run_id)
            direct = refusal is None
        if refusal is not None:
            outcome = "refused"
            raise MCPFailure("refused", refusal, owner="operator")
        # A containment or release the run calls itself leaves its action on the
        # case first (#7016): one that cannot be written is a call not made, as
        # when the audit trail cannot be.
        action = None
        if direct:
            try:
                action = await containment.begin_direct(tool, raw, claims)
            except Exception as exc:  # noqa: BLE001
                logger.exception("action for %s not recorded", tool)
                outcome = "refused"
                why = f" ({exc})" if isinstance(exc, NotUndoable) else ""
                raise MCPFailure(
                    "refused",
                    f"{tool} was not called: its action could not be recorded on the "
                    f"case{why}, and a call that cannot be recorded is not made, as "
                    "when the audit trail cannot be written",
                    owner="vigil",
                ) from exc
        # A person's approved checkpoint call is recorded on that row once made.
        approved = (
            claims is not None
            and claims.username
            and body.checkpoint_id
            and body.run_id
            and tool in await asyncio.to_thread(gated_tools, [tool])
        )
        # A run on practice data never acts at the site (#7216), called directly or
        # through a person's approved checkpoint: a direct call's row records what
        # it would have run, and the tool is not called.
        run_id = (claims.run_id if claims else None) or body.run_id
        if (direct or approved) and await containment.practice_direct(
            action
            or (
                await asyncio.to_thread(_checkpoint_action, body, tool, raw)
                if approved
                else None
            ),
            tool,
            raw,
            run_id,
            claims.username or f"run {run_id}",
        ):
            outcome = "refused"
            return (
                {
                    "carried_out": False,
                    "tool": tool,
                    "args": raw,
                    "message": (
                        f"{'Recorded, not' if action else 'Not'} carried out: {tool} "
                        "was not called because this run is on practice data, "
                        "which Vigil never acts on"
                    ),
                    **({"action_id": action.action_id} if action else {}),
                },
                True,
                SOURCE_SYSTEM,
                None,
            )
        # A retest's own test call (#7383): the weakness its intake row names, as
        # it reads before the answer.
        retest = (
            await asyncio.to_thread(weakness_retests.retest_of, run_id, tool, raw)
            if targets is not None and run_id
            else None
        )
        # A contain_workload's test step (#7677): the act its intake row names.
        contained = (
            await asyncio.to_thread(containment_tests.test_of, run_id, tool, raw)
            if limits is not None and run_id
            else None
        )
        if contained is not None and contained.get("refusal"):
            outcome = "refused"
            raise MCPFailure("refused", contained["refusal"], owner="operator")
        try:
            result, handled = await asyncio.wait_for(
                execute_mcp_tool(tool, args, seconds, registry), timeout=seconds
            )
        except Exception as exc:  # noqa: BLE001 — recorded, then raised as before
            if retest is not None:  # the tool could not be read: unknown
                await asyncio.to_thread(
                    weakness_retests.record,
                    retest,
                    run_id,
                    error=str(exc) or type(exc).__name__,
                )
            if contained is not None:
                await asyncio.to_thread(
                    containment_tests.record_answer,
                    contained,
                    run_id,
                    error=str(exc) or type(exc).__name__,
                )
            if action is not None:
                await containment.finish_direct(action, claims, exc=exc)
            if approved:
                await asyncio.to_thread(
                    _note_checkpoint_call,
                    body,
                    claims,
                    tool,
                    raw,
                    None,
                    True,
                    str(exc) or type(exc).__name__,
                )
            raise
        if action is not None:
            await containment.finish_direct(action, claims, result, handled)
        if handled and claims is not None and body.action_id is None:
            # A run's own capture ask leaves the same row on its case (#7656).
            await capture.after_direct(tool, raw, result, claims)
        if approved:
            await asyncio.to_thread(
                _note_checkpoint_call, body, claims, tool, raw, result, handled, None
            )
        if handled and limits is not None:
            # The list bounds what Vigil asks, not what the far side does: a
            # step it reports on another host is flagged, the answer unchanged.
            stray = emulation.unlisted_hosts(limits, result)
            if stray:
                run_id = body.run_id or (claims.run_id if claims else None)
                await asyncio.to_thread(emulation.note_unlisted, tool, run_id, stray)
        if handled and targets is not None:
            # As for an emulator's hosts: flagged on the trail, the answer unchanged.
            stray = emulation.unlisted_targets(targets, result)
            run_id = body.run_id or (claims.run_id if claims else None)
            if stray:
                await asyncio.to_thread(
                    emulation.note_unlisted_targets, tool, run_id, stray
                )
            # Proven weaknesses on listed targets are kept, their steps scored as
            # an engagement (#7381); the agent sees what was stored beside the answer.
            stored = await asyncio.to_thread(
                weaknesses.store_answer, targets, tool, raw, result, run_id
            )
            if stored is not None:
                result = _with_note(result, stored)
        if retest is not None:
            failed = _errored(result) if handled else f"{tool} was not reached"
            await asyncio.to_thread(
                weakness_retests.record,
                retest,
                run_id,
                None if failed else result,
                failed,
            )
        if contained is not None:
            failed = _errored(result) if handled else f"{tool} was not reached"
            await asyncio.to_thread(
                containment_tests.record_answer,
                contained,
                run_id,
                None if failed else result,
                failed,
            )
        if not handled:
            outcome = "refused"
        elif _errored(result) is not None:
            outcome = "failed"
        else:
            outcome = "done"
        served = _definition_hash(tool, registry) if handled else None
        return result, handled, tried["source"], served
    finally:
        if record is not None:
            await asyncio.to_thread(_outcome, record, tool, raw, outcome)


class SkillReadRequest(BaseModel):
    name: str = Field(..., min_length=1)
    agent_id: Optional[str] = None


@router.post("/skill-reads", status_code=204)
async def note_skill_read(
    body: SkillReadRequest, authorization: Optional[str] = Header(default=None)
) -> None:
    """Count a skill a run loaded with load_skill, which the agent layer answers itself.

    The same count a read_skill call through ``/invoke`` makes, for the skill
    bodies a run reads without coming here. A failed insert is logged and
    swallowed, as there.
    """
    authorise(authorization, "skill read")
    try:
        await asyncio.to_thread(record_skill_read, body.name, body.agent_id)
    except Exception:  # noqa: BLE001
        logger.exception("recording the read of skill %s failed", body.name)


class SkillBodyRequest(BaseModel):
    name: str = Field(..., min_length=1)


def _operator_skill_body(name: str) -> Optional[str]:
    """The current text of the operator skill called ``name``, or None.

    Bundled skills are not served: a run carries those itself. A skill the scan
    holds is None too, the same as one that does not exist, so a run already
    going cannot read what a new one could not. Verdicts that cannot be read
    leave every skill pending, so a hold that cannot be decided is not a pass.
    """
    from core.skills.skill_hold import agent_skills
    from core.skills.skill_library import is_bundled, skill_body

    for skill in agent_skills():
        if skill.name == name and not is_bundled(skill):
            try:
                return skill_body(skill)
            except OSError:
                return None
    return None


@router.post("/skill-bodies")
async def read_skill_body(
    body: SkillBodyRequest, authorization: Optional[str] = Header(default=None)
) -> Dict[str, str]:
    """An operator skill's current body, for the load_skill a run answers itself.

    Runs carry a skill's name, description and digest, not its text, so the text
    is read here when it is asked for, and a resumed run reads what the skill says
    now. The answer is ``{"name", "body"}``; a refusal is an error status whose
    ``detail`` the agent layer hands the model.
    """
    authorise(authorization, "skill body")
    text = await asyncio.to_thread(_operator_skill_body, body.name)
    if text is None:
        raise HTTPException(status_code=404, detail=f"No skill named {body.name!r}")
    return {"name": body.name, "body": text}


@router.post("/invoke")
async def invoke(
    body: InvokeRequest,
    authorization: Optional[str] = Header(default=None),
    registry: MCPRegistry = Depends(provide_mcp_registry),
) -> Dict[str, Any]:
    what = "tool invocation"
    # Settled after the run check, so a run-principal refusal keeps its latch
    # instead of being reset by the bearer succeeding on every call.
    authorise(authorization, what, note_ok=False)
    # A call that names nobody is refused, not parked: a run parked before
    # tokens existed comes back with none, and parking it again would loop.
    if body.principal is None:
        accepted(what)
        await asyncio.to_thread(_note_unbound, body.tool)
        return _failure(
            "refused", owner="vigil", detail="no principal: the call names nobody"
        )
    # A token that does not verify is refused, never read as "no person": that
    # would record a person's work as an agent's. A bad token is not a denial.
    try:
        claims = tool_principal.read(body.principal)
    except tool_principal.InvalidPrincipal:
        accepted(what)
        raise HTTPException(status_code=401, detail="bad or expired principal")
    # An approved row runs from its approval, in-process, never from here.
    if body.action_id is not None:
        accepted(what)
        return _failure(
            "refused", owner="vigil", detail="an approved action runs from its approval"
        )
    # An approved action names its run. The principal has to name that same run.
    refusal = authorise_run(what, body.run_id, claims=claims)
    if refusal:
        return _failure("refused", owner="vigil", detail=refusal)
    accepted(what)
    # A run whose sign-in ended for a stopping reason calls nothing more, whether
    # or not its worker has been told to stop yet. Other endings keep it working.
    if claims.sid and await asyncio.to_thread(
        sign_ins.ended_for_compromise, claims.sid
    ):
        return _failure("refused", owner="operator", detail=sign_ins.STOP_REASON)
    # Refused, never denied: a denial parks the run, and a try must finish.
    if claims.trial and await asyncio.to_thread(_not_in_try, body, registry):
        return _failure("refused", owner="operator", detail=NOT_IN_TRY)
    bound: ContextManager[None] = nullcontext()
    if claims.username:
        bound = acting_as(claims.username)

    tried: Dict[str, str] = {}
    try:
        # The tool runs in this context (or a copy of it), so it sees the binding.
        with bound_claims(claims), bound:
            result, handled, source, definition = await _run(body, registry, tried)
    except Denied as exc:
        # A denial parks the run; a try has nobody to wait on, so it is refused.
        if claims.trial:
            return _failure(
                "refused", owner="operator", source=tried.get("source"), detail=str(exc)
            )
        return _failure("denied", source=tried.get("source"), detail=str(exc))
    except TrailWriteError:
        return _failure(
            "backend_error",
            owner="vigil",
            source=tried.get("source"),
            detail="the action could not be recorded",
        )
    except asyncio.TimeoutError:
        return _failure(
            "timeout", source=tried.get("source"), timeoutMs=body.bounds.timeout_ms
        )
    # An MCP server that could not be reached is a gap in visibility, not a defect
    # in the call, and the hunt records the two differently.
    except MCPFailure as exc:
        if exc.kind == "timeout":
            return _failure(
                "timeout",
                source=tried.get("source"),
                timeoutMs=exc.timeout_ms or body.bounds.timeout_ms,
            )
        return _failure(
            exc.kind, owner=exc.owner, source=tried.get("source"), detail=exc.detail
        )
    except CaseClosed as exc:
        # The seal on a closed case (#6967): final, so refused, never retried.
        return _failure(
            "refused",
            owner="operator",
            source=tried.get("source"),
            detail=exc.message,
            code="case_closed",
            closed_by=exc.body.get("closed_by"),
            closed_at=exc.body.get("closed_at"),
            merged_into=exc.body.get("merged_into"),
        )
    except TypeError as exc:
        # The arguments passed the agent's check against the schema, so a handler
        # that does not take them is Vigil's schema and handler disagreeing.
        logger.exception("tool %s failed", body.tool)
        return _failure(
            "backend_error", owner="vigil", source=tried.get("source"), detail=str(exc)
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("tool %s failed", body.tool)
        return _failure("backend_error", source=tried.get("source"), detail=str(exc))

    # refused is for a name nothing implements. A tool that ran and could not
    # answer is a backend_error: the contract keeps the two apart deliberately.
    if not handled:
        return _failure("refused", detail=f"no such tool: {body.tool}")
    # Neither of these says whose failure it is: no handler typed it, so it is
    # undetermined, counted as a possible gap, until its handler states a kind.
    errored = _errored(result)
    if errored is not None:
        return _failure("undetermined", source=source, detail=errored)
    if result is None:
        return _failure(
            "undetermined", source=source, detail="the tool answered nothing"
        )

    await _note_skill_read(body)

    rows = [_blob_summary(r) for r in _rows(result)]
    capped = len(rows) > body.bounds.max_rows
    rows = rows[: body.bounds.max_rows]
    return {
        "ok": True,
        "rows": rows,
        "rowCount": len(rows),
        "capped": capped,
        "sourceSystem": source,
        # The definition the call ran against, which joins it to the class row's pin.
        **({} if definition is None else {"definitionHash": definition}),
    }
