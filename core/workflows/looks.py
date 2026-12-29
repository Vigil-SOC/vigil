"""Independent looks of one hunt (#7611, epic #7603 D1, D3-D6).

A look is an ordinary hunt run on the first look's Case, with its parameters,
zone and budgets, tagged ``looks_of: <first run_id>`` and ``look: n`` on
``trigger_context``. No table holds the group: it is the runs naming one first.

- Each look's memory reads freeze at the first look's start
  (``redecision_hold.memory_as_of``), so none recalls what a sibling concluded.
- A look with no model named takes an assigned model no earlier look used,
  investigation first, then ``COMPONENTS`` order; with none left, investigation.
- At most ``MAX_LOOKS`` per group, refused with the reason. Not a setting (D5).
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import (
    Any,
    AsyncIterator,
    Awaitable,
    Callable,
    Dict,
    Iterator,
    List,
    Optional,
    Tuple,
)

from sqlalchemy import select

from core.storage.models.workflow import WorkflowRun
from core.storage.unit_of_work import unit_of_work
from core.workflows.redecision_hold import LOOKS_OF

logger = logging.getLogger(__name__)

MAX_LOOKS = 5
LOOK = "look"
RUN_MODEL = "run_model"
# What a later look re-sends of the first look's context: the execute request's
# own parameters, never run state other writers put there (held challenges, a
# daemon's investigation id).
_PARAMETERS = (
    "case_id",
    "finding_id",
    "context",
    "hypothesis",
    "hypothesis_subjects",
    "iterations",
    "max_cost_usd",
    "max_wall_minutes",
    "approve_hypotheses",
    "document",
)

# start(workflow_id, parameters, model, look, zone) -> execute_workflow's result
Start = Callable[
    [str, Dict[str, Any], Optional[Dict[str, Any]], Dict[str, Any], Optional[str]],
    Awaitable[Dict[str, Any]],
]


@asynccontextmanager
async def _group_lock(first: str) -> AsyncIterator[None]:
    """One group's count-and-start at a time, across API processes: a session
    advisory lock on its own connection, taken and given back off the loop."""
    from sqlalchemy import text

    from core.storage.connection import get_db_manager

    engine = get_db_manager().engine
    if engine is None:
        yield
        return
    key = {"k": f"hunt-looks:{first}"}
    conn = await asyncio.to_thread(engine.connect)
    try:
        await asyncio.to_thread(
            conn.execute, text("SELECT pg_advisory_lock(hashtext(:k))"), key
        )
        try:
            yield
        finally:
            await asyncio.to_thread(
                conn.execute, text("SELECT pg_advisory_unlock(hashtext(:k))"), key
            )
    finally:
        await asyncio.to_thread(conn.close)


class LooksRefused(Exception):
    """A look not started: ``status`` is the HTTP code it answers with."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


def check_looks(looks: Optional[int], run_kind: Optional[str]) -> int:
    """How many looks a start asks for, 1 when unsaid; refused with why."""
    from core.workflows.workflows_service import is_hunt_like

    count = 1 if looks is None else looks
    if count < 1:
        raise LooksRefused(422, "A hunt runs as at least one look")
    if count > MAX_LOOKS:
        raise LooksRefused(
            422, f"A hunt runs as at most {MAX_LOOKS} looks; {count} were asked for"
        )
    if count > 1 and not is_hunt_like(run_kind):
        raise LooksRefused(
            422,
            "Only a hunt can run as several looks; this "
            f"{run_kind or 'run'} run is one",
        )
    return count


def _assigned_route() -> Optional[str]:
    from core.llm import target

    resolved = target.resolve_component("investigation")
    return "/".join(resolved) if resolved else None


def _candidates() -> Iterator[Tuple[str, Dict[str, Any]]]:
    """Each assigned model as a choice, investigation (a hunt's own) first. Only a
    function with its own stored assignment: an unassigned one falls back to the
    default provider, which nobody chose for it."""
    from core.llm import target
    from core.llm.providers.registry import COMPONENTS, get_registry

    try:
        stored = get_registry().get_all_assignments()
    except Exception as exc:  # noqa: BLE001
        logger.warning("model assignments unreadable for looks: %s", exc)
        stored = {}
    for component in dict.fromkeys(("investigation", *COMPONENTS)):
        if component != "investigation" and component not in stored:
            continue
        resolved = target.resolve_dispatch(component)
        if resolved is None:
            continue
        provider, model = resolved
        effort = target.resolve_effort(component)
        yield component, {
            "provider": provider.provider_id,
            "model": model,
            **({"effort": effort} if effort else {}),
        }


def pick_model(
    used: set, named: Optional[Dict[str, Any]], run_kind: Optional[str]
) -> Optional[Dict[str, Any]]:
    """The next look's model: the named one, checked; else the first assigned model
    no earlier look used; None is the investigation assignment. ModelChoiceRefused
    only for a named one."""
    from core.llm import target
    from core.workflows.workflows_service import check_run_model

    if named:
        return check_run_model(named, run_kind)
    for component, choice in _candidates():
        try:
            checked = target.check_model_choice(choice)
        except target.ModelChoiceRefused:
            continue
        if target.choice_route(checked) in used:
            continue
        # The assignment itself runs as a plain hunt does, its fallback included.
        return None if component == "investigation" else checked
    return None


def _route_of(context: Dict[str, Any], assigned: Optional[str]) -> Optional[str]:
    route = context.get(RUN_MODEL)
    return route if isinstance(route, str) and route else assigned


def group(first: str) -> List[Dict[str, Any]]:
    """The looks of one group, look 1 first: run_id, look, status, model route."""
    with unit_of_work() as session:
        rows = session.execute(
            select(
                WorkflowRun.run_id,
                WorkflowRun.workflow_id,
                WorkflowRun.status,
                WorkflowRun.trigger_context,
                WorkflowRun.started_at,
            ).where(WorkflowRun.trigger_context[LOOKS_OF].astext == first)
        ).all()
    looks = [
        {
            "run_id": run_id,
            "workflow_id": workflow_id,
            "look": context.get(LOOK) if isinstance(context.get(LOOK), int) else None,
            "status": status,
            "model": context.get(RUN_MODEL),
            "started_at": started,
            "context": context,
        }
        for run_id, workflow_id, status, context, started in rows
    ]
    looks.sort(key=lambda one: (one["look"] or MAX_LOOKS + 1, one["started_at"]))
    return looks


def is_sibling(caller: Optional[str], run_id: Optional[str]) -> bool:
    """True when ``run_id`` is another look of the group ``caller`` is a look of."""
    if not caller or not run_id or caller == run_id:
        return False
    with unit_of_work() as session:
        rows = dict(
            session.execute(
                select(
                    WorkflowRun.run_id, WorkflowRun.trigger_context[LOOKS_OF].astext
                ).where(WorkflowRun.run_id.in_([caller, run_id]))
            ).all()
        )
    group_of = rows.get(caller)
    return bool(group_of) and rows.get(run_id) == group_of


def view(run_id: str, context: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """What the run page shows of a look: look n of m, each look's model, and
    whether they share one. None for a run that is not a look."""
    first = (context or {}).get(LOOKS_OF)
    if not isinstance(first, str) or not first:
        return None
    looks = group(first)
    known = [one["model"] for one in looks if one["model"]]
    return {
        "look": (context or {}).get(LOOK),
        "of": len(looks),
        "looks_of": first,
        "looks": [
            {k: one[k] for k in ("run_id", "look", "status", "model")} for one in looks
        ],
        "shared_model": len(set(known)) < len(known),
    }


async def start_looks(
    workflow_id: str,
    parameters: Dict[str, Any],
    looks: int,
    named: Optional[Dict[str, Any]],
    run_kind: Optional[str],
    zone: Optional[str],
    start: Start,
) -> Dict[str, Any]:
    """Start a hunt as ``looks`` looks on one Case. One look is today's plain hunt.

    ``parameters`` carries the Case (``start_on_case`` picked it). A named model
    is look 1's; later looks pick their own. Look 1's result, with ``looks``
    listing every look started and ``looks_error`` when a later one was not."""
    if looks == 1:
        return await start(workflow_id, parameters, named, None, zone)
    from core.llm.target import ModelChoiceRefused

    assigned = _assigned_route()
    try:
        model = pick_model(set(), named, run_kind)
    except ModelChoiceRefused as exc:
        return {"success": False, "error": str(exc), "refused": True}
    result = await start(workflow_id, dict(parameters), model, {"n": 1}, zone)
    if not result.get("success"):
        return result
    first = result["run_id"]
    started = [_started(first, 1, model, assigned)]
    async with _group_lock(first):
        for n in range(2, looks + 1):
            # Look 1 is running on the Case: a later look's failure must not
            # reach start_on_case, which would drop the Case under it.
            try:
                model = pick_model({one["model"] for one in started}, None, run_kind)
                more = await start(
                    workflow_id, dict(parameters), model, {"of": first, "n": n}, zone
                )
            except Exception as exc:  # noqa: BLE001
                logger.exception("look %d of %s was not started", n, first)
                more = {"success": False, "error": str(exc)}
            if not more.get("success"):
                result["looks_error"] = f"Look {n} was not started: {more.get('error')}"
                break
            started.append(_started(more["run_id"], n, model, assigned))
    return {**result, "looks": started}


def _started(
    run_id: str, n: int, model: Optional[Dict[str, Any]], assigned: Optional[str]
) -> Dict[str, Any]:
    from core.llm.target import choice_route

    return {"run_id": run_id, "look": n, "model": choice_route(model) or assigned}


async def add_look(
    run_id: str,
    named: Optional[Dict[str, Any]],
    read_run: Callable[[str], Optional[Dict[str, Any]]],
    mark_first: Callable[[str], bool],
    start: Start,
) -> Dict[str, Any]:
    """One more look of the group ``run_id`` is in, or of the plain hunt it is.

    It reuses the first look's parameters, Case, zone and budgets. A plain hunt is
    made look 1 first. ``read_run`` reads a run as the caller may see it."""
    from core.llm import target
    from core.workflows.start_case import StartRefused, check_named
    from core.workflows.workflows_service import is_hunt_like

    row = await asyncio.to_thread(read_run, run_id)
    if not row:
        raise LooksRefused(404, f"Run not found: {run_id}")
    context = row.get("trigger_context") or {}
    if not is_hunt_like(context.get("run_kind")):
        raise LooksRefused(422, "Only a hunt can have another look")
    first = context.get(LOOKS_OF) or run_id
    async with _group_lock(first):
        # Read again under the lock: another add may have made it look 1 since.
        row = await asyncio.to_thread(read_run, run_id) or row
        context = row.get("trigger_context") or {}
        if context.get(LOOKS_OF):
            looks = await asyncio.to_thread(group, first)
            head = next((one for one in looks if one["run_id"] == first), None)
            if head is None:  # look 1 gone: no base to copy
                raise LooksRefused(404, f"Run not found: {first}")
        else:
            # A plain hunt: look 1 once this look is sure to start.
            head = {
                "run_id": run_id,
                "workflow_id": row.get("workflow_id"),
                "look": 1,
                "context": context,
            }
            looks = [head]
        if len(looks) >= MAX_LOOKS:
            raise LooksRefused(
                409,
                f"This hunt already has {len(looks)} looks, the most one hunt runs "
                f"({MAX_LOOKS})",
            )
        base = head["context"]
        parameters = {k: base[k] for k in _PARAMETERS if base.get(k) is not None}
        if case_id := parameters.get("case_id"):
            try:
                await asyncio.to_thread(check_named, case_id, False)
            except StartRefused as exc:
                raise LooksRefused(exc.status, exc.detail) from None
        assigned = _assigned_route()
        used = {_route_of(one["context"], assigned) for one in looks}
        try:
            model = pick_model(used, named, base.get("run_kind"))
        except target.ModelChoiceRefused as exc:
            raise LooksRefused(422, str(exc)) from None
        if not context.get(LOOKS_OF) and not await asyncio.to_thread(
            mark_first, run_id
        ):
            raise LooksRefused(409, f"Run {run_id} could not be made look 1")
        n = max([one["look"] or 0 for one in looks] + [len(looks)]) + 1
        result = await start(
            head["workflow_id"],
            parameters,
            model,
            {"of": first, "n": n},
            base.get("zone"),
        )
    if not result.get("success"):
        return result
    return {
        **result,
        "case_id": parameters.get("case_id"),
        "look": n,
        "of": len(looks) + 1,
        "looks_of": first,
        "model": target.choice_route(model) or assigned,
    }
