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
import re
from contextlib import asynccontextmanager, contextmanager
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
# Split candidates from which a wide scope is suggested as a wide hunt (#7635). Not a setting.
SPLIT_MIN_PARTS = 4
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


def groups(firsts: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    """The looks of each group named, look 1 first: run_id, look, status, model."""
    if not firsts:
        return {}
    with unit_of_work() as session:
        rows = session.execute(
            select(
                WorkflowRun.run_id,
                WorkflowRun.workflow_id,
                WorkflowRun.status,
                WorkflowRun.trigger_context,
                WorkflowRun.started_at,
                WorkflowRun.ending,
                WorkflowRun.total_cost_usd,
                WorkflowRun.duration_ms,
            ).where(WorkflowRun.trigger_context[LOOKS_OF].astext.in_(firsts))
        ).all()
    found: Dict[str, List[Dict[str, Any]]] = {}
    for run_id, workflow_id, status, context, started, ending, cost, duration in rows:
        found.setdefault(context.get(LOOKS_OF), []).append(
            {
                "run_id": run_id,
                "workflow_id": workflow_id,
                "look": (
                    context.get(LOOK) if isinstance(context.get(LOOK), int) else None
                ),
                "status": status,
                "model": context.get(RUN_MODEL),
                "started_at": started,
                "context": context,
                "disposition": ((ending or {}).get("disposition") or "").strip().lower()
                or None,
                "cost_usd": float(cost) if cost is not None else None,
                "duration_ms": duration,
            }
        )
    for looks in found.values():
        looks.sort(key=lambda one: (one["look"] or MAX_LOOKS + 1, one["started_at"]))
    return found


def group(first: str) -> List[Dict[str, Any]]:
    """The looks of one group, look 1 first: run_id, look, status, model route."""
    return groups([first]).get(first, [])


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
    result = await start(
        workflow_id, dict(parameters), model, {"n": 1, "count": looks}, zone
    )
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


# --- The join (#7612, epic #7603 D7-D9, D12) ---------------------------------
# Worked out on each read from the group and each look's ledger: no vote, no
# second check of evidence, nothing stored.

SETTLE = "settle:"
SETTLE_WORKFLOW = "threat-hunt"
# A completed look that concluded one of these, beside one that proved something,
# is a disagreement.
CLEARED = ("benign", "false_positive")
_PROVED = ("proven", "handed_off")
# Settled first, as huntNotes ranks them (services/agent/plugins/hunt/recall.ts).
_SETTLED = ("handed_off", "proven", "disproven")
_BASE_RATE = "base_rate"  # Vigil's own benign account, never a look's proof
_UUID = re.compile(r"^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", re.I)


def ledgers(run_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    """Each hunt's own account, folded off its ledger (``agent_events``) as the hunt
    folds it: its run, hypotheses with their patches, handoffs and first terminal.
    Not distilled verdicts, which lag the run and may never be written."""
    from sqlalchemy import text

    ids = [one for one in run_ids if one and _UUID.match(one)]
    if not ids:
        return {}
    with unit_of_work() as session:
        rows = session.execute(
            text(
                "SELECT CAST(run_id AS text), kind, payload FROM agent_events "
                "WHERE run_id = ANY(CAST(:ids AS uuid[])) "
                "AND kind IN ('run', 'hypothesis', 'patch', 'handoff', 'terminal') "
                "ORDER BY run_id, seq"
            ),
            {"ids": ids},
        ).all()
    books: Dict[str, Dict[str, Any]] = {}
    for run_id, kind, payload in rows:
        book = books.setdefault(
            run_id, {"hunt": {}, "hypotheses": {}, "handoffs": [], "outcome": None}
        )
        payload = payload if isinstance(payload, dict) else {}
        if kind == "run":
            book["hunt"] = dict(payload.get("hunt") or {})
        elif kind == "hypothesis" and payload.get("hypothesis_id"):
            book["hypotheses"][payload["hypothesis_id"]] = dict(payload)
        elif kind == "patch":
            target = {
                "hunt": book["hunt"],
                "hypothesis": book["hypotheses"].get(payload.get("id")),
            }.get(payload.get("target"))
            if isinstance(target, dict) and isinstance(payload.get("fields"), dict):
                target.update(payload["fields"])
        elif kind == "handoff":
            book["handoffs"].append(payload)
        elif kind == "terminal" and book["outcome"] is None:
            book["outcome"] = payload.get("outcome")
    return books


def proved(book: Dict[str, Any]) -> List[Dict[str, Any]]:
    """A look's proven or handed-off hypotheses: statement, technique, its subjects'
    Entity Keys and the ids it was handed off under. The one reader the join and
    the RCA check share."""
    from core.memory.entity_keys import entity_keys

    handed: Dict[str, List[str]] = {}
    for one in book.get("handoffs") or []:
        if isinstance(one, dict) and one.get("case_id"):
            handed.setdefault(one.get("hypothesis_id"), []).append(one["case_id"])
    found = []
    for hid, one in (book.get("hypotheses") or {}).items():
        status = "handed_off" if hid in handed else one.get("status")
        if one.get("provenance") == _BASE_RATE or status not in _PROVED:
            continue
        found.append(
            {
                "hypothesis_id": hid,
                "statement": one.get("statement") or hid,
                "status": status,
                "technique": one.get("attack_technique") or None,
                "keys": entity_keys(one.get("subjects")),
                "handoffs": handed.get(hid, []),
            }
        )
    return found


def notes(book: Dict[str, Any], ended: Optional[str] = None) -> List[str]:
    """What huntNotes says of a hunt, in its words: how it ended, then where each
    hypothesis landed, settled ones first. ``ended``: the row's ending, for a
    ledger that holds no terminal."""
    hunt = book.get("hunt") or {}
    outcome, why = book.get("outcome") or ended, hunt.get("termination_reason")
    how = f"ended {outcome}" if outcome else "is still running"
    said = [
        f'The hunt "{hunt.get("name") or "hunt"}" {how}{f": {why}" if why else ""}.'
    ]
    ranked = sorted(
        (book.get("hypotheses") or {}).values(),
        key=lambda one: (
            _SETTLED.index(one.get("status"))
            if one.get("status") in _SETTLED
            else len(_SETTLED)
        ),
    )
    for one in ranked:
        reason = one.get("resolution_reason")
        said.append(
            f'Hypothesis "{one.get("statement")}" is {one.get("status")}'
            f'{f" -- {reason}" if reason else ""}.'
        )
    return said


def proves(one: Dict[str, Any]) -> bool:
    return bool(one.get("proved")) or one.get("disposition") == "malicious"


def said_of(one: Dict[str, Any]) -> str:
    """One look's ending as a clause, naming it: "look 2 (run …) proved …"."""
    who = f"look {one.get('look') or '?'} (run {one['run_id']})"
    if one["status"] != "completed":
        return f"{who} ended {one['status']}"
    if one.get("proved"):
        return f"{who} proved " + "; ".join(
            f'"{found["statement"]}"' for found in one["proved"]
        )
    return f"{who} concluded {one.get('disposition') or 'nothing'}"


def _iso(value: Any) -> Any:
    return value.isoformat() if hasattr(value, "isoformat") else value


def join(first: str) -> Dict[str, Any]:
    """The group's join: per look its run, model, start, status, disposition, cost,
    time, what it proved and what it added (a proven hypothesis naming a key or
    technique no earlier look's did); whether it has ended, disagrees (a completed
    look cleared the case and another proved something) or holds an unfinished look;
    and the settling hunt, if one started."""
    from core.workflows.run_status import LIVE_RUN_STATUSES, STOPPED_RUN_STATUSES
    from core.workflows.workflow_run_service import WorkflowRunService

    looks = group(first)
    joined = _joined(looks, ledgers([one["run_id"] for one in looks]))
    completed = [one for one in joined if one["status"] == "completed"]
    cleared = [o for o in completed if o["disposition"] in CLEARED and not o["proved"]]
    settling = WorkflowRunService().find_run_by_trigger(SETTLE + first)
    return {
        "looks_of": first,
        "case_id": (looks[0]["context"].get("case_id") if looks else None),
        "of": len(looks),
        "ended": bool(looks)
        and all(o["status"] not in LIVE_RUN_STATUSES for o in joined),
        "disagree": bool(cleared) and any(proves(o) for o in completed),
        "unfinished": [
            o["look"] for o in joined if o["status"] in STOPPED_RUN_STATUSES
        ],
        "settling": (
            {"run_id": settling["run_id"], "status": settling.get("status")}
            if settling
            else None
        ),
        "next_look": next_look(joined),
        "looks": joined,
    }


def _joined(
    looks: List[Dict[str, Any]], books: Dict[str, Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Each look's record off its ledger, with what it added over earlier looks."""
    keys: set = set()
    techniques: set = set()
    joined = []
    for one in looks:
        found = proved(books.get(one["run_id"]) or {})
        added = [
            f["hypothesis_id"]
            for f in found
            if set(f["keys"]) - keys
            or (f["technique"] and f["technique"] not in techniques)
        ]
        for f in found:
            keys.update(f["keys"])
            techniques.update([f["technique"]] if f["technique"] else [])
        joined.append(
            {
                "run_id": one["run_id"],
                "look": one["look"],
                "model": one["model"],
                "started_at": _iso(one["started_at"]),
                "status": one["status"],
                "disposition": one["disposition"],
                "cost_usd": one["cost_usd"],
                "duration_ms": one["duration_ms"],
                "proved": found,
                "added": added,
            }
        )
    return joined


def next_look(joined: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Whether one more look is suggested (#7613, D10): only once the latest look
    has ended, only when it added something, never past the cap. None while it runs."""
    from core.workflows.run_status import LIVE_RUN_STATUSES

    if not joined or joined[-1]["status"] in LIVE_RUN_STATUSES:
        return None
    latest = joined[-1]
    n, added = latest["look"] or len(joined), len(latest["added"])
    if len(joined) >= MAX_LOOKS:
        return {
            "suggested": False,
            "text": f"This hunt has {len(joined)} looks, the most one hunt runs.",
        }
    if added:
        return {
            "suggested": True,
            "text": f"Look {n} added {added} finding{'s' if added > 1 else ''} no "
            "earlier look had, so one more look is suggested.",
        }
    return {
        "suggested": False,
        "text": f"Look {n} added nothing new, so no further look is suggested.",
    }


def looks_of(run_id: str) -> Optional[str]:
    """The group ``run_id`` is a look of, None for a run that is not one."""
    with unit_of_work() as session:
        first = session.execute(
            select(WorkflowRun.trigger_context[LOOKS_OF].astext).where(
                WorkflowRun.run_id == run_id
            )
        ).scalar()
    return first or None


@contextmanager
def group_held(first: Optional[str], what: str) -> Iterator[None]:
    """One check-and-start for a group at a time across processes (the settling
    hunt, a look's RCA): a session advisory lock on its own connection."""
    from sqlalchemy import text

    from core.storage.connection import get_db_manager

    engine = get_db_manager().engine
    if not first or engine is None:
        yield
        return
    key = {"k": f"hunt-looks-{what}:{first}"}
    with engine.connect() as conn:
        conn.execute(text("SELECT pg_advisory_lock(hashtext(:k))"), key)
        conn.commit()
        try:
            yield
        finally:
            conn.execute(text("SELECT pg_advisory_unlock(hashtext(:k))"), key)
            conn.commit()


def settle(run_id: str) -> Optional[str]:
    """Called on every look's ending, however it ended (the worker's terminal, a
    forced one: both are delivered through ``deliver_terminal``). Once no look of
    the group is live, a disagreement or a failed or stopped look starts one
    threat hunt on the Case, keyed ``settle:<group>``, on the investigation
    assignment, with each look's notes. Not a look. The id it started, else None."""
    from core.workflows.run_status import STOPPED_RUN_STATUSES

    first = looks_of(run_id)
    if not first:
        return None
    with group_held(first, "settle"):
        joined = join(first)
        if not joined["ended"] or not (joined["disagree"] or joined["unfinished"]):
            return None
        settling = joined["settling"]
        if settling and settling["status"] not in STOPPED_RUN_STATUSES:
            return None
        head = group(first)[0]
        base = head["context"]
        parameters = {k: base[k] for k in _PARAMETERS if base.get(k) is not None}
        parameters["context"] = _settling_context(joined, base.get("context"))
        result = asyncio.run(_start_settling(parameters, first, base.get("zone")))
    if result.get("disabled"):
        logger.warning("looks of %s: no settling hunt, threat hunts are off", first)
        return None
    if not result.get("success"):
        # Logged, not raised: a refusal that repeats would hold the look's delivery
        # pending forever. A failed row is not counted by the next settle's dedupe.
        logger.error("settling hunt of %s not started: %s", first, result.get("error"))
        return None
    logger.info("looks of %s: settling hunt %s started", first, result.get("run_id"))
    return result.get("run_id")


def _settling_context(joined: Dict[str, Any], asked: Optional[str]) -> str:
    books = ledgers([one["run_id"] for one in joined["looks"]])
    why = "; ".join(said_of(one) for one in joined["looks"])
    parts = [asked] if asked else []
    parts.append(
        f"This hunt settles a question {joined['of']} independent looks of one hunt "
        f"left unsettled: {why}. Each look's notes follow. Read every look's before "
        "concluding; agreement among them is not evidence."
    )
    for one in joined["looks"]:
        book = books.get(one["run_id"]) or {}
        said = "\n".join(f"- {line}" for line in notes(book, one["status"]))
        parts.append(
            f"Look {one['look'] or '?'} (run {one['run_id']}, model "
            f"{one['model'] or 'the investigation assignment'}):\n{said or '- no notes'}"
        )
    return "\n\n".join(parts)


async def _start_settling(
    parameters: Dict[str, Any], first: str, zone: Optional[str]
) -> Dict[str, Any]:
    from core.agents.queue import close_run_queue
    from core.workflows.workflows_service import WorkflowsService

    try:
        return await WorkflowsService().execute_workflow(
            SETTLE_WORKFLOW,
            parameters,
            triggered_by=SETTLE + first,
            actor="looks",
            origin_kind="parent",
            origin_id=first,
            zone=zone,
        )
    finally:
        await close_run_queue()  # asyncio.run closes this loop; see _enqueue_root_cause


def rca_joined(
    run_id: str,
    handoff_id: str,
    live_rca: Callable[[str, str], Optional[Dict[str, Any]]],
) -> Optional[Dict[str, Any]]:
    """For a look's handoff: the live RCA another look of its group started on a
    hypothesis sharing a subject Entity Key with the one this handoff hands off.
    ``live_rca(source_run_id, handoff_id)`` is that handoff's live RCA row."""
    first = looks_of(run_id)
    if not first:
        return None
    looks = group(first)
    books = ledgers([one["run_id"] for one in looks])
    mine = next(
        (f for f in proved(books.get(run_id) or {}) if handoff_id in f["handoffs"]),
        None,
    )
    if not mine or not mine["keys"]:
        return None
    for one in looks:
        if one["run_id"] == run_id:
            continue
        for found in proved(books.get(one["run_id"]) or {}):
            shared = sorted(set(found["keys"]) & set(mine["keys"]))
            for other in found["handoffs"] if shared else []:
                if rca := live_rca(one["run_id"], other):
                    return {
                        "rca_run_id": rca["run_id"],
                        "joined_look": one["look"],
                        "joined_run_id": one["run_id"],
                        "shared_keys": shared,
                    }
    return None


# --- How many looks (#7613, epic #7603 D10-D12) -------------------------------
# A rule over stored facts, no model call. Stamped on the hunt's first run at
# start; the record is worked out on read from those stamps and each look's ledger.

SUGGESTION = "looks_suggestion"
CROWN_JEWEL, PATH, CRITICAL, NONE = (
    "crown_jewel",
    "path_to_crown_jewel",
    "critical_case",
    "none",
)
STAKES = (CROWN_JEWEL, PATH, CRITICAL, NONE)
_KIND = {
    CROWN_JEWEL: "crown-jewel",
    PATH: "path-to-crown-jewel",
    CRITICAL: "critical-Case",
    NONE: "ordinary",
}
_GROUPS_SHOWN = 100  # newest stamped hunts listed in the record; all are counted


def _subject_keys(subjects: Any) -> List[str]:
    if not isinstance(subjects, dict):
        return []
    keys = (str(k).strip() for v in subjects.values() if isinstance(v, list) for k in v)
    return list(dict.fromkeys(k for k in keys if k))


def stakes(
    subjects: Any, zone: Optional[str], case_id: Optional[str]
) -> Tuple[str, Optional[str]]:
    """A hunt's stakes reason, the first that holds, and what matched: a subject or
    zone key on a crown jewel, one on a path to one, a critical Case, else none.
    With no declared site both site reads find nothing."""
    from core import site

    keys = _subject_keys(subjects)
    if keys and (jewel := site.crown_jewel(keys)):
        return CROWN_JEWEL, f"the crown jewel {jewel.get('name')}"
    zoned: Optional[Dict[str, Any]] = None
    if zone:
        try:
            zoned = site.resolve_zone(zone)
        except ValueError:
            pass
    if zoned:
        # A zone holds a crown jewel it is named on, or one a selector of it overlaps.
        jewels = (site.applied_site().get("items") or {}).get("crown_jewels") or []
        for jewel in jewels:
            if jewel.get("zone") == zoned["name"] or any(
                site.selectors_overlap(a, b)
                for a in zoned["selectors"]
                for b in jewel.get("selectors") or []
            ):
                return CROWN_JEWEL, (
                    f"the crown jewel {jewel.get('name')}, in the zone {zoned['name']}"
                )
        keys += zoned["selectors"]
    if keys and (path := site.jewel_relations(keys)):
        return PATH, (
            f"{path[0]['key']}, on a path to the crown jewel {path[0].get('name')}"
        )
    if case_id:
        from core.storage.models import Case

        with unit_of_work() as session:
            priority = session.execute(
                select(Case.priority).where(Case.case_id == case_id)
            ).scalar()
        if (priority or "").lower() == "critical":
            return CRITICAL, f"the critical Case {case_id}"
    return NONE, None


def _rate_text(reason: str, rate: Optional[Dict[str, Any]]) -> str:
    """The site's own rate for ``reason`` from FLOOR groups up, else that it is general."""
    from core.supervisory.model_record import FLOOR

    kind, groups = _KIND[reason], (rate or {}).get("groups", 0)
    if groups < FLOOR:
        return (
            "That is a general reason, not this site's record: "
            f"{groups} {kind} hunt{'' if groups == 1 else 's'} here ran two or more "
            f"looks, and the site's own rate is given from {FLOOR}."
        )
    cost = rate.get("cost_per_added_usd")
    return (
        f"Here, a second look added a standing finding in {rate['look2_added']} of "
        f"{groups} {kind} hunts"
        + (f", about ${cost:.2f} per added finding." if cost is not None else ".")
    )


# The shapes a hunt start is suggested (#7635): separate hunts, one agent, a wide hunt.
QUEUE, ONE_AGENT, WIDE_HUNT = "queue", "one_agent", "wide_hunt"
SHAPES = (QUEUE, ONE_AGENT, WIDE_HUNT)


def _lines(subjects: Any) -> Dict[str, List[str]]:
    """Each hypothesis line and its Entity Keys, as hypothesis_subjects holds them."""
    if not isinstance(subjects, dict):
        return {}
    return {
        str(line).strip(): list(
            dict.fromkeys(str(k).strip() for k in keys or [] if str(k).strip())
        )
        for line, keys in subjects.items()
        if str(line).strip() and isinstance(keys, (list, type(None)))
    }


def parts_in(subjects: Any, zones: List[str]) -> int:
    """Parts a scope holds, as the wide hunt counts them: one hypothesis line on one
    zone or one Entity Key; a line with neither is one part."""
    return sum(max(1, len(zones) + len(keys)) for keys in _lines(subjects).values())


def _shape(
    lines: Dict[str, List[str]],
    zones: List[str],
    max_cost_usd: Optional[float],
    max_parts: Optional[int],
) -> Tuple[str, List[str]]:
    """The split questions, in order: shared, capacity, split; else one agent,
    whose looks the stakes suggest."""
    spans = {line: len(zones) + len(keys) for line, keys in lines.items()}
    if not any(n >= 2 for n in spans.values()):
        if len(lines) >= 2:
            return QUEUE, [
                f"No hypothesis is shared across zones or keys: one hunt for each of "
                f"the {len(lines)} hypotheses."
            ]
        return ONE_AGENT, [
            "Nothing to split: no hypothesis spans two or more zones or keys, so one agent."
        ]
    from core.storage.connection import get_db_session
    from core.workflows.playbook_resolver import hunt_limits
    from core.workflows.wide_hunt import parts_at_once, site_agents

    with get_db_session() as session:
        at_once = parts_at_once(session, max_parts)
        agents = site_agents(session)
    if at_once["limit"] <= 1:
        held = (
            "the person's limit is one part"
            if at_once["held_by"] == "the person's limit"
            else f"the site's max_concurrent_agents is {agents}, one slot kept for alerts"
        )
        return ONE_AGENT, [
            f"One part at a time: {held}. A split would run its parts one after "
            "another, so one agent."
        ]
    hunt_cost = hunt_limits()[1]
    if max_cost_usd is not None and max_cost_usd < 2 * hunt_cost:
        return ONE_AGENT, [
            f"The cost limit of ${max_cost_usd:g} is ${2 * hunt_cost - max_cost_usd:g} "
            f"short of two hunts at the default ${hunt_cost:g}, so one agent."
        ]
    from core import site

    unknown = []
    for zone in zones:
        try:
            site.resolve_zone(zone)
        except ValueError:
            unknown.append(zone)
    if unknown:
        return ONE_AGENT, [
            f"Parts unknown: {', '.join(unknown)} "
            f"{'is not a zone' if len(unknown) == 1 else 'are not zones'} the site "
            "declares, so no wide hunt is suggested."
        ]
    parts = sum(max(1, n) for n in spans.values())
    if parts >= SPLIT_MIN_PARTS:
        shared = [line for line, n in spans.items() if n >= 2]
        return WIDE_HUNT, [
            f"{len(shared)} hypothes{'is spans' if len(shared) == 1 else 'es span'} "
            f"two or more zones or keys: {parts} parts, one hunt each, "
            f"{at_once['limit']} at once ({at_once['held_by']})."
        ]
    return ONE_AGENT, [
        f"{parts} parts, fewer than the {SPLIT_MIN_PARTS} a wide hunt is suggested "
        "from, so one agent."
    ]


def suggest(
    subjects: Any,
    zone: Optional[str],
    case_id: Optional[str],
    rates: Optional[Dict[str, Dict[str, Any]]] = None,
    zones: Optional[List[str]] = None,
    max_cost_usd: Optional[float] = None,
    max_parts: Optional[int] = None,
) -> Dict[str, Any]:
    """The shape a hunt start is suggested (#7635), from its scope and the site's
    limits, and for one agent how many looks: two when something is at stake, else
    one on the investigation assignment. ``reason`` and ``text`` stay the stakes'."""
    scoped = list(dict.fromkeys([*([zone] if zone else []), *(zones or [])]))
    # The stakes over the whole scope: the first zone whose reason holds.
    reason, matched = stakes(subjects, zone, case_id)
    for one in scoped[1:] if zone else scoped:
        if reason != NONE:
            break
        reason, matched = stakes(subjects, one, case_id)
    shape, reasons = _shape(_lines(subjects), scoped, max_cost_usd, max_parts)
    if rates is None:
        rates = {reason: _reasons(reason)[reason]}
    said = (
        f"Two looks are suggested: this hunt touches {matched}."
        if matched
        else "One look on the site's investigation assignment: this hunt touches no "
        "crown jewel, no path to one and no critical Case."
    )
    return {
        "shape": shape,
        "reasons": reasons,
        "reason": reason,
        "count": (1 if reason == NONE else 2) if shape == ONE_AGENT else None,
        "text": f"{said} {_rate_text(reason, rates.get(reason))}",
    }


def stamp(
    parameters: Dict[str, Any],
    zone: Optional[str],
    started: Optional[int],
    zones: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """What a hunt's first run, or a wide hunt's lead, carries: the suggestion shown
    and what was started. Never refuses a start: an unreadable suggestion stamps
    what was started."""
    params = parameters or {}
    try:
        cost = params.get("max_cost_usd")
        shown = suggest(
            params.get("hypothesis_subjects"),
            zone,
            params.get("case_id"),
            zones=zones,
            max_cost_usd=float(cost) if cost else None,
            max_parts=params.get("max_parts"),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("looks suggestion not worked out: %s", exc)
        shown = {
            "shape": None,
            "reasons": [],
            "reason": None,
            "count": None,
            "text": None,
        }
    return {**shown, "started": started}


def stamp_wide_hunt(parameters: Dict[str, Any]) -> Dict[str, Any]:
    """A wide hunt's start stamp: its scope's lines and zones, and what was started
    is the number of parts in that scope."""
    from core.workflows.wide_hunt import scope_of

    params = parameters or {}
    try:
        scope = scope_of(params)
        held = params.get("hypothesis_subjects") or {}
        subjects = {line: list(held.get(line) or []) for line in scope["hypotheses"]}
        started = parts_in(subjects, scope["zones"])
    except Exception as exc:  # noqa: BLE001
        logger.warning("wide hunt scope not read for its stamp: %s", exc)
        return stamp({}, None, None)
    return stamp(
        {**params, "hypothesis_subjects": subjects},
        None,
        started,
        zones=scope["zones"],
    )


def _person_closes(cases: List[str]) -> Dict[str, Any]:
    from core.cases.closure import closed_by_person
    from core.storage.models.case_entities import CaseClosureInfo

    if not cases:
        return {}
    with unit_of_work() as session:
        rows = session.execute(
            select(
                CaseClosureInfo.case_id,
                CaseClosureInfo.closure_category,
                CaseClosureInfo.close_channel,
                CaseClosureInfo.closed_at,
            ).where(CaseClosureInfo.case_id.in_(cases))
        ).all()
    return {
        case_id: {"category": category, "closed_at": at}
        for case_id, category, channel, at in rows
        if closed_by_person(channel)
    }


def _tally(reason: str) -> Dict[str, Any]:
    return {
        "reason": reason,
        "hunts": 0,
        "followed": 0,
        "groups": 0,
        "look2_added": 0,
        "look3_groups": 0,
        "look3_added": 0,
        "later_cost_usd": 0.0,
        "added_findings": 0,
    }


def _count(t: Dict[str, Any], said: Dict[str, Any], joined: List[Dict[str, Any]]):
    t["hunts"] += 1
    t["followed"] += said.get("started") == said.get("count")
    if len(joined) >= 2:
        t["groups"] += 1
        t["look2_added"] += bool(joined[1]["added"])
        if len(joined) >= 3:
            t["look3_groups"] += 1
            t["look3_added"] += bool(joined[2]["added"])
        for one in joined[1:]:
            t["later_cost_usd"] += one["cost_usd"] or 0.0
            t["added_findings"] += len(one["added"])


def _finish(t: Dict[str, Any]) -> Dict[str, Any]:
    t["later_cost_usd"] = round(t["later_cost_usd"], 4)
    t["cost_per_added_usd"] = (
        round(t["later_cost_usd"] / t["added_findings"], 4)
        if t["added_findings"]
        else None
    )
    t["text"] = _rate_text(t["reason"], t)
    return t


def _reasons(reason: str) -> Dict[str, Dict[str, Any]]:
    """One stakes reason's rate, reading only its groups' ledgers: what a suggestion
    quotes, cheap enough for every hunt start."""
    with unit_of_work() as session:
        firsts = (
            session.execute(
                select(WorkflowRun.run_id).where(
                    WorkflowRun.trigger_context[SUGGESTION]["reason"].astext == reason,
                    WorkflowRun.trigger_context[LOOKS_OF].astext == WorkflowRun.run_id,
                )
            )
            .scalars()
            .all()
        )
    looked = groups(list(firsts))
    books = ledgers([one["run_id"] for looks in looked.values() for one in looks])
    t = _tally(reason)
    for looks in looked.values():
        joined = _joined(looks, books)
        if len(joined) >= 2:
            _count(t, {}, joined)
    return {reason: _finish(t)}


def _shape_tally(shape: str) -> Dict[str, Any]:
    return {
        "shape": shape,
        "suggested": 0,
        "followed": 0,
        "overridden": 0,
        "started": 0,
        "cost_usd": 0.0,
        "wall_minutes": 0.0,
    }


def _wide_parts(leads: List[str]) -> Dict[str, List[Tuple[float, Optional[int]]]]:
    """Each wide hunt's parts' cost and duration, from the runs the trail links to it."""
    from core.storage.connection import get_db_session
    from core.workflows.wide_hunt import part_run_ids

    if not leads:
        return {}
    with get_db_session() as session:
        found = {lead: part_run_ids(session, lead) for lead in leads}
        ids = [r for runs in found.values() for r in runs]
        rows = (
            dict(
                (r[0], (float(r[1] or 0), r[2]))
                for r in session.execute(
                    select(
                        WorkflowRun.run_id,
                        WorkflowRun.total_cost_usd,
                        WorkflowRun.duration_ms,
                    ).where(WorkflowRun.run_id.in_(ids))
                ).all()
            )
            if ids
            else {}
        )
    return {lead: [rows[r] for r in runs if r in rows] for lead, runs in found.items()}


def _record(readable: bool) -> Tuple[Dict[str, Any], List[str]]:
    """The site's record of looks (D12), from each stamped hunt and its looks'
    ledgers. Per stakes reason: hunts, how many followed the suggestion, groups
    (two or more looks), how often look 2 and look 3 added something, and the cost
    per added finding (later looks' cost over what they added). Per shape (#7635):
    suggested against started, overridden, and the cost and wall time of what
    started as it: a hunt with its looks, a wide hunt with its parts. Per hunt,
    newest first: reason, suggested vs started, each look and the Case's later
    person close. ``readable`` lists only hunts on a Case the caller reads; every
    hunt is counted. Returned with the wide hunts' leads, for their gaps."""
    from core.workflows.wide_hunt import WIDE_HUNT_RUN_KIND
    from core.workflows.workflow_run_service import _unreadable

    columns = [
        WorkflowRun.run_id,
        WorkflowRun.trigger_context,
        WorkflowRun.started_at,
        WorkflowRun.total_cost_usd,
        WorkflowRun.duration_ms,
    ]
    if readable:
        columns.append(_unreadable().label("hidden"))
    with unit_of_work() as session:
        stamped = session.execute(
            select(*columns)
            .where(WorkflowRun.trigger_context.has_key(SUGGESTION))
            .order_by(WorkflowRun.started_at.desc())
        ).all()
    firsts = [r[0] for r in stamped if (r[1] or {}).get(LOOKS_OF) == r[0]]
    looked = groups(firsts)
    books = ledgers([one["run_id"] for looks in looked.values() for one in looks])
    wide = _wide_parts(
        [r[0] for r in stamped if (r[1] or {}).get("run_kind") == WIDE_HUNT_RUN_KIND]
    )
    tally = {reason: _tally(reason) for reason in STAKES}
    shapes = {shape: _shape_tally(shape) for shape in SHAPES}
    listed = []
    for r in stamped:
        run_id, context, started = r[0], r[1] or {}, r[2]
        said = context.get(SUGGESTION) or {}
        is_wide = run_id in wide
        # What started: a wide hunt and its parts, else one agent and its looks.
        ran = WIDE_HUNT if is_wide else ONE_AGENT
        runs = (
            [(float(r[3] or 0), r[4]), *wide[run_id]]
            if is_wide
            else (
                [(one["cost_usd"] or 0.0, one["duration_ms"]) for one in looked[run_id]]
                if run_id in looked
                else [(float(r[3] or 0), r[4])]
            )
        )
        row = shapes[ran]
        row["started"] += 1
        row["cost_usd"] += sum(c for c, _ in runs)
        # Wall time: the lead's for a wide hunt, the longest look's for a hunt.
        lasted = r[4] if is_wide else max((d or 0 for _, d in runs), default=0)
        row["wall_minutes"] += (lasted or 0) / 60_000
        if said.get("shape") in shapes:
            shapes[said["shape"]]["suggested"] += 1
            shapes[said["shape"]][
                "followed" if said["shape"] == ran else "overridden"
            ] += 1
        reason = said.get("reason") if said.get("reason") in tally else None
        joined = _joined(looked.get(run_id, []), books) if run_id in looked else []
        # A looks count was suggested only for one agent (or before #7635).
        if reason and not is_wide and said.get("shape") in (None, ONE_AGENT):
            _count(tally[reason], said, joined)
        if len(listed) < _GROUPS_SHOWN and not (readable and r[5]):
            listed.append(
                {
                    "run_id": run_id,
                    "case_id": context.get("case_id"),
                    "started_at": started,
                    "reason": said.get("reason"),
                    "shape": said.get("shape"),
                    "reasons": said.get("reasons") or [],
                    "started_shape": ran,
                    "suggested": said.get("count"),
                    "started": said.get("started"),
                    "text": said.get("text"),
                    "looks": [
                        {
                            k: one[k]
                            for k in ("run_id", "look", "model", "status", "cost_usd")
                        }
                        | {"added": len(one["added"]), "proved": len(one["proved"])}
                        for one in joined
                    ],
                }
            )
    closes = _person_closes([g["case_id"] for g in listed if g["case_id"]])
    for g in listed:
        close = closes.get(g["case_id"])
        # Only a close after the hunt started is the Case's later person close.
        later = close and g["started_at"] and close["closed_at"] >= g["started_at"]
        g["person_close"] = (
            {"category": close["category"], "closed_at": _iso(close["closed_at"])}
            if later
            else None
        )
        g["started_at"] = _iso(g["started_at"])
    from core.supervisory.model_record import FLOOR

    reasons = [_finish(t) for t in tally.values()]
    for row in shapes.values():
        row["cost_usd"] = round(row["cost_usd"], 4)
        row["wall_minutes"] = round(row["wall_minutes"], 1)
    return {
        "floor": FLOOR,
        "reasons": reasons,
        "shapes": list(shapes.values()),
        "groups": listed,
    }, list(wide)


async def _gaps(lead: str) -> Optional[int]:
    """How many entries a wide hunt leaves not covered: the run page's one definition."""
    from core.workflows.wide_hunt import read_wide_hunt

    # One unreadable lead leaves its own figure blank, not the whole record.
    try:
        return len((await read_wide_hunt(lead, ended_ok=True))["not_covered"])
    except Exception as e:
        logger.warning("not-covered count for wide hunt %s failed: %s", lead, e)
        return None


async def record(readable: bool = False) -> Dict[str, Any]:
    """The record of looks (see ``_record``), with ``not_covered`` (#7639) on the
    wide_hunt shape row (the sum over its wide hunts, None when none ran or one
    was unreadable) and on each listed wide hunt; other shapes and hunts carry None."""
    out, leads = await asyncio.to_thread(_record, readable)
    held = asyncio.Semaphore(4)

    async def one(lead: str) -> Optional[int]:
        async with held:
            return await _gaps(lead)

    gaps = dict(zip(leads, await asyncio.gather(*(one(lead) for lead in leads))))
    # Blank, not a short or zero sum, when no wide hunt ran or one could not be read.
    known = gaps and None not in gaps.values()
    for row in out["shapes"]:
        row["not_covered"] = (
            sum(gaps.values()) if row["shape"] == WIDE_HUNT and known else None
        )
    for g in out["groups"]:
        g["not_covered"] = (
            gaps.get(g["run_id"]) if g["started_shape"] == WIDE_HUNT else None
        )
    return out


def case_readable(case_id: Optional[str]) -> bool:
    """True with no Case named, or one the caller may read: a suggestion read must
    not say whether a Case the caller can't read is critical."""
    if not case_id:
        return True
    from core.auth.permissions import may_read_case
    from core.storage.models import Case

    with unit_of_work() as session:
        case = session.get(Case, case_id)
        return case is not None and may_read_case(case)
