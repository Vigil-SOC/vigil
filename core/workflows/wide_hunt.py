"""The wide hunt's lead (#7608): its four backend tools, its wake and its stop.

A wide hunt is a run of kind ``wide_hunt``. Its parts are ordinary threat-hunt
runs it starts with ``origin_kind="parent"``, so the trail's run-start entry
names the lead as each part's origin. Nothing here is stored apart from what
already is: the split is the lead's latest successful ``set_parts`` call on its
own ledger, the parts are the runs the trail links to it, and the budget is
summed from their rows each time it is asked for.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import text

from core.agents.mcp_tools import MCPFailure
from core.storage.connection import get_db_session
from core.time import utcnow

logger = logging.getLogger(__name__)

WIDE_HUNT_RUN_KIND = "wide_hunt"
WIDE_HUNT_WORKFLOW = "wide-hunt"
PART_WORKFLOW = "threat-hunt"
SET_PARTS = "set_parts"
START_PART = "start_part"
STEER_PART = "steer_part"
READ_PARTS = "read_parts"
TOOLS = (SET_PARTS, START_PART, STEER_PART, READ_PARTS)
STEER_KINDS = ("lead", "extend", "abort")
# What a part's row carries back to its lead, beside the trail's link.
PART_KEY = "wide_hunt_part"
# The limits a start names none of: about two hunts at the shipped hunt cost, three hours.
DEFAULT_COST_USD = 30.0
DEFAULT_WALL_MINUTES = 180
# The person's own limits and scope, as start_run and the console pass them.
LIMIT_KEYS = ("max_cost_usd", "max_wall_minutes", "max_parts")


def _actor(lead: str) -> str:
    return f"wide-hunt:{lead}"


def _refused(detail: str) -> MCPFailure:
    return MCPFailure("refused", detail)


def _row(session: Any, run_id: str) -> Optional[Dict[str, Any]]:
    row = (
        session.execute(
            text(
                "SELECT run_id, status, trigger_context, started_at, finished_at, "
                "total_cost_usd, outcome, reason, stop_cause, result_summary "
                "FROM workflow_runs WHERE run_id = :r"
            ),
            {"r": run_id},
        )
        .mappings()
        .first()
    )
    return dict(row) if row else None


def is_wide_hunt(session: Any, run_id: str) -> bool:
    row = _row(session, run_id)
    return bool(row) and (row["trigger_context"] or {}).get("run_kind") == (
        WIDE_HUNT_RUN_KIND
    )


# The runs the trail names this lead as origin of, in start order. Bounded below by
# the lead's own start entry, so the read walks the trail from there only.
def part_run_ids(session: Any, lead: str) -> List[str]:
    rows = session.execute(
        text(
            "SELECT payload->>'run_id' FROM audit_trail "
            "WHERE seq > COALESCE((SELECT min(seq) FROM audit_trail "
            "  WHERE payload->>'action' = 'agent.run.start' "
            "    AND payload->>'run_id' = :lead), 0) "
            "  AND payload->>'action' = 'agent.run.start' "
            "  AND payload->>'origin_kind' = 'parent' "
            "  AND payload->>'origin' = :lead "
            "ORDER BY seq"
        ),
        {"lead": lead},
    ).scalars()
    return [r for r in rows if r]


def _lead_spend(session: Any, lead: str) -> float:
    spent = session.execute(
        text(
            "SELECT COALESCE(sum((payload->>'cost_usd')::numeric), 0) FROM agent_events "
            "WHERE run_id = CAST(:r AS uuid) AND kind = 'spend'"
        ),
        {"r": lead},
    ).scalar()
    return float(spent or 0)


# What each part was granted on top of its start, by the lead's own extends.
def _granted(session: Any, run_id: str, lead: str) -> float:
    granted = session.execute(
        text(
            "SELECT COALESCE(sum((payload->'grant'->>'cost_usd')::numeric), 0) "
            "FROM agent_directives WHERE run_id = CAST(:r AS uuid) "
            "  AND kind = 'extend' AND actor = :actor"
        ),
        {"r": run_id, "actor": _actor(lead)},
    ).scalar()
    return float(granted or 0)


def _limits(context: Dict[str, Any]) -> Tuple[float, int, Optional[int]]:
    cost = context.get("max_cost_usd")
    minutes = context.get("max_wall_minutes")
    parts = context.get("max_parts")
    return (
        float(cost) if cost else DEFAULT_COST_USD,
        int(minutes) if minutes else DEFAULT_WALL_MINUTES,
        int(parts) if parts else None,
    )


# The site's limit on agents running together, read live as the daemon reads it:
# the saved setting, else the deployment's. One slot stays for alerts.
def site_agents(session: Any) -> int:
    value = session.execute(
        text("SELECT value FROM system_config WHERE key = 'orchestrator.settings'")
    ).scalar()
    if isinstance(value, str):
        value = json.loads(value)
    held = value.get("max_concurrent_agents") if isinstance(value, dict) else None
    try:
        return int(held)
    except (TypeError, ValueError):
        from core.config import get_settings

        return int(get_settings().orchestrator_max_agents)


def parts_at_once(session: Any, asked: Optional[int]) -> Dict[str, Any]:
    site = max(1, site_agents(session) - 1)
    if asked is not None and asked <= site:
        return {"limit": asked, "held_by": "the person's limit"}
    return {
        "limit": site,
        "held_by": "the site's max_concurrent_agents - 1, one slot kept for alerts",
    }


def scope_of(context: Dict[str, Any]) -> Dict[str, Any]:
    from core.workflows.hypothesis_subjects import statements_of

    hypotheses = statements_of(str(context.get("hypothesis") or ""))
    subjects = context.get("hypothesis_subjects") or {}
    keys = sorted(
        {str(k) for held in subjects.values() if isinstance(held, list) for k in held}
    )
    return {
        "hypotheses": hypotheses,
        "zones": [z for z in context.get("zones") or [] if isinstance(z, str)],
        "entity_keys": keys,
    }


def _latest_split(session: Any, lead: str) -> Optional[Dict[str, Any]]:
    payload = session.execute(
        text(
            "SELECT payload FROM agent_events WHERE run_id = CAST(:r AS uuid) "
            "  AND kind = 'call' AND payload->>'tool' = :tool "
            "  AND payload->>'ok' = 'true' ORDER BY seq DESC LIMIT 1"
        ),
        {"r": lead, "tool": SET_PARTS},
    ).scalar()
    if isinstance(payload, str):
        payload = json.loads(payload)
    if not isinstance(payload, dict):
        return None
    try:
        args = json.loads(payload.get("arguments") or "{}")
    except ValueError:
        return None
    return args if isinstance(args, dict) else None


def _part(raw: Any) -> Dict[str, Any]:
    raw = raw if isinstance(raw, dict) else {}
    return {
        "part_id": str(raw.get("part_id") or "").strip(),
        "hypothesis": str(raw.get("hypothesis") or "").strip(),
        "zone": str(raw.get("zone") or "").strip() or None,
        "entity_keys": sorted(
            {str(k).strip() for k in raw.get("entity_keys") or [] if str(k).strip()}
        ),
    }


def _runs(session: Any, lead: str) -> List[Dict[str, Any]]:
    runs = []
    for run_id in part_run_ids(session, lead):
        row = _row(session, run_id)
        if row is None:
            continue
        context = row["trigger_context"] or {}
        runs.append(
            {
                **row,
                "part_id": context.get(PART_KEY),
                "live": row["finished_at"] is None,
                "ceiling": float(context.get("max_cost_usd") or 0)
                + _granted(session, run_id, lead),
            }
        )
    return runs


class Lead:
    """The calling run, read once per call: its row, scope, limits and parts."""

    def __init__(self, session: Any, run_id: str):
        self.session = session
        self.run_id = run_id
        row = _row(session, run_id)
        context = (row or {}).get("trigger_context") or {}
        if row is None or context.get("run_kind") != WIDE_HUNT_RUN_KIND:
            raise _refused(
                "only a wide hunt's lead may do this, and this run is not one"
            )
        if row["finished_at"] is not None:
            raise _refused(f"wide hunt {run_id} has ended")
        self.row = row
        self.context = context
        self.scope = scope_of(context)
        self.cost_limit, self.wall_minutes, self.asked_parts = _limits(context)
        self.runs = _runs(session, run_id)

    def remainder(self) -> float:
        held = sum(r["ceiling"] for r in self.runs if r["live"]) + sum(
            float(r["total_cost_usd"] or 0) for r in self.runs if not r["live"]
        )
        return round(self.cost_limit - _lead_spend(self.session, self.run_id) - held, 4)

    def minutes_left(self) -> int:
        used = (utcnow() - self.row["started_at"]).total_seconds() / 60
        return max(0, int(self.wall_minutes - used))

    def split(self) -> List[Dict[str, Any]]:
        latest = _latest_split(self.session, self.run_id) or {}
        return [_part(p) for p in latest.get("parts") or []]

    def run_of(self, part_id: str, live: Optional[bool] = None) -> Optional[Dict]:
        found = [
            r
            for r in self.runs
            if r["part_id"] == part_id and (live is None or r["live"] == live)
        ]
        return found[-1] if found else None


def _caller() -> str:
    from core.agents.attribution import current_claims

    claims = current_claims()
    run_id = claims.run_id if claims else None
    if not run_id:
        raise _refused("only a wide hunt's lead may do this, from inside its run")
    return run_id


# Why a part is outside the scope, or None.
def _outside(part: Dict[str, Any], scope: Dict[str, Any]) -> Optional[str]:
    name = part["part_id"] or "a part"
    if not part["part_id"]:
        return "every part needs a part_id"
    if part["hypothesis"] not in scope["hypotheses"]:
        return (
            f"{name}: its hypothesis is not one of the wide hunt's; use one of "
            + "; ".join(f'"{h}"' for h in scope["hypotheses"])
        )
    if part["zone"] and part["zone"] not in scope["zones"]:
        return f"{name}: zone {part['zone']} is not in the scope ({', '.join(scope['zones']) or 'no zones'})"
    stray = [k for k in part["entity_keys"] if k not in scope["entity_keys"]]
    if stray:
        return f"{name}: {', '.join(stray)} is not in the scope's Entity Keys"
    if (scope["zones"] or scope["entity_keys"]) and not (
        part["zone"] or part["entity_keys"]
    ):
        return f"{name}: name a zone or Entity Keys from the scope, or the part is the whole estate"
    return None


# Why two open parts overlap, or None: one hypothesis on one zone or one key.
def _overlap(a: Dict[str, Any], b: Dict[str, Any]) -> Optional[str]:
    if a["hypothesis"] != b["hypothesis"]:
        return None
    pair = f"{a['part_id']} and {b['part_id']} test the same hypothesis"
    if a["zone"] and a["zone"] == b["zone"]:
        return f"{pair} on zone {a['zone']}"
    shared = sorted(set(a["entity_keys"]) & set(b["entity_keys"]))
    if shared:
        return f"{pair} on {', '.join(shared)}"
    if not (a["zone"] or a["entity_keys"] or b["zone"] or b["entity_keys"]):
        return pair
    return None


def _as_part(run: Dict[str, Any]) -> Dict[str, Any]:
    context = run["trigger_context"] or {}
    subjects = context.get("hypothesis_subjects") or {}
    return _part(
        {
            "part_id": run["part_id"],
            "hypothesis": context.get("hypothesis"),
            "zone": context.get("wide_hunt_zone"),
            "entity_keys": [k for held in subjects.values() for k in held or []],
        }
    )


def set_parts(args: Dict[str, Any]) -> Dict[str, Any]:
    parts = [_part(p) for p in args.get("parts") or []]
    reason = str(args.get("reason") or "").strip()
    if not parts:
        raise MCPFailure("invalid_args", "parts must name at least one part")
    if not reason:
        raise MCPFailure("invalid_args", "say why the scope is split this way")
    with get_db_session() as session:
        lead = Lead(session, _caller())
        problems = [p for p in (_outside(part, lead.scope) for part in parts) if p]
        ids = [p["part_id"] for p in parts]
        problems += [
            f"part_id {i} is used twice" for i in sorted(set(ids)) if ids.count(i) > 1
        ]
        # Open: a part not yet ended, and a live run whatever split it came from.
        open_ = [
            p
            for p in parts
            if lead.run_of(p["part_id"], live=True)
            or not lead.run_of(p["part_id"], live=False)
        ]
        open_ += [
            _as_part(r) for r in lead.runs if r["live"] and r["part_id"] not in ids
        ]
        for i, a in enumerate(open_):
            for b in open_[i + 1 :]:
                if (why := _overlap(a, b)) is not None:
                    problems.append(why)
        changed = [
            p["part_id"]
            for p in parts
            if (run := lead.run_of(p["part_id"], live=True)) is not None
            and _as_part(run) != p
        ]
        problems += [
            f"{i} is running, so it cannot change; steer it or abort it first"
            for i in changed
        ]
        if problems:
            raise _refused("split refused: " + "; ".join(problems))
        return {
            "parts": len(parts),
            "not_started": [
                p["part_id"] for p in parts if not lead.run_of(p["part_id"])
            ],
            "remainder_usd": lead.remainder(),
            "parts_at_once": parts_at_once(session, lead.asked_parts),
        }


async def start_part(args: Dict[str, Any]) -> Dict[str, Any]:
    part_id = str(args.get("part_id") or "").strip()
    try:
        cost = float(args.get("max_cost_usd"))
        minutes = int(args.get("max_wall_minutes"))
    except (TypeError, ValueError):
        raise MCPFailure(
            "invalid_args", "max_cost_usd and max_wall_minutes must be numbers"
        ) from None
    if cost <= 0 or minutes < 1:
        raise MCPFailure(
            "invalid_args",
            "max_cost_usd must be above 0 and max_wall_minutes at least 1",
        )
    lead_id = _caller()

    def check() -> Tuple[Dict[str, Any], Dict[str, Any]]:
        with get_db_session() as session:
            lead = Lead(session, lead_id)
            part = next((p for p in lead.split() if p["part_id"] == part_id), None)
            if part is None:
                raise _refused(
                    f"no part {part_id} in the latest split; call set_parts first"
                )
            running = lead.run_of(part_id, live=True)
            if running is not None:
                raise _refused(
                    f"{part_id} is already running as run {running['run_id']}"
                )
            live = sum(1 for r in lead.runs if r["live"])
            cap = parts_at_once(session, lead.asked_parts)
            if live >= cap["limit"]:
                raise _refused(
                    f"{live} parts are running, the most at once ({cap['limit']}, "
                    f"held by {cap['held_by']}); wait for one to end"
                )
            left = lead.remainder()
            if cost > left:
                raise _refused(
                    f"${cost:g} asked and ${max(left, 0):g} remains of the ${lead.cost_limit:g} limit"
                )
            if minutes > lead.minutes_left():
                raise _refused(
                    f"{minutes} minutes asked and {lead.minutes_left()} remain of the wide hunt's time"
                )
            return part, lead.context

    part, context = await asyncio.to_thread(check)
    from core.workflows.workflows_service import WorkflowsService

    params: Dict[str, Any] = {
        "case_id": context.get("case_id"),
        "hypothesis": part["hypothesis"],
        "max_cost_usd": cost,
        "max_wall_minutes": minutes,
        PART_KEY: part_id,
        "wide_hunt_zone": part["zone"],
        "context": f"Part {part_id} of wide hunt {lead_id}.",
    }
    if part["entity_keys"]:
        params["hypothesis_subjects"] = {part["hypothesis"]: part["entity_keys"]}
    result = await WorkflowsService().execute_workflow(
        PART_WORKFLOW,
        {k: v for k, v in params.items() if v is not None},
        triggered_by=_actor(lead_id),
        actor="wide-hunt",
        origin_kind="parent",
        origin_id=lead_id,
        zone=part["zone"],
    )
    # execute_workflow refuses by returning: the lead is told why, not left guessing.
    if result.get("disabled"):
        raise _refused(
            f"{PART_WORKFLOW} is turned off under Workflows: {result.get('error')}"
        )
    if not result.get("success"):
        raise _refused(f"{part_id} was not started: {result.get('error') or 'unknown'}")
    return {
        "part_id": part_id,
        "run_id": result["run_id"],
        "status": result.get("status"),
    }


def steer_part(args: Dict[str, Any]) -> Dict[str, Any]:
    from core.agents.attribution import TrailWriteError
    from core.agents.directives import InvalidDirective, UnknownRun, enqueue_directive

    part_id = str(args.get("part_id") or "").strip()
    kind = str(args.get("kind") or "")
    said = str(args.get("text") or "").strip()
    if kind not in STEER_KINDS:
        raise MCPFailure(
            "invalid_args", f"kind must be one of {', '.join(STEER_KINDS)}"
        )
    with get_db_session() as session:
        lead = Lead(session, _caller())
        run = lead.run_of(part_id, live=True)
        if run is None:
            raise _refused(f"{part_id} is not a running part of this wide hunt")
        fields: Dict[str, Any] = {}
        if kind == "lead":
            source = str(args.get("source_part") or "").strip()
            record = str(args.get("record") or "").strip()
            origin = lead.run_of(source)
            if origin is None or not record:
                raise _refused(
                    "a lead names source_part, a part of this wide hunt, and the record it cites"
                )
            said = (
                f"Lead from part {source} (run {origin['run_id']}), record {record}: "
                f"{said}. Not evidence: test it yourself."
            )
            if args.get("entity_key"):
                fields["entity_key"] = str(args["entity_key"])
        if kind == "extend":
            grant = {
                "cost_usd": float(args.get("cost_usd") or 0),
                "wall_ms": float(args.get("minutes") or 0) * 60_000,
                "iterations": float(args.get("turns") or 0),
            }
            if grant["cost_usd"] > (left := lead.remainder()):
                raise _refused(
                    f"${grant['cost_usd']:g} asked and ${max(left, 0):g} remains of the limit"
                )
            fields["grant"] = grant
        try:
            directive = enqueue_directive(
                session, run["run_id"], kind, said, _actor(lead.run_id), fields
            )
        except UnknownRun:
            raise _refused(
                f"{part_id} is queued and its hunt has not opened yet; steer it once it runs"
            ) from None
        except (InvalidDirective, TrailWriteError) as exc:
            raise _refused(str(exc)) from None
        session.commit()
        return {
            "part_id": part_id,
            "run_id": run["run_id"],
            "directive_id": directive.get("directive_id"),
            "kind": kind,
        }


# The parts a projection is worth reading for: what each hunt believes and found.
async def _standing(run_id: str) -> Dict[str, Any]:
    from core.agents.projections import read_projection

    folded = await read_projection(run_id) or {}
    return {
        "verdicts": [
            {k: h.get(k) for k in ("hypothesis_id", "statement", "status")}
            for h in folded.get("hypotheses") or []
            if isinstance(h, dict)
        ],
        "evidence_count": folded.get("evidence_count"),
        "evidence": [
            {k: e.get(k) for k in ("evidence_id", "summary", "salience", "is_gap")}
            for e in (folded.get("evidence") or [])[:5]
            if isinstance(e, dict)
        ],
    }


async def read_parts(_args: Dict[str, Any]) -> Dict[str, Any]:
    lead_id = _caller()

    def read() -> Dict[str, Any]:
        with get_db_session() as session:
            lead = Lead(session, lead_id)
            split = lead.split()
            parts = []
            for part in split:
                run = lead.run_of(part["part_id"])
                parts.append({**part, **_run_view(run)})
            stray = [
                {**_as_part(r), **_run_view(r)}
                for r in lead.runs
                if r["part_id"] not in {p["part_id"] for p in split}
            ]
            return {
                "scope": lead.scope,
                "limits": {
                    "cost_usd": lead.cost_limit,
                    "lead_spent_usd": round(_lead_spend(session, lead_id), 4),
                    "remainder_usd": lead.remainder(),
                    "minutes_left": lead.minutes_left(),
                    "parts_at_once": parts_at_once(session, lead.asked_parts),
                    "running": sum(1 for r in lead.runs if r["live"]),
                },
                "parts": parts,
                "runs_not_in_split": stray,
            }

    out = await asyncio.to_thread(read)
    for part in [*out["parts"], *out["runs_not_in_split"]]:
        if part.get("run_id"):
            part.update(await _standing(part["run_id"]))
    return out


def _run_view(run: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if run is None:
        return {"state": "not_started"}
    return {
        "state": run["status"] if run["live"] else "ended",
        "run_id": run["run_id"],
        "outcome": run["outcome"],
        "reason": (run["reason"] or "")[:500] or None,
        "stop_cause": run["stop_cause"],
        "cost_usd": float(run["total_cost_usd"] or 0),
        "max_cost_usd": run["ceiling"],
        "ended_at": (
            run["finished_at"].isoformat() + "Z" if run["finished_at"] else None
        ),
    }


HANDLERS = {
    SET_PARTS: set_parts,
    START_PART: start_part,
    STEER_PART: steer_part,
    READ_PARTS: read_parts,
}


async def execute(tool: str, args: Dict[str, Any]) -> Any:
    handler = HANDLERS[tool]
    if asyncio.iscoroutinefunction(handler):
        return await handler(args)
    return await asyncio.to_thread(handler, args)


# A run's terminal: a part's wakes its lead; a lead that ran out of budget or time
# stops its live parts. A lead that ended any other way leaves them running.
BUDGET_OUTCOMES = frozenset({"budget_exhausted"})
BUDGET_CAUSES = frozenset({"gateway_budget_refused"})


def on_terminal(run_id: str, outcome: str, stop_cause: Optional[str]) -> None:
    from core.agents.directives import _wake

    with get_db_session() as session:
        lead = session.execute(
            text(
                "SELECT payload->>'origin' FROM audit_trail "
                "WHERE payload->>'action' = 'agent.run.start' "
                "  AND payload->>'run_id' = :r AND payload->>'origin_kind' = 'parent' "
                "ORDER BY seq LIMIT 1"
            ),
            {"r": run_id},
        ).scalar()
        if lead and is_wide_hunt(session, lead):
            _wake(session, lead)
            session.commit()
        if not is_wide_hunt(session, run_id):
            return
        live = [
            r
            for r in part_run_ids(session, run_id)
            if (_row(session, r) or {}).get("finished_at") is None
        ]
        # A person's stop, however it reached the lead (the console, or an abort over
        # /mcp), is its parts' too, with the same actor and reason.
        stop = (
            session.execute(
                text(
                    "SELECT actor, payload->>'text' FROM agent_directives "
                    "WHERE run_id = CAST(:r AS uuid) AND kind = 'abort' "
                    "ORDER BY created_at LIMIT 1"
                ),
                {"r": run_id},
            ).first()
            if stop_cause == "operator_stop"
            else None
        )
        stopped = {
            r
            for r in live
            if session.execute(
                text(
                    "SELECT 1 FROM agent_directives "
                    "WHERE run_id = CAST(:r AS uuid) AND kind = 'abort' LIMIT 1"
                ),
                {"r": r},
            ).first()
        }
    from core.workflows.run_cancel import stop_run

    if stop is not None:
        for part in live:
            if part not in stopped:
                stop_run(part, stop[1] or "", stop[0])
    elif outcome in BUDGET_OUTCOMES or stop_cause in BUDGET_CAUSES:
        for part in live:
            stop_run(
                part, "the wide hunt ran out of its budget or time", _actor(run_id)
            )


def live_parts(run_id: str) -> List[str]:
    """A wide hunt's parts still running; [] for any other run."""
    with get_db_session() as session:
        if not is_wide_hunt(session, run_id):
            return []
        return [
            r
            for r in part_run_ids(session, run_id)
            if (_row(session, r) or {}).get("finished_at") is None
        ]
