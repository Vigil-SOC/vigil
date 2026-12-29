"""The first quiet step on a decoy read (#6421, epic #6351).

When a decoy lead opens its restricted hunt, or a later read joins one, this
rule (no model call) proposes one step per reader on the case: watch
(nothing), ``slow_agent`` for :data:`SLOW_HOURS`, ``mark_ip`` on a host's
address (its 24-hour end time is the act's default), or a stop (``block_agent``,
``disable_user``, ``isolate_host``). Which step comes from the step map on the
``workflows.decoy_leads`` row, by where the read landed and what read it. A
repeat read steps up from the highest step already on the case. The proposal
is filed through the run proposals' own call under the decoy hunt's run, so
the ceiling, holds, caps and the step score decide it as any run's proposal.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

PLACES = ("off_path", "path", "jewel")  # lowest first
READERS = ("agent", "account", "host")
STEPS = ("watch", "slow", "mark", "stop")  # least visible first
DEFAULT_STEPS: Dict[str, Dict[str, str]] = {
    "off_path": {"agent": "watch", "account": "watch", "host": "watch"},
    "path": {"agent": "slow", "account": "watch", "host": "watch"},
    "jewel": {"agent": "stop", "account": "stop", "host": "stop"},
}
SLOW_HOURS = 24
SLOW_ACT = "slow_agent"
STOP_ACTS = {"agent": "block_agent", "account": "disable_user", "host": "isolate_host"}
MARK_ACT = "mark_ip"
SLOW_ONLY_AGENT = "slow is for an agent only: no act slows an account or a host"
MARK_ONLY_HOST = "mark is for a host only: mark_ip takes an address"
ACTIVITY = "decoy_step"


class StepsRefused(ValueError):
    pass


def step_map(raw: Any, strict: bool = False) -> Dict[str, Dict[str, str]]:
    """The full map, each cell missing or unreadable taken from the defaults.
    ``strict`` raises ``StepsRefused`` for any cell it would not keep."""
    raw = raw if isinstance(raw, dict) else {}
    out: Dict[str, Dict[str, str]] = {}
    for place in PLACES:
        row = raw.get(place) if isinstance(raw.get(place), dict) else {}
        out[place] = {}
        for reader in READERS:
            step = row.get(reader, DEFAULT_STEPS[place][reader])
            why = None
            if step not in STEPS:
                why = f"{place}.{reader}: {step!r} is not one of {', '.join(STEPS)}"
            elif step == "slow" and reader != "agent":
                why = f"{place}.{reader}: {SLOW_ONLY_AGENT}"
            elif step == "mark" and reader != "host":
                why = f"{place}.{reader}: {MARK_ONLY_HOST}"
            if why and strict:
                raise StepsRefused(why)
            out[place][reader] = DEFAULT_STEPS[place][reader] if why else step
        if strict:
            extra = set(row) - set(READERS)
            if extra:
                raise StepsRefused(
                    f"{place}: {sorted(extra)[0]!r} is not a reader kind"
                )
    if strict and set(raw) - set(PLACES):
        raise StepsRefused(f"{sorted(set(raw) - set(PLACES))[0]!r} is not a place")
    return out


def reader_of(key: str) -> Tuple[str, str]:
    """``(reader kind, the stop's target)`` for a key ``decoy_subjects`` returned."""
    kind, _, value = key.partition(":")
    if kind == "agent":
        return "agent", key
    if kind == "ip":
        # check_target refuses an address for isolate_host, so this falls to
        # watch with the reason: a vendor knows only an address's last machine.
        return "host", value
    return "account", value


def place(finding: Dict[str, Any], decoy: Optional[str]) -> str:
    """The higher of where the finding's Entity Keys land on the declared site
    and where the tied ``decoy`` is declared: ``jewel`` (a crown jewel, its zone
    or its ``administered_by``), ``path`` (its ``depends_on``) or ``off_path``."""
    from core.decoys import applied_decoys, decoy_on
    from core.memory.entity_keys import finding_entity_keys
    from core.site import applied_site, declared, selector_matches

    site = applied_site()
    if not declared(site):
        return "off_path"
    items = site.get("items") or {}
    zones = {z.get("name"): z.get("selectors") or [] for z in items.get("zones") or []}
    keys = finding_entity_keys([finding])
    mine = next(
        (
            d
            for d in applied_decoys().get("decoys") or []
            if decoy and d["name"] == decoy
        ),
        None,
    )

    def hit(selectors: Sequence[str]) -> bool:
        return any(selector_matches(s, k) for s in selectors for k in keys)

    found = "off_path"
    for j in items.get("crown_jewels") or []:
        near = [*(j.get("selectors") or []), *(j.get("administered_by") or [])]
        if hit([*near, *zones.get(j.get("zone"), [])]) or (
            mine and decoy_on(mine, items, zone=j.get("zone"), selectors=near)
        ):
            return "jewel"
        if hit(j.get("depends_on") or []) or (
            mine and decoy_on(mine, items, selectors=j.get("depends_on") or [])
        ):
            found = "path"
    return found


def _step_of(act: str) -> str:
    return {SLOW_ACT: "slow", MARK_ACT: "mark"}.get(act, "stop")


def _mark_counts(status: str, params: Dict[str, Any], result: Any) -> bool:
    """A mark asked and not yet decided, or carried out, not undone and its end
    time still ahead. One the daemon ended at its end time no longer counts."""
    from datetime import datetime, timezone

    from core.response.proposal_targets import undone

    if status in ("pending", "approved"):
        return True
    if status != "executed" or undone(MARK_ACT, result):
        return False
    try:
        until = datetime.fromisoformat(str(params.get("until")).replace("Z", "+00:00"))
    except ValueError:
        return True  # no readable end time: in force until undone
    until = until if until.tzinfo else until.replace(tzinfo=timezone.utc)
    return until > datetime.now(timezone.utc)


def _highest(
    case_id: str, target: str
) -> Tuple[str, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """The highest step proposed or in force on ``target`` on this case, the
    newest mark that counts (``status``, ``until``), and the newest that does
    not count yet is not asked again (``status``, ``until``, ``undone``): a
    ``slow_agent`` or stop row filed on it, naming the case or one of its runs,
    whatever came of it (a person's reversal is the hold's to answer); a
    ``mark_ip`` row only while :func:`_mark_counts`. An undo row is not a step."""
    from sqlalchemy import or_, select

    from core.response.approval_service import ended_on_its_own
    from core.response.proposal_targets import undone
    from core.storage.models import ApprovalAction as Row
    from core.storage.models import WorkflowRun
    from core.storage.unit_of_work import unit_of_work

    acts = [SLOW_ACT, MARK_ACT, *STOP_ACTS.values()]
    with unit_of_work() as session:
        runs = list(
            session.scalars(
                select(WorkflowRun.run_id).where(
                    WorkflowRun.trigger_context["case_id"].astext == case_id
                )
            )
        )
        rows = session.execute(
            select(Row.action_type, Row.parameters, Row.status, Row.execution_result)
            .order_by(Row.created_at)
            .where(
                Row.action_type.in_(acts),
                Row.target == target,
                or_(
                    Row.parameters["case_ids"].contains([case_id]),
                    Row.workflow_run_id.in_(runs),
                    Row.parameters["run_id"].astext.in_(runs),
                ),
            )
        ).all()
    steps, mark, left = [], None, None
    for row in rows:
        params = row.parameters or {}
        if params.get("undoes"):
            continue
        if row.action_type == MARK_ACT:
            seen = {"status": row.status, "until": params.get("until")}
            if not _mark_counts(row.status, params, row.execution_result):
                # Rejected, undone by a person or ended and not yet lifted: the
                # run's row answers a new ask, so none is filed. A failed one is
                # filed again; one the system ended is asked again under its own key.
                if ended_on_its_own(row):
                    left = None
                elif row.status != "failed":
                    was = undone(MARK_ACT, row.execution_result)
                    left = {**seen, "undone": was}
                continue
            mark = seen
        steps.append(_step_of(row.action_type))
    return max(steps, key=STEPS.index, default="watch"), mark, left


def hunt_run(case_id: str) -> Optional[str]:
    """The newest threat-hunt run on the case: the decoy hunt's run."""
    from sqlalchemy import select

    from core.storage.models import WorkflowRun
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        return session.scalar(
            select(WorkflowRun.run_id)
            .where(
                WorkflowRun.trigger_context["case_id"].astext == case_id,
                WorkflowRun.workflow_id == "threat-hunt",
            )
            .order_by(WorkflowRun.started_at.desc())
            .limit(1)
        )


def hunt_claims(run_id: str) -> Optional[Any]:
    """The run's own claims, as its start entry records them, when no person
    started it; None otherwise (a person decides what it proposes)."""
    from core.agents.attribution import _start_payload, originating_person
    from core.auth.tool_principal import Claims
    from core.storage.connection import get_db_manager

    with get_db_manager().session_scope() as session:
        start = _start_payload(session, run_id)
        if not start or originating_person(session, run_id):
            return None
    return Claims(
        username=None,
        person_id=None,
        agent_id=start.get("actor"),
        run_id=run_id,
        origin=start.get("origin_kind"),
    )


def _noisy(case_id: str, entry: Dict[str, Any], joined: bool) -> List[str]:
    """Reader keys noisy for the tied decoy, as its yield row counts them. A
    case this read just opened is left out: its hunt has only begun."""
    from core.workflows.insider_lead import decoy_noisy

    if not entry.get("decoy"):
        return []
    return decoy_noisy(entry, entry["decoy"], exclude=None if joined else case_id)


def _held(kind: str, target: str) -> Optional[str]:
    """A person's undo or rejection, within the hold, of any act this rule
    takes on this reader, as ``reversal_held`` words it."""
    from core.integrations import bindings
    from core.response.containment import _flat
    from core.response.reversals import reversal_held

    acts = {"agent": [SLOW_ACT], "host": [MARK_ACT]}.get(kind, []) + [STOP_ACTS[kind]]
    for act in acts:
        for carrier in bindings.carriers(act)[:1]:
            if why := reversal_held(_flat(carrier, "tool"), [target]):
                return str(why)
    return None


def choose(
    case_id: str,
    key: str,
    where: str,
    steps: Dict[str, Dict[str, str]],
    joined: bool,
    noisy: Sequence[str],
    registry: Any,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """``(proposal, None)``, ``(None, why it falls to watch)``, or ``(None,
    None)`` when the map says watch."""
    from core.integrations import bindings
    from core.response.containment import _offered, agent_identities
    from core.response.proposal_targets import REASON_SENTENCES, check_target

    kind, target = reader_of(key)
    if key in noisy:
        return None, (
            f"{key} is a noisy reader of this decoy: every lead from it was disproven"
        )
    step = steps[where][kind]
    # A repeat read steps up from a step already filed on the case: the next one
    # above the highest, never above stop. With none filed, the map decides.
    highest, mark, left = _highest(case_id, target) if joined else ("watch", None, None)
    if highest == "stop":
        return None, f"{key} is already at stop on this case"
    if mark is not None:
        # A host's mark never steps to stop (isolate_host refuses an address).
        if mark["status"] == "executed":
            return None, f"{key} is already marked until {mark['until']}"
        return (
            None,
            f"mark_ip on {target} is already asked ({mark['status']}) and not yet carried out",
        )
    if highest != "watch":
        step = "stop"  # only slow is below it
    if step == "watch":
        return None, None
    if why := _held(kind, target):
        return None, f"held by a person's reversal: {why}"
    act = {"slow": SLOW_ACT, "mark": MARK_ACT}.get(step) or STOP_ACTS[kind]
    if act == MARK_ACT and left is not None:
        if left["status"] == "executed" and not left["undone"]:
            return (
                None,
                f"mark_ip on {target} ended at {left['until']} and is not yet lifted",
            )
        was = "undone" if left["undone"] else left["status"]
        return (
            None,
            f"mark_ip on {target} was {was} on this case: a person asks it again",
        )
    target, code = check_target(act, target)
    if code:
        return None, f"{key} is no {act} target: {REASON_SENTENCES[code]}"
    if kind == "agent":
        found, why = agent_identities(target)
        if not found:
            return None, f"{key} has no literal identity: {why}"
    # A carrier connected and taking this key, as containment.resolve reads it.
    takes = [
        e
        for e in _offered(act, registry)
        if e["lookup"] or not bindings.refusal(e, target)
    ]
    if not takes:
        return None, f"no connected integration carries {act} on {target}"
    proposal = {
        "action_type": act,
        "target": target,
        "reason": (
            f"Decoy step: {step} on {key}, whose read landed {where.replace('_', ' ')}"
            + (" and repeats an earlier read on this case" if joined else "")
        ),
    }
    if act == SLOW_ACT:
        from core.time import utcnow

        at = utcnow() + timedelta(hours=SLOW_HOURS)
        proposal["until"] = at.strftime("%Y-%m-%dT%H:%M:%SZ")
    return proposal, None


def propose(
    case_id: str,
    run_id: Optional[str],
    finding: Dict[str, Any],
    entry: Dict[str, Any],
    keys: Sequence[str],
    joined: bool,
) -> None:
    """Propose each reader's step on the case under the decoy hunt's run, and
    say on the case why any fell to watch. Call from a worker thread of the
    event loop the MCP client lives on (``anyio.to_thread``): the filing reads
    vendors and releases under the ceiling there. Vigil's own work: it reads
    and writes the restricted case as the built-in reader."""
    from anyio import from_thread

    from core.auth.permissions import builtin_reader
    from core.response.containment import live_registry
    from core.workflows import run_bridge_router as bridge
    from core.workflows.insider_lead import leads

    with builtin_reader():
        run_id = run_id or hunt_run(case_id)
        if not run_id:
            logger.warning("no decoy hunt run on %s: no step proposed", case_id)
            return
        steps = leads("decoy")["steps"]
        where = place(finding, entry.get("decoy"))
        noisy = _noisy(case_id, entry, joined)
        registry = from_thread.run(live_registry)
        proposals: List[Dict[str, Any]] = []
        for key in keys:
            proposal, why = choose(case_id, key, where, steps, joined, noisy, registry)
            logger.info(
                "Decoy step on %s for %s (%s, joined=%s): %s",
                case_id,
                key,
                where,
                joined,
                proposal["action_type"] if proposal else f"watch: {why or 'the map'}",
            )
            if proposal:
                proposals.append(proposal)
            elif why:
                bridge._add_activity(
                    case_id,
                    ACTIVITY,
                    f"Decoy step: watch on {key}: {why}",
                    {"key": key, "place": where, "step": "watch", "why": why},
                )
        if proposals:
            bridge._propose_actions(
                case_id,
                run_id,
                proposals,
                None,
                registry,
                run_claims=hunt_claims(run_id),
                standing={"proposed_by": "rule"},
            )
