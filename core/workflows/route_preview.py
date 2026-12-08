"""What a custom agent's route would have taken over the last N days (#5774).

Read-only: the candidate rules are tried as if the route were on against the
findings that arrived in the window, beside the other routes in their order.
Each matching finding says where it actually went. Nothing is stored.
"""

import logging
from collections import defaultdict
from datetime import timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select

from core.agents.enablement import disabled_agent_ids
from core.storage.connection import get_db_manager
from core.time import utcnow
from core.workflows import agent_routes
from core.workflows.routing import is_critical_or_containment

logger = logging.getLogger(__name__)

DEFAULT_DAYS, MAX_DAYS = 7, 90
SHOWN = 200  # finding rows returned; the counts cover every match
NO_REVIEW = "joined an open case with no review"


class PreviewRefused(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _candidates(
    session, rules: Dict[str, Any], since, techniques: bool
) -> List[Dict[str, Any]]:
    """Findings since ``since`` as the matcher reads them, with their predicted
    techniques when some route reads them. Sources and severities narrow the
    query; ``_rules_match`` decides."""
    if not any(rules[f] for f in agent_routes.RULE_FIELDS):
        return []  # a route that sets no field takes nothing
    from core.storage.models import Finding, FindingMitrePrediction

    q = select(
        Finding.finding_id,
        Finding.title,
        Finding.severity,
        Finding.data_source,
        Finding.created_at,
        Finding.ai_enrichment["recommended_action"].astext,
    ).where(Finding.created_at >= since)
    if rules["sources"]:
        q = q.where(func.lower(func.trim(Finding.data_source)).in_(rules["sources"]))
    if rules["severities"]:
        q = q.where(func.lower(func.trim(Finding.severity)).in_(rules["severities"]))
    rows = {
        r[0]: {
            "finding_id": r[0],
            "title": r[1],
            "severity": r[2],
            "data_source": r[3],
            "created_at": r[4],
            "recommended_action": r[5],
            "mitre_predictions": {},
        }
        for r in session.execute(q.order_by(Finding.created_at.desc()))
    }
    if rows and techniques:
        for fid, tid, conf in session.execute(
            select(
                FindingMitrePrediction.finding_id,
                FindingMitrePrediction.technique_id,
                FindingMitrePrediction.confidence,
            ).where(FindingMitrePrediction.finding_id.in_(list(rows)))
        ):
            rows[fid]["mitre_predictions"][tid] = conf
    return list(rows.values())


def _destinations(session, finding_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    """Where each finding went: its case, and the run or queued review on it."""
    from core.storage.models import IntakeTrigger, Investigation, case_findings

    if not finding_ids:
        return {}
    cases_of: Dict[str, List[str]] = defaultdict(list)
    for fid, case_id in session.execute(
        select(case_findings.c.finding_id, case_findings.c.case_id)
        .where(case_findings.c.finding_id.in_(finding_ids))
        .order_by(case_findings.c.added_at)
    ):
        cases_of[fid].append(case_id)
    cases = {c for ids in cases_of.values() for c in ids}
    runs: Dict[tuple, Dict[str, Any]] = {}
    if cases:
        for inv_id, case_id, workflow_id, trigger_ids in session.execute(
            select(
                Investigation.investigation_id,
                Investigation.case_id,
                Investigation.workflow_id,
                Investigation.trigger_ids,
            )
            .where(Investigation.case_id.in_(cases))
            .order_by(Investigation.created_at)
        ):
            for fid in trigger_ids or []:
                runs.setdefault(
                    (case_id, fid),
                    {"workflow_id": workflow_id, "investigation_id": inv_id},
                )
        for trig_id, state, payload in session.execute(
            select(IntakeTrigger.id, IntakeTrigger.state, IntakeTrigger.payload)
            .where(
                IntakeTrigger.kind == "case_review",
                IntakeTrigger.payload["case_id"].astext.in_(cases),
            )
            .order_by(IntakeTrigger.id)
        ):
            for fid in (payload or {}).get("finding_ids") or []:
                runs.setdefault(
                    (payload.get("case_id"), fid),
                    {
                        "workflow_id": payload.get("workflow_id"),
                        "review_id": trig_id,
                        "review_state": state,
                    },
                )
    # A finding in no case: its latest intake row says whether it is still waiting.
    caseless = [f for f in finding_ids if f not in cases_of]
    intake: Dict[str, str] = {}
    if caseless:
        for fid, state in session.execute(
            select(IntakeTrigger.finding_id, IntakeTrigger.state)
            .where(IntakeTrigger.finding_id.in_(caseless))
            .order_by(IntakeTrigger.id)
        ):
            intake[fid] = state
    out = {}
    for fid in finding_ids:
        ids = cases_of.get(fid)
        if not ids:
            out[fid] = {
                "went": "nowhere",
                "case_id": None,
                "workflow_id": None,
                "intake_state": intake.get(fid),
            }
            continue
        case_id, run = next(
            ((c, runs[(c, fid)]) for c in ids if (c, fid) in runs), (ids[0], None)
        )
        if run is None:
            out[fid] = {"went": NO_REVIEW, "case_id": case_id, "workflow_id": None}
        else:
            kind = "investigation" if "investigation_id" in run else "case_review"
            out[fid] = {"went": kind, "case_id": case_id, **run}
    return out


def _check_notes(agent_id: str, registry: Any, user_id: Optional[str]) -> Dict:
    from core.agents.custom_agent_service import CustomAgentService
    from core.agents.operator_manifest import CheckUnavailable
    from core.storage.models import CustomAgent

    with get_db_manager().session_scope() as session:
        row = session.get(CustomAgent, agent_id)
        manifest = row.manifest if row else None
    if manifest is None:
        return {"check_notes": None, "check_unavailable": "agent is not stored"}
    try:
        check = CustomAgentService().check_manifest(manifest, registry, user_id)
    except CheckUnavailable as exc:
        logger.warning("could not check %s for a route preview: %s", agent_id, exc)
        return {
            "check_notes": None,
            "check_unavailable": "The agent service could not check the agent",
        }
    return {"check_notes": check.notes, "check_unavailable": None}


def preview_route(
    agent_id: str,
    rules: Optional[Dict[str, Any]] = None,
    days: int = DEFAULT_DAYS,
    registry: Any = None,
    user_id: Optional[str] = None,
) -> Dict[str, Any]:
    """What ``rules`` (or the saved route) would have taken over ``days``, tried
    as on at the route's saved place in the order, or last when it has none.

    A ``custom-`` agent not yet saved is previewed when ``rules`` are sent: last,
    able to run, ``as_if_saved`` true and no check notes. Sent rules (and their
    ``command``), saved agent or not, are first refused as a save would refuse
    them, a 422."""
    if not isinstance(days, int) or not 1 <= days <= MAX_DAYS:
        raise PreviewRefused(422, f"days is 1 to {MAX_DAYS}")
    from core.agents.manager import CUSTOM_AGENT_ID_PREFIX
    from core.storage.models import CustomAgent

    routes = agent_routes.read_routes()
    saved = agent_routes.route_of(routes, agent_id)
    with get_db_manager().session_scope() as session:
        # An unsaved custom agent with rules sent is tried as if saved (#5927).
        unsaved = (
            rules is not None
            and agent_id.startswith(CUSTOM_AGENT_ID_PREFIX)
            and session.get(CustomAgent, agent_id) is None
        )
        if not unsaved:
            agent_routes._stored_agent(session, agent_id)
        if rules is not None:
            # Refused as a save of it would be: the rules over the saved route
            # (none when unsaved) as an off route, and the command.
            base = {} if unsaved else (saved or {})
            checked = agent_routes.normalize(
                {**base, **rules, "agent_id": agent_id, "on": False}
            )
            refused = agent_routes.refusals(checked)
            # As a save: only a changed command is checked for a clash.
            clash = (
                agent_routes.command_clash(checked, routes, session)
                if checked["command"] != base.get("command")
                else None
            )
            if refused or clash:
                raise PreviewRefused(422, (refused + [clash])[0])
        if unsaved:
            saved = None  # a route left by a deleted agent of this id is not its
    if rules is None and saved is None:
        raise PreviewRefused(404, f"{agent_id} has no route and none was sent")
    candidate = agent_routes.normalize(
        {**(saved or {}), **(rules or {}), "agent_id": agent_id, "on": True}
    )
    order = [
        candidate if r["agent_id"] == agent_id else r
        for r in routes
        if not (unsaved and r["agent_id"] == agent_id)
    ]
    if saved is None:
        order.append(candidate)
    disabled = disabled_agent_ids()
    why_not: Dict[str, Optional[str]] = {}

    def blocked(aid: str) -> Optional[str]:
        if unsaved and aid == agent_id:
            return None  # an unsaved agent counts as able to run
        if aid not in why_not:
            why_not[aid] = agent_routes.cannot_run(aid, disabled)
        return why_not[aid]

    since = utcnow() - timedelta(days=days)
    with get_db_manager().session_scope() as session:
        found = [
            f
            for f in _candidates(
                session, candidate, since, any(r["techniques"] for r in order)
            )
            if agent_routes._rules_match(candidate, f)
        ]
        where = _destinations(session, [f["finding_id"] for f in found])

    critical = no_severity = taken = 0
    others: Dict[str, Dict[str, int]] = defaultdict(lambda: {"matches": 0, "wins": 0})
    rows = []
    for f in found:
        is_critical = is_critical_or_containment(f)
        critical += is_critical
        no_severity += not (f.get("severity") or "").strip()
        takes = candidate["take_critical"] or not is_critical
        taken += takes
        # First-match order, as match() runs it, with the candidate on.
        winner, also, skipped = None, [], []
        for route in order:
            mine = route["agent_id"] == agent_id
            if not route["on"] or (is_critical and not route["take_critical"]):
                continue
            if not mine and not agent_routes._rules_match(route, f):
                continue
            if not mine:
                also.append(route["agent_id"])
                others[route["agent_id"]]["matches"] += 1
            if winner is None:
                why = blocked(route["agent_id"])
                if why:
                    skipped.append(f"route for {route['agent_id']} skipped: {why}")
                else:
                    winner = route["agent_id"]
                    if not mine:
                        others[winner]["wins"] += 1
        rows.append(
            {
                "finding_id": f["finding_id"],
                "title": f["title"],
                "severity": f["severity"],
                "data_source": f["data_source"],
                "created_at": f["created_at"].isoformat() if f["created_at"] else None,
                "critical_or_containment": is_critical,
                "taken": takes,
                "winner": winner,
                "also_matching": also,
                "skipped": skipped,
                **where.get(f["finding_id"], {}),
            }
        )
    return {
        "agent_id": agent_id,
        "days": days,
        "since": since.isoformat(),
        "route": candidate,
        "saved": saved is not None,
        "as_if_saved": unsaved,
        "position": next(i for i, r in enumerate(order) if r is candidate),
        "matched": len(found),
        "taken": taken,
        "won": sum(1 for r in rows if r["winner"] == agent_id),
        "critical_or_containment": {
            "count": critical,
            "taken": critical if candidate["take_critical"] else 0,
            "take_critical": candidate["take_critical"],
        },
        "no_severity": no_severity,
        "other_routes": [{"agent_id": a, **c} for a, c in others.items()],
        "findings": rows[:SHOWN],
        "findings_shown": min(len(rows), SHOWN),
        **(
            {"check_notes": None, "check_unavailable": "agent is not saved"}
            if unsaved
            else _check_notes(agent_id, registry, user_id)
        ),
    }
