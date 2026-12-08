"""Alert routes for custom agents (#5773): one SystemConfig row, ``routing.agents``.

The row is an ordered list, at most one entry per agent; list order is the order
routes are tried, and the first on route whose agent can run takes the alert.
An alert no route takes goes through ``select_workflow`` as before. A match only
picks which agent works the alert: the run is held by the autonomy ceiling.

Each entry: ``{agent_id, on, sources, techniques, severities, title_words,
take_critical, command}``. Every field a route sets must match; within a field,
any value matches. A route that sets no field takes nothing.
"""

import logging
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import func, select

from core.agents.enablement import disabled_agent_ids
from core.storage.config_service import get_config_service
from core.storage.connection import get_db_manager
from core.storage.intake_queue import SEVERITY_BANDS
from core.threat_intel.mitre_lookup import iter_techniques, technique_entry
from core.workflows.routing import is_critical_or_containment
from core.workflows.workflows_service import AGENT_RUN_PREFIX

logger = logging.getLogger(__name__)

ROUTES_KEY = "routing.agents"
RULE_FIELDS = ("sources", "techniques", "severities", "title_words")
COMMAND_NAME = re.compile(r"^[a-z0-9-]{2,32}$")
# The console's built-in commands: mirrors the ids in COMMANDS in
# clients/web/src/shell/commandBarModel.ts. Change the two together.
RESERVED_COMMANDS = (
    "investigate",
    "hunt",
    "replay",
    "ask",
    "ticket",
    "build",
    "hold",
    "isolate",
)
# A finding with no severity never matches a severity rule, so "unknown" is no rule.
ROUTE_SEVERITIES = tuple(b for b in SEVERITY_BANDS if b != "unknown")


def _strings(values: Any) -> List[str]:
    """Trimmed, non-empty, de-duplicated strings in their given order."""
    out: List[str] = []
    for v in values if isinstance(values, list) else []:
        if isinstance(v, str) and v.strip() and v.strip() not in out:
            out.append(v.strip())
    return out


def normalize(entry: Dict[str, Any]) -> Dict[str, Any]:
    """One entry as stored: values trimmed and cased the way they are compared."""
    command = entry.get("command")
    return {
        "agent_id": str(entry.get("agent_id") or ""),
        "on": entry.get("on") is True,
        "sources": _strings([s.lower() for s in _strings(entry.get("sources"))]),
        "techniques": _strings([t.upper() for t in _strings(entry.get("techniques"))]),
        "severities": _strings([s.lower() for s in _strings(entry.get("severities"))]),
        "title_words": _strings(
            [w.lower() for w in _strings(entry.get("title_words"))]
        ),
        "take_critical": entry.get("take_critical") is True,
        "command": (
            command.strip() if isinstance(command, str) and command.strip() else None
        ),
    }


def read_routes(session=None, lock: bool = False) -> List[Dict[str, Any]]:
    """The routes in order. Without ``session`` a failed read is no routes, so
    alerts fall to the built-in rules; with it (a write) the read raises and,
    with ``lock``, holds the row until the caller commits."""
    if session is None:
        value = get_config_service().get_system_config(ROUTES_KEY)
    else:
        from core.storage.models import SystemConfig

        query = select(SystemConfig).where(SystemConfig.key == ROUTES_KEY)
        row = session.scalar(query.with_for_update() if lock else query)
        value = row.value if row else None
    routes = value.get("routes") if isinstance(value, dict) else None
    return (
        [normalize(r) for r in routes if isinstance(r, dict)]
        if isinstance(routes, list)
        else []
    )


def route_of(routes: Iterable[Dict[str, Any]], agent_id: str) -> Optional[Dict]:
    return next((r for r in routes if r["agent_id"] == agent_id), None)


def write_routes(
    routes: List[Dict[str, Any]],
    user_id: str,
    reason: str,
    via: Optional[str] = None,
    session=None,
    *,
    gated: bool = True,
) -> bool:
    """Store the whole ordered list, audited as ``user_id`` from ``via``.
    ``gated=False`` for a write that only narrows, so it lands in a restore's pause."""
    return get_config_service(user_id=user_id).set_system_config(
        key=ROUTES_KEY,
        value={"routes": [normalize(r) for r in routes]},
        description="Custom agents' alert routes, in the order they are tried",
        config_type="workflows",
        change_reason=reason,
        session=session,
        via=via,
        gated=gated,
    )


def remove_route(agent_id: str, user_id: str, via: Optional[str] = None) -> bool:
    """Drop an agent's route, as deleting the agent does. True when there was none."""
    with get_db_manager().session_scope() as session:
        routes = read_routes(session, lock=True)
        if route_of(routes, agent_id) is None:
            return True
        return write_routes(
            [r for r in routes if r["agent_id"] != agent_id],
            user_id,
            f"Route for {agent_id} removed with its agent",
            via,
            session,
            gated=False,
        )


# ---------------------------------------------------------------- validation


def _known_sources(sources: List[str]) -> set:
    """Those of ``sources`` some finding carries or an integration is configured for."""
    from core.storage.models import Finding

    known = {
        str(i.get("integration_id") or "").lower()
        for i in get_config_service().list_integrations()
    } & set(sources)
    rest = [s for s in sources if s not in known]
    if rest:
        with get_db_manager().session_scope() as session:
            known |= set(
                session.scalars(
                    select(func.lower(Finding.data_source))
                    .where(func.lower(Finding.data_source).in_(rest))
                    .distinct()
                )
            )
    return known


def refusals(route: Dict[str, Any]) -> List[str]:
    """Why ``route`` (normalized) cannot be saved; empty when it can."""
    out = []
    if route["on"] and not (route["sources"] or route["techniques"]):
        out.append("Set at least one source or technique before turning a route on.")
    known = _known_sources(route["sources"]) if route["sources"] else set()
    unknown = [s for s in route["sources"] if s not in known]
    if unknown:
        out.append(
            f"Unknown source {', '.join(unknown)}: no finding carries it and no "
            "integration is configured for it."
        )
    bad = [t for t in route["techniques"] if technique_entry(t) is None]
    if bad:
        out.append(f"Unknown technique {', '.join(bad)}.")
    bad = [s for s in route["severities"] if s not in ROUTE_SEVERITIES]
    if bad:
        out.append(
            f"Unknown severity {', '.join(bad)}: use {', '.join(ROUTE_SEVERITIES)}."
        )
    if route["command"] is not None and not COMMAND_NAME.match(route["command"]):
        out.append(
            "A command is 2 to 32 characters of lowercase letters, digits and '-'."
        )
    return out


def _stored_manifests(session, ids: List[str]) -> Dict[str, str]:
    """Each of ``ids`` that is a stored custom agent, with its manifest."""
    from core.storage.models import CustomAgent

    if not ids:
        return {}
    query = select(CustomAgent.id, CustomAgent.manifest).where(CustomAgent.id.in_(ids))
    return dict(session.execute(query).all())


def command_clash(
    route: Dict[str, Any], routes: List[Dict[str, Any]], session
) -> Optional[str]:
    """Why ``route``'s command (normalized) clashes with a built-in or another
    stored agent's command in ``routes``; None when it does not. A route left by
    an agent no longer stored holds no name."""
    command = route["command"]
    if command is None:
        return None
    if command in RESERVED_COMMANDS:
        return f"/{command} is a built-in command; choose another."
    others = [
        r["agent_id"]
        for r in routes
        if r["command"] == command and r["agent_id"] != route["agent_id"]
    ]
    held = [i for i in others if i in _stored_manifests(session, others)]
    if held:
        return f"/{command} is already {held[0]}'s command; choose another."
    return None


def list_commands() -> Dict[str, Any]:
    """The built-in command names, and ``{name, agent_id, agent_name}`` for each
    stored agent's command whether its route is on or off. A command stored
    before clashes were refused is served one way: a reserved name is left out,
    and of a duplicate the first route in stored order keeps it. An agent turned
    off is left out, so nothing offers a run execute would refuse."""
    from core.agents.manager import CUSTOM_AGENT_ID_PREFIX
    from core.agents.operator_manifest import read_manifest

    routes = [
        r
        for r in read_routes()
        if r["command"] is not None
        and r["command"] not in RESERVED_COMMANDS
        and COMMAND_NAME.match(r["command"])
    ]
    with get_db_manager().session_scope() as session:
        manifests = _stored_manifests(session, [r["agent_id"] for r in routes])
    disabled = disabled_agent_ids()
    taken, agents = set(), []
    for route in routes:
        agent_id, command = route["agent_id"], route["command"]
        if agent_id not in manifests or command in taken:
            continue
        taken.add(command)  # a disabled agent still holds its name
        if agent_id in disabled:
            continue
        name = str(read_manifest(manifests[agent_id]).get("name") or "").strip()
        agents.append(
            {
                "name": command,
                "agent_id": agent_id,
                "agent_name": name or agent_id.removeprefix(CUSTOM_AGENT_ID_PREFIX),
            }
        )
    return {"builtin": list(RESERVED_COMMANDS), "agents": agents}


# ------------------------------------------------------------------ matching


def _rules_match(route: Dict[str, Any], finding: Dict[str, Any]) -> bool:
    if not any(route[f] for f in RULE_FIELDS):
        return False
    if route["sources"] and (
        (finding.get("data_source") or "").strip().lower() not in route["sources"]
    ):
        return False
    if route["techniques"]:
        ids = {
            str(t.get("technique_id") or "").strip().upper()
            for t in iter_techniques(finding)
        }
        if not any(
            i == t or i.startswith(f"{t}.") for i in ids for t in route["techniques"]
        ):
            return False
    if route["severities"]:
        severity = (finding.get("severity") or "").strip().lower()
        if severity not in route["severities"]:
            return False
    if route["title_words"]:
        title = (finding.get("title") or "").lower()
        if not any(w in title for w in route["title_words"]):
            return False
    return True


def cannot_run(agent_id: str, disabled: Optional[set] = None) -> Optional[str]:
    """Why the agent cannot take a run (not stored, or turned off); None if it can."""
    from core.storage.models import CustomAgent

    with get_db_manager().session_scope() as session:
        if session.get(CustomAgent, agent_id) is None:
            return "agent is not stored"
    if agent_id in (disabled_agent_ids() if disabled is None else disabled):
        return "agent is off"
    return None


def match(finding: Dict[str, Any]) -> Tuple[Optional[str], List[str]]:
    """The workflow of the first on route that takes ``finding`` and whose agent
    can run, or None; plus a note for each matching route skipped on the way."""
    notes: List[str] = []
    critical = is_critical_or_containment(finding)
    disabled = None
    for route in read_routes():
        if not route["on"] or (critical and not route["take_critical"]):
            continue
        if not _rules_match(route, finding):
            continue
        if disabled is None:
            disabled = disabled_agent_ids()
        why = cannot_run(route["agent_id"], disabled)
        if why:
            notes.append(f"route for {route['agent_id']} skipped: {why}")
            continue
        return f"{AGENT_RUN_PREFIX}{route['agent_id']}", notes
    return None, notes


# ----------------------------------------------------------------- widening


def _narrower_value(field: str, value: str, olds: List[str]) -> bool:
    """``value`` takes no alert some value in ``olds`` would not."""
    if value in olds:
        return True
    if field == "techniques":  # a sub-technique of a listed technique
        return any(value.startswith(f"{o}.") for o in olds)
    if field == "title_words":  # a longer word containing a listed one
        return any(o in value for o in olds)
    return False


def _rules_narrower(old: Dict[str, Any], new: Dict[str, Any]) -> bool:
    """Every field ``old`` sets, ``new`` sets too, with values within ``old``'s."""
    for field in RULE_FIELDS:
        if not old[field]:
            continue
        if not new[field] or not all(
            _narrower_value(field, v, old[field]) for v in new[field]
        ):
            return False
    return True


def widens(old: Optional[Dict[str, Any]], new: Dict[str, Any]) -> bool:
    """Whether ``new`` may take an alert ``old`` would not. Turning a route on or
    turning ``take_critical`` on always does; anything not provably narrower does.
    ``old`` None is no route at all."""
    if not new["on"]:
        return False
    if old is None or not old["on"]:
        return True
    if new["take_critical"] and not old["take_critical"]:
        return True
    return not _rules_narrower(old, new)


def reorder_widens(old: List[Dict[str, Any]], new: List[Dict[str, Any]]) -> bool:
    """A move of any route that is on widens, up or down: the one it passes wins
    the alerts the two share."""
    before = {r["agent_id"]: i for i, r in enumerate(old)}
    return any(r["on"] and before.get(r["agent_id"]) != i for i, r in enumerate(new))


# -------------------------------------------------------------------- saving


class RouteRefused(Exception):
    """A route change refused: ``status`` as the API answers it, and the reason."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _stored_agent(session, agent_id: str) -> None:
    from core.agents.manager import CUSTOM_AGENT_ID_PREFIX
    from core.storage.models import CustomAgent

    if not agent_id.startswith(CUSTOM_AGENT_ID_PREFIX) or not session.get(
        CustomAgent, agent_id
    ):
        raise RouteRefused(
            404, f"No custom agent {agent_id}: only a saved custom agent has a route"
        )


def save_route(
    agent_id: str,
    change: Callable[[Optional[Dict[str, Any]]], Optional[Dict[str, Any]]],
    session,
    user_id: str,
    via: Optional[str],
    gate: Callable[[str, Optional[str]], None],
) -> Optional[Dict[str, Any]]:
    """Apply ``change`` to the agent's stored route (None: remove it) and store it,
    from ``via``. Every route save (API, MCP) comes here. Returns the route as stored.

    ``gate(permission, what)`` raises when the caller may not make the change:
    ``ai_autonomy.write`` for a widening, ``what`` naming it; ``ai_autonomy.stop``
    for narrowing or turning off a route that is on; ``automation.write`` otherwise.
    RouteRefused carries any other refusal."""
    from core.agents.custom_agent_service import _start_at_assist
    from core.response.ceiling import CeilingRefusal, CeilingWriteError, read_ceiling

    routes = read_routes(session, lock=True)
    old = route_of(routes, agent_id)
    new = change(old)
    if new is not None:
        _stored_agent(session, agent_id)  # a stale route can still be removed
        new = normalize({**new, "agent_id": agent_id})
        refused = refusals(new)
        # Only a changed command is checked, so a clash stored before this check
        # never blocks turning its route off.
        if new["command"] != (old or {}).get("command"):
            clash = command_clash(new, routes, session)
            if clash:
                refused.append(clash)
        if refused:
            raise RouteRefused(422, " ".join(refused))
    was_on, is_on = bool(old and old["on"]), bool(new and new["on"])
    wider = new is not None and widens(old, new)
    if wider:
        what = (
            "turn a route on"
            if not was_on
            else (
                "let a route take critical alerts"
                if new["take_critical"] and not old["take_critical"]
                else "widen a route"
            )
        )
        gate("ai_autonomy.write", what)
    elif was_on:
        gate("ai_autonomy.stop", None)
    else:
        gate("automation.write", None)
    if new == old:
        return new
    if is_on and not was_on:
        # Turning on starts the agent at assist, unless a person gave it a tier.
        try:
            if f"{AGENT_RUN_PREFIX}{agent_id}" not in read_ceiling().workflows:
                _start_at_assist(session, agent_id, user_id)
        except (CeilingRefusal, CeilingWriteError) as exc:
            raise RouteRefused(
                503, "Its assist tier could not be written; the route is unchanged"
            ) from exc
    if new is None:
        routes = [r for r in routes if r["agent_id"] != agent_id]
        reason = f"Route for {agent_id} removed"
    elif old is None:
        routes = [*routes, new]  # a new route is tried last
        reason = f"Route for {agent_id} saved {'on' if is_on else 'off'}"
    else:
        routes = [new if r["agent_id"] == agent_id else r for r in routes]
        reason = (
            f"Route for {agent_id} turned {'on' if is_on else 'off'}"
            if is_on != was_on
            else f"Route for {agent_id} changed"
        )
    # Turning off or narrowing only lowers autonomy: it lands in a restore's pause.
    lowers = was_on and not wider
    if not write_routes(routes, user_id, reason, via, session, gated=not lowers):
        raise RouteRefused(500, "Failed to save the route")
    return new
