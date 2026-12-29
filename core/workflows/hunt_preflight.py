"""Workflow preflight: what a run of this workflow is before it starts.

Who runs it, on which model, what it may do on its own, where it stops and where
it pauses, for every kind. The console asks before a run starts, so an operator
learns a hunt will run without a SIEM, and at what rate, while it still costs
nothing. This describes *executing* a workflow, not the definition, so it is
console wiring served at ``GET /api/workflows/{workflow_id}/preflight`` and kept
off the frozen catalog read. Every shape is read from the engine's own constants
(``playbook_resolver``, a compose definition's phases), never restated.
"""

import logging
from typing import Any, Dict, List, Optional, Tuple

from core.response.ceiling import asks_first, gated_tools
from core.workflows.playbook_resolver import (
    CAPABILITY_NAMES,
    HUNT_CAPABILITIES,
    HUNT_ONLY_CAPABILITIES,
    OPTIONAL_CAPABILITIES,
    UnknownPlaybook,
    hunt_setting_warning,
    lead_needs,
    phases_needs,
    wall_setting_warning,
)
from core.workflows.workflows_service import (
    ADJUDICATE_RUN_KIND,
    COMPOSE_RUN_KIND,
    HUNT_RUN_KIND,
    INVESTIGATE_RUN_KIND,
    ROOT_CAUSE_RUN_KIND,
    WorkflowDefinition,
    WorkflowsService,
    is_hunt_like,
)

logger = logging.getLogger(__name__)


# Read from the resolver, not restated, so it cannot drift from what runs are
# built on: the deployment's hunt defaults, or the shipped ones.
def hunt_defaults() -> Tuple[int, float, int]:
    from core.workflows.playbook_resolver import hunt_limits

    return hunt_limits()


# Best effort: a registry that cannot be read reports nothing missing rather
# than blocking the modal.
def capabilities(
    registry: Any, needs: Optional[Tuple[str, ...]] = None
) -> Dict[str, Any]:
    from core.workflows.playbook_resolver import HUNT_CAPABILITIES, capability_report

    try:
        return capability_report(registry, needs or HUNT_CAPABILITIES)
    except Exception as exc:  # noqa: BLE001
        logger.debug("could not read bound capabilities: %s", exc)
        return {"bound": [], "unbound": [], "absent": []}


# What the run will be charged at, and how confidently: the model named for the
# run (``choice``, already checked), else the one the investigation assignment
# resolves to. An unpriced model is refused a few calls in, correctly but after
# the spend, so it is said here. With none, the model is None and the source
# "none": no run starts, so there is nothing to price.
def pricing(choice: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    from core.llm import target
    from core.llm.cost.pricing_router import priced_as
    from core.llm.providers.registry import get_registry

    resolved = (
        (choice["provider_type"], choice["model"])
        if choice
        else target.resolve_component("investigation")
    )
    if resolved is None:
        return {"model": None, "source": "none"}
    provider_type, resolved_model = resolved
    try:
        provider, model = priced_as(provider_type, resolved_model)
        source = get_registry().get_pricing_source(model, provider)
    except Exception as exc:  # noqa: BLE001
        logger.debug("could not read the rate for %s: %s", resolved_model, exc)
        return {"model": resolved_model, "source": "unknown"}
    return {"model": resolved_model, "source": source}


# What the lead of each engine holds besides its needs, as each plugin.yaml's roles
# grant it. Root cause's telemetry_search is a need, bound to a deployment tool; its
# lead holds no tools of its own.
LEAD_TOOLS = {
    HUNT_RUN_KIND: ("expand",),
    ADJUDICATE_RUN_KIND: ("expand",),
    ROOT_CAUSE_RUN_KIND: ("telemetry_search",),
}
# The skills each hunt-like plugin.yaml declares, offered through its skill tool.
HUNT_SKILLS = (
    "hunt-method",
    "recording-evidence",
    "findings-and-telemetry",
    "network-shape",
    "threat-intel",
    "ai-agent-activity",
    "insider-threat",
)
PLUGIN_SKILLS = {HUNT_RUN_KIND: HUNT_SKILLS, ADJUDICATE_RUN_KIND: HUNT_SKILLS}
LEAD_NAMES = {HUNT_RUN_KIND: "Hunt lead", ADJUDICATE_RUN_KIND: "Adjudication lead"}
# A single agent is a role, not one of the Agents tab's built-ins.
SINGLE_LEAD = "Lead analyst"
HANDOFF_IR = {
    "name": "HANDOFF_IR",
    "label": "Start incident response on a proven explanation",
    "changes": "on_its_own",
}


def _helper(phase: Dict[str, Any], tools: List[str]) -> Dict[str, Any]:
    agent = phase.get("agent") or phase.get("agent_id") or ""
    return {
        "agent": agent,
        "name": phase.get("name") or agent,
        "tools": tools,
        "approval_required": bool(phase.get("approval_required")),
    }


# The needs a hunt-like kind's plugin declares. Adjudicate's does not take the
# optional needs (intel and detection coverage), so its preflight neither lists
# nor reports them.
def _hunt_needs(kind: str) -> Tuple[str, ...]:
    if kind == HUNT_RUN_KIND:
        return HUNT_CAPABILITIES + HUNT_ONLY_CAPABILITIES
    return tuple(c for c in HUNT_CAPABILITIES if c not in OPTIONAL_CAPABILITIES)


def _roles(definition: WorkflowDefinition) -> Tuple[Dict[str, Any], Optional[str]]:
    """``{lead, helpers, reviewer}`` for this kind, and a note when it is empty."""
    kind = definition.run_kind
    # A hunt is one agent and a critic: the plugin's, not the definition's.
    if is_hunt_like(kind):
        tools = list(_hunt_needs(kind)) + list(LEAD_TOOLS[kind])
        lead = {"name": LEAD_NAMES[kind], "tools": tools}
        return {
            "lead": lead,
            "helpers": [],
            "reviewer": {"name": "Critic", "tools": []},
        }, None
    if kind == ROOT_CAUSE_RUN_KIND:
        lead = {"name": SINGLE_LEAD, "tools": list(LEAD_TOOLS[kind])}
        return {"lead": lead, "helpers": [], "reviewer": None}, None
    if kind != COMPOSE_RUN_KIND:
        lead = {"name": SINGLE_LEAD, "tools": lead_needs(definition)}
        return {"lead": lead, "helpers": [], "reviewer": None}, None

    from core.workflows.playbook_resolver import _phases_of

    empty = {"lead": None, "helpers": [], "reviewer": None}
    try:
        phases = _phases_of(definition)
    except UnknownPlaybook as exc:
        return empty, f"Its phases cannot run as written: {exc}"
    if not phases:
        return empty, "This workflow declares no phases."
    return {**empty, "helpers": [_helper(p, p["tools"]) for p in phases]}, None


def _model() -> Tuple[Optional[str], Optional[str]]:
    """The ``investigation`` assignment every workflow run uses, and where it came from.

    The source is claimed only from the registry's own assignments: a model that
    resolves without one came from a default we did not check.
    """
    from core.agents.manager import _read_assignments
    from core.llm import target
    from core.llm.providers.registry import model_display_name

    resolved = target.resolve_component("investigation")
    if resolved is None:
        return None, None
    source = "assignment" if "investigation" in _read_assignments() else "default"
    return model_display_name(resolved[1]), source


def _skills(roles: Dict[str, Any], kind: str) -> Tuple[List[str], Optional[str]]:
    from core.skills.skill_library import READ_SKILL_TOOL, load_skills, skill_roots

    if kind in PLUGIN_SKILLS:
        return list(PLUGIN_SKILLS[kind]), None
    helpers = roles["helpers"]
    if any(READ_SKILL_TOOL in h["tools"] for h in helpers):
        library = [skill.name for skill in load_skills(skill_roots())]
        return library, None if library else "No skills are installed."
    if roles["lead"] is None:
        return [], "No phase can read a skill."
    return [], "The lead has no skill tool."


def _permissions(
    roles: Dict[str, Any], kind: str, report: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """One row per capability or tool the roles hold. ``asks_you`` only where a
    person approves first; read-only and unattended both act on their own."""
    names: List[str] = []
    for tools in [(roles["lead"] or {}).get("tools", [])] + [
        h["tools"] for h in roles["helpers"]
    ]:
        names += [t for t in tools if t not in names]
    # A capability is bound to a tool at run time; it is not a tool name.
    asking = asks_first(n for n in names if n not in CAPABILITY_NAMES)
    rows = []
    for name in names:
        row: Dict[str, Any] = {
            "name": name,
            "changes": "asks_you" if name in asking else "on_its_own",
        }
        if name in report["unbound"]:
            row["bound"] = False
            # Enabled, but its tool was not there: not the same as nothing connected.
            source = report.get("sources", {}).get(name)
            if source:
                row["source"] = source
        elif name in report.get("absent", []):
            # Not connected, and the run counts nothing against it.
            row["bound"] = False
            row["optional"] = True
        elif name in report["bound"]:
            row["bound"] = True
        rows.append(row)
    if kind == HUNT_RUN_KIND:
        rows.append(dict(HANDOFF_IR))
    return rows


def _budgets(definition: WorkflowDefinition) -> Dict[str, Any]:
    from core.workflows import playbook_resolver as resolver

    kind = definition.run_kind
    if is_hunt_like(kind):
        max_iterations, max_cost_usd, max_wall_ms = hunt_defaults()
        return {
            "max_iterations": max_iterations,
            "max_cost_usd": max_cost_usd,
            "max_wall_ms": max_wall_ms,
        }
    if kind == ROOT_CAUSE_RUN_KIND:
        return {
            "max_turns": resolver.ROOT_CAUSE_MAX_TURNS,
            "max_cost_usd": resolver.HUNT_BUDGETS["max_cost_usd"],
            "max_wall_ms": resolver.HUNT_BUDGETS["max_wall_ms"],
        }
    if kind == INVESTIGATE_RUN_KIND:
        return resolver._with_deployment_wall(dict(resolver.INVESTIGATE_BUDGETS))
    # Only the count of phases sizes a budget, so a compose whose phases do not
    # resolve is still told its ceiling.
    return resolver._budgets(definition.phases, resolver.compose_runtime(definition.id))


def _compose_pause_note(definition: WorkflowDefinition) -> str:
    """What a compose run stops for, said before it starts.

    A phase marked approval_required stops the whole step. A direct-action
    tool stops on the call, whether or not the phase is marked, because the
    grant itself is what parks it.
    """
    names = [str(tool) for needs in phases_needs(definition.phases) for tool in needs]
    if gated_tools(n for n in names if n not in CAPABILITY_NAMES):
        return "Direct-action calls pause for approval before they run."
    return "It pauses only at phases marked approval_required."


def _checkpoints(
    definition: WorkflowDefinition,
) -> Tuple[Dict[str, str], Optional[str]]:
    from core.workflows.playbook_resolver import (
        CHECKPOINT_CLASSES,
        DEFAULT_CHECKPOINTS,
        UnknownPlaybook,
    )
    from core.workflows.playbook_resolver import _checkpoints as declared_by

    kind = definition.run_kind
    if not is_hunt_like(kind):
        if kind == COMPOSE_RUN_KIND:
            return {}, _compose_pause_note(definition)
        return {}, "This workflow never pauses to ask."
    note = None
    try:
        declared = declared_by(definition)
    except UnknownPlaybook as exc:
        declared, note = {}, f"Its declared policies are ignored: {exc}"
    merged = dict(DEFAULT_CHECKPOINTS)
    # An unknown class is dropped by the engine, so it is not shown.
    merged.update({c: p for c, p in declared.items() if c in CHECKPOINT_CLASSES})
    return merged, note


def preflight(
    service: WorkflowsService,
    registry: Any,
    workflow_id: str,
    choice: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, Any]]:
    """What a run of this workflow is before it starts, ``None`` for no such id.
    ``choice`` is a checked model named for the run; pricing then prices it.

    Every kind answers ``roles``, ``model``, ``model_source``, ``skills``,
    ``permissions``, ``budgets`` and ``checkpoints``; an empty one carries its
    ``*_note``. A hunt-like kind also answers ``capabilities`` and ``pricing``,
    which the Run modal gates on; an investigation answers ``capabilities`` alone.
    """
    definition = service.get_workflow(workflow_id)
    if definition is None:
        return None
    hunt_like = is_hunt_like(definition.run_kind)
    investigate = definition.run_kind == INVESTIGATE_RUN_KIND
    if hunt_like:
        report = capabilities(registry, _hunt_needs(definition.run_kind))
    elif investigate:
        needs = tuple(lead_needs(definition))
        report = (
            capabilities(registry, needs)
            if needs
            else {"bound": [], "unbound": [], "absent": []}
        )
    else:
        report = {"bound": [], "unbound": [], "absent": []}
    roles, roles_note = _roles(definition)
    model, model_source = _model()
    skills, skills_note = _skills(roles, definition.run_kind)
    permissions = _permissions(roles, definition.run_kind, report)
    checkpoints, checkpoints_note = _checkpoints(definition)
    # A hunt runs on the HUNT_DEFAULT_* settings, not the workflow wall.
    wall_note = hunt_setting_warning() if hunt_like else wall_setting_warning()
    # The most parts a wide hunt may run at once, before its start (#7609): the
    # site's max_concurrent_agents - 1, read as start_part reads it.
    site_parts = None
    if definition.run_kind == "wide_hunt":
        from core.storage.connection import get_db_session
        from core.workflows.wide_hunt import parts_at_once

        with get_db_session() as session:
            site_parts = parts_at_once(session, None)
    return {
        **({"parts_at_once": site_parts} if site_parts else {}),
        **({"capabilities": report} if hunt_like or investigate else {}),
        **({"pricing": pricing(choice)} if hunt_like else {}),
        "roles": roles,
        "roles_note": roles_note,
        "model": model,
        "model_source": model_source,
        "skills": skills,
        "skills_note": skills_note,
        "permissions": permissions,
        "permissions_note": None if permissions else "It holds no tools.",
        "budgets": _budgets(definition),
        "checkpoints": checkpoints,
        "checkpoints_note": checkpoints_note,
        # Set only when a setting the budgets above read is out of range
        # (WORKFLOW_DEFAULT_WALL_SECONDS, or a HUNT_DEFAULT_* for a hunt). The
        # budgets already use the shipped value.
        **({"wall_note": wall_note} if wall_note else {}),
    }
