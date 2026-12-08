"""Operator agents are plugin manifests stored on custom_agents (#4023).

The agent service owns the manifest's grammar: Python reads the few fields it
routes on (id, description, system, needs, skills) and leaves every structural
refusal to agent-serve's ``POST /plugins/check``.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

import yaml

logger = logging.getLogger(__name__)

CHECK_ROUTE = "/plugins/check"
CHECK_TIMEOUT_S = 10


class ManifestRefused(Exception):
    """The manifest cannot be stored; ``str(exc)`` is the reason."""


class CheckUnavailable(Exception):
    """agent-serve could not be asked."""


class SkillHeld(ManifestRefused):
    """A skill the manifest names is held for its security scan or approval."""


_HELD_BECAUSE = {
    "pending": "is waiting for its security scan",
    "failed": "could not be security scanned",
    "flagged": "was flagged by its security scan and is not approved",
    "refused": "contains a symlink and is never run",
}


# Lenient: a stored manifest has passed the check, and an unreadable one reads as
# empty rather than taking the Agents list down with it.
def read_manifest(text: Optional[str]) -> Dict[str, Any]:
    if not text:
        return {}
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return {}
    return doc if isinstance(doc, dict) else {}


def _strings(value: Any) -> List[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


def manifest_needs(doc: Mapping[str, Any]) -> List[str]:
    return _strings(doc.get("needs"))


class _BlockDumper(yaml.SafeDumper):
    """Multi-line strings as | blocks, so a rendered prompt stays readable."""


_BlockDumper.add_representer(
    str,
    lambda dumper, value: dumper.represent_scalar(
        "tag:yaml.org,2002:str", value, style="|" if "\n" in value else None
    ),
)


# The manifest a run loads: system rendered (core.agents.prompts.render_system),
# the rest as stored. Parsed and dumped rather than substituted in the text, since
# the $memory and $skills blocks are multi-line. Text with nothing to fill is
# returned as stored, comments and all.
def rendered_manifest(text: str) -> str:
    from core.agents.prompts import render_system

    doc = read_manifest(text)
    system = doc.get("system")
    if not isinstance(system, str):
        return text
    rendered = render_system(system, manifest_needs(doc))
    if rendered == system:
        return text
    return yaml.dump(
        {**doc, "system": rendered},
        Dumper=_BlockDumper,
        sort_keys=False,
        allow_unicode=True,
        width=1000,
    )


# The skills a manifest names, from the same roots the console and the Python
# agents read. ``strict`` is the save and the check: a named skill that is missing
# or held refuses the manifest, saying why. At run start it is dropped instead, and
# the run names it among its gaps as a blind spot.
def manifest_skills(
    doc: Mapping[str, Any], lean: bool = False, strict: bool = False
) -> List[Dict[str, str]]:
    names = list(dict.fromkeys(_strings(doc.get("skills"))))
    if not names:
        return []
    from core.skills.skill_hold import scan_states
    from core.skills.skill_library import is_bundled, load_skills, skill_roots

    loaded = {skill.name: skill for skill in load_skills(skill_roots())}
    named = [loaded[name] for name in names if name in loaded]
    states = scan_states(named)
    found = []
    for name in names:
        if name not in loaded:
            if strict:
                raise ManifestRefused(
                    f"skill {name} is not one of Vigil's skills or an uploaded one"
                )
            continue
        state = states[name]
        if not state.allowed:
            if strict:
                because = _HELD_BECAUSE.get(state.state, "is held")
                raise SkillHeld(f"skill {name} {because}")
            continue
        found.append(loaded[name])
    return [_carried(skill, lean and not is_bundled(skill)) for skill in found]


def body_digest(body: str) -> str:
    """Matches contentHash in the agent service, so both sides name a body alike."""
    return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()


# What a run is handed of a skill. A lean one is an operator's: its body is read
# back when load_skill asks, so the run neither carries nor journals the text.
def _carried(skill: Any, lean: bool, body: Optional[str] = None) -> Dict[str, str]:
    from core.skills.skill_library import skill_body

    text = skill_body(skill) if body is None else body
    carried = {"name": skill.name, "description": skill.description}
    if lean:
        return {**carried, "digest": body_digest(text)}
    return {**carried, "body": text}


# The parser a run loads with, so a manifest stored here is one a run accepts.
def check_manifest(text: str, skills: List[Dict[str, str]]) -> Tuple[str, List[str]]:
    """The manifest's id and agent-serve's lines comparing its guards with
    investigate's, or ManifestRefused with agent-serve's reason."""
    import httpx

    from core.agents.projections import _headers, agent_route

    try:
        response = httpx.post(
            agent_route(CHECK_ROUTE),
            json={"manifest": text, "skills": skills},
            headers=_headers(),
            timeout=CHECK_TIMEOUT_S,
        )
    except Exception as exc:  # noqa: BLE001
        raise CheckUnavailable(str(exc)) from exc
    if response.status_code == 422:
        try:
            reason = response.json().get("detail")
        except ValueError:
            reason = None
        raise ManifestRefused(reason or "the agent service refused the manifest")
    if response.status_code != 200:
        raise CheckUnavailable(f"the agent service answered {response.status_code}")
    body = response.json()
    return str(body.get("id") or ""), _strings(body.get("guard_notes"))


@dataclass
class ManifestCheck:
    """What a person reads before a save: refusals block it, notes do not."""

    id: str = ""
    refusals: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.refusals


# The one check every path runs (console, API, MCP), worded for a person: the
# parser a run loads with, needs this install can't bind, and as notes what is not
# connected here, what the saver's permissions would stop on, and how its guards
# compare with investigate's. CheckUnavailable when agent-serve can't be asked.
def check_operator_manifest(
    text: str, registry: Any = None, user_id: Optional[str] = None
) -> ManifestCheck:
    from core.workflows.playbook_resolver import (
        NEED_ALIASES,
        _tool_catalogue,
        candidates_for,
        unknown_needs,
    )

    doc = read_manifest(text)
    try:
        checked, guard_notes = check_manifest(text, manifest_skills(doc, strict=True))
    except ManifestRefused as exc:
        return ManifestCheck(refusals=[_sentence(str(exc))])
    needs = manifest_needs(doc)
    catalogue = _tool_catalogue(registry)
    missing = unknown_needs(needs, catalogue=catalogue)
    refusals = [
        f"It needs {need}, which isn't a capability Vigil knows or a tool on this install."
        for need in missing
    ]
    notes: List[str] = []
    optional = set(_strings(doc.get("optional")))
    lacking: Dict[str, bool] = {}
    for need in needs:
        if need in missing:
            continue
        tools = [
            name
            for _, name in candidates_for(NEED_ALIASES.get(need, need))
            if name in catalogue
        ]
        if not tools:
            notes.append(
                f"Nothing connected here provides {need}, so the agent will "
                + (
                    "go without it."
                    if need in optional
                    else "work without it and name it as a blind spot."
                )
            )
        for tool in tools if user_id is not None else []:
            permission = _tool_permission(tool)
            if permission is None:
                continue
            if permission not in lacking:
                lacking[permission] = _lacks(str(user_id), permission)
            if lacking[permission]:
                notes.append(
                    f"{tool} needs the {permission} permission, which you don't "
                    "have, so it will stop and wait at that tool when you start it."
                )
    return ManifestCheck(id=checked, refusals=refusals, notes=notes + guard_notes)


def _sentence(reason: str) -> str:
    reason = reason.strip()
    if not reason:
        return reason
    reason = reason[0].upper() + reason[1:]
    return reason if reason.endswith((".", "!", "?")) else reason + "."


def _tool_permission(tool: str) -> Optional[str]:
    from core.agents.tool_registry import required_permission

    try:
        return required_permission(tool)
    except (
        Exception
    ):  # noqa: BLE001 - a tool whose permission can't be read gets no note
        logger.exception("permission of %s not read", tool)
        return None


def _lacks(user_id: str, permission: str) -> bool:
    from core.auth.permissions import missing_permission

    return missing_permission(user_id, permission) is not None


# The check a drafted manifest passes before it is shown: refusals only, all of
# them, so the drafting model sees each at once. Returns its id.
def vet_manifest(text: str, registry: Any = None) -> str:
    check = check_operator_manifest(text, registry)
    if check.refusals:
        raise ManifestRefused(" ".join(check.refusals))
    return check.id


# The skills an operator added that the content scan allows, for every run to
# be offered beside its plugin's own. Bundled skills stay out: a plugin names the
# ones it uses. One with no body, or gone since it was listed, has nothing to
# offer and is left out rather than failing the run.
def added_skills() -> List[Dict[str, str]]:
    from core.skills.skill_hold import agent_skills
    from core.skills.skill_library import is_bundled, skill_body

    added = []
    for skill in agent_skills():
        if is_bundled(skill) or not skill.description.strip():
            continue
        try:
            body = skill_body(skill)
        except OSError:
            continue
        if body.strip():
            added.append(_carried(skill, True, body))
    return added


# Run kinds with no run-wide skill index or loader to offer them through: a
# playbook's phases run under their own agents' prompts and grants. It is not
# sent them.
NO_ADDED_SKILLS = frozenset({"compose"})


# The start request's field for those skills, for every run but a custom agent's.
def added_request(run_kind: str) -> Dict[str, Any]:
    if run_kind in NO_ADDED_SKILLS:
        return {}
    added = added_skills()
    return {"added_skills": added} if added else {}


# The start request's operator fields. A definition that carries a manifest gets
# that manifest and only the skills it names; any other gets the skills an
# operator added. The prompt and skills are resolved now, so the run journals the
# text it used and each skill's digest; the stored manifest keeps its placeholders.
def operator_request(metadata: Mapping[str, Any], run_kind: str) -> Dict[str, Any]:
    text = metadata.get("operator_manifest")
    if not text:
        return added_request(run_kind)
    return {
        "manifest": rendered_manifest(text),
        "manifest_skills": manifest_skills(read_manifest(text), lean=True),
    }
