"""Take an unused need out of an operator agent's manifest (#6226, epic #6220 D2-D6).

An operator agent (a manifest on ``custom_agents``) holds every tool bound to each
of its ``needs``. From the tool record (:mod:`core.supervisory.tool_record`) this
check counts, per agent and need, the judged runs that held a tool bound to the
need through that agent: its own ``agent-run-<id>`` runs and every compose phase
that names it. With at least ``run_judge.FLOOR`` such runs and no call of any of
those tools in them, it suggests taking the need out.

Only the runs under the investigation model in force count (#6956), by
:mod:`core.supervisory.run_model`; the coverage record gives each agent's runs
counted and left out.

Never suggested: a need any of whose tools acts (``_ACTING`` classes, Vigil's
writes), is an act carrier or an emulator, or is one of a run's own tools. A need
that was called, cited or not, is never suggested. Shipped workflows and
built-in agents get no card: only an operator's manifest can be edited.

The suggestion's values are the agent's version and needs, ``v3: a, b, c`` to
``v4: a, c``: an apply saves the version after the one it read, so a save made
in between is refused by name. Apply and undo both write through
``CustomAgentService.save_manifest``, the Agents screen's own check, version and
audit, with ``via`` ``supervisory``.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select

from core.storage.unit_of_work import unit_of_work
from core.supervisory.checks.run_judge import (
    _ACTING,
    _OWN_TOOLS,
    FLOOR,
    WINDOW_DAYS,
    _tool_classes,
    _vigil_writes,
)

PREFIX = "agent_need."
VIA = "supervisory"
# The Agents screen's save, and so the one-click write's.
SAVE_PERMISSION = "automation.write"
TABLE_ROWS = 8
_VERSIONED = re.compile(r"^v(\d+): ?(.*)$", re.DOTALL)


class NeedChangeRefused(Exception):
    """The manifest write was refused; ``status`` is the HTTP status that says why."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status


def key_of(agent_id: str, need: str) -> str:
    return f"{PREFIX}{agent_id}.{need}"


def parse_key(key: str) -> tuple[str, str]:
    """(agent id, need). An operator agent's id holds no dot."""
    agent_id, _, need = key.removeprefix(PREFIX).partition(".")
    return agent_id, need


def value_of(version: int, needs: list[str]) -> str:
    return f"v{version}: {', '.join(needs)}"


def parse_value(value: str) -> tuple[int, list[str]] | None:
    m = _VERSIONED.match(value.strip())
    if not m:
        return None
    return int(m.group(1)), [n for n in (s.strip() for s in m.group(2).split(",")) if n]


def check() -> list[dict[str, Any]]:
    """One proposal per operator agent's need held in FLOOR judged runs and never called."""
    from core.agents.custom_agent_service import CustomAgentService
    from core.supervisory import tool_record, worker
    from core.supervisory.run_model import in_force

    agents = CustomAgentService().list_manifests()
    model = in_force("investigation")
    record = tool_record.record(model=model)
    if model is None:
        # Under no model nothing counts: every run is left out.
        for w in record["workflows"]:
            w["left_out"], w["runs"] = w["runs"], 0
    phase_agents = _phase_agents(record["workflows"])
    sources = {
        a["id"]: _sources(a["id"], record["workflows"], phase_agents) for a in agents
    }
    subjects = {}
    for a in agents:
        ran = _ran(a["id"], record["workflows"], phase_agents)
        subjects[a["id"]] = {
            "counted": sum(w["runs"] for w in ran),
            "left_out": sum(w["left_out"] for w in ran),
        }
    worker.cover(
        "investigation",
        model,
        sum(s["counted"] for s in subjects.values()),
        FLOOR,
        sum(s["left_out"] for s in subjects.values()),
        subjects,
    )
    if model is None or not agents:
        return []
    never = _never_suggested()
    proposals = []
    for agent in agents:
        needs = agent["needs"]
        # An agent left holding nothing is not one this card makes.
        if len(needs) < 2 or agent["version"] is None:
            continue
        for need in needs:
            proposal = _proposal(agent, need, sources[agent["id"]], never, model)
            if proposal:
                proposals.append(proposal)
    return proposals


def _phase_agents(workflows: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    """Per compose workflow in the record, each phase id and the agent it names,
    as ``playbook_resolver._phases_of`` names them."""
    from core.workflows.workflows_service import WorkflowsService

    service = WorkflowsService()
    out: dict[str, dict[str, str]] = {}
    for w in workflows:
        if w["kind"] != "compose" or w["workflow_id"] in out:
            continue
        try:
            definition = service.get_workflow(w["workflow_id"])
        except Exception:  # noqa: BLE001 - a workflow that can't be read names no agent
            definition = None
        phases: dict[str, str] = {}
        for index, phase in enumerate(getattr(definition, "phases", None) or []):
            phase = phase or {}
            agent = phase.get("agent") or phase.get("agent_id")
            if agent:
                pid = phase.get("id") or phase.get("phase_id") or f"phase-{index + 1}"
                phases[pid] = agent
        out[w["workflow_id"]] = phases
    return out


def _ran(
    agent_id: str,
    workflows: list[dict[str, Any]],
    phase_agents: dict[str, dict[str, str]],
) -> list[dict[str, Any]]:
    """Each workflow that ran the agent: its own runs, or a compose phase naming it."""
    from core.workflows.workflows_service import AGENT_RUN_PREFIX

    return [
        w
        for w in workflows
        if w["workflow_id"] == f"{AGENT_RUN_PREFIX}{agent_id}"
        or agent_id in phase_agents.get(w["workflow_id"], {}).values()
    ]


def _sources(
    agent_id: str,
    workflows: list[dict[str, Any]],
    phase_agents: dict[str, dict[str, str]],
) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
    """Each workflow that ran the agent, with its tool rows from the agent's phases."""
    from core.workflows.workflows_service import AGENT_RUN_PREFIX

    out = []
    for w in workflows:
        if w["workflow_id"] == f"{AGENT_RUN_PREFIX}{agent_id}":
            rows = [r for r in w["tools"] if r["phase"] is None]
        elif w["kind"] == "compose":
            mine = {
                p
                for p, a in phase_agents.get(w["workflow_id"], {}).items()
                if a == agent_id
            }
            rows = [r for r in w["tools"] if r["phase"] in mine]
        else:
            continue
        if rows:
            out.append((w, rows))
    return out


def _never_suggested() -> set[str]:
    """Tools whose need is never suggested: acting ones, carriers, emulators, a run's own."""
    from core.integrations import bindings

    with unit_of_work() as session:
        acting = set(
            session.execute(
                select(_tool_classes.c.tool_name).where(
                    _tool_classes.c.effect_class.in_(_ACTING)
                )
            ).scalars()
        )
    carriers = {name for name, b in bindings.merged().items() if b.carrier is not None}
    return (
        acting
        | set(_vigil_writes())
        | carriers
        | bindings.emulators()
        | set(_OWN_TOOLS)
    )


def _proposal(
    agent: dict[str, Any],
    need: str,
    sources: list[tuple[dict[str, Any], list[dict[str, Any]]]],
    never: set[str],
    model: str,
) -> dict[str, Any] | None:
    from core.integrations.bindings import EMULATION
    from core.workflows.playbook_resolver import NEED_ALIASES, candidates_for

    capability = NEED_ALIASES.get(need, need)
    if capability == EMULATION or need in _OWN_TOOLS:
        return None
    bound = {name for _, name in candidates_for(capability)}
    if bound & never:
        return None
    held_runs, rows = 0, []
    for w, tools in sources:
        mine = [r for r in tools if r["tool"] in bound or r["need"] == capability]
        if not mine:
            continue
        if any(r["calls"] or r["tool"] in never for r in mine):
            return None
        # Every tool bound to the need is held in the same runs, and a compose
        # run runs every phase, so the most any one row held is the workflow's count.
        held_runs += max(r["held"] for r in mine)
        rows += [(w, r) for r in mine]
    if held_runs < FLOOR:
        return None
    text = without_need(agent["manifest"], need)
    if text is None:
        return None
    needs, version = agent["needs"], agent["version"]
    rest = [n for n in needs if n != need]
    tools = sorted({r["tool"] for _, r in rows})
    return {
        "fn": "investigation",
        "key": key_of(agent["id"], need),
        "verb": "Take out",
        "from_value": value_of(version, needs),
        "to_value": value_of(version + 1, rest),
        "card": {
            "model": model,
            "why": (
                f"{agent['id']} held {need} in {held_runs} judged runs and never "
                f"called {_list(tools)}"
            ),
            "evidence": f"{held_runs} judged runs · {WINDOW_DAYS} days",
            "replay": f"0 calls to {need} in {held_runs} runs",
            "check": None,
            "plain_words": (
                f"Every run of {agent['id']} is offered {_list(tools)} for {need}, "
                f"and none of its last {held_runs} judged runs called "
                f"{'it' if len(tools) == 1 else 'any of them'}. "
                f"Taking {need} out of its manifest leaves it holding {', '.join(rest)}; "
                "the rest of the file stays as written. It saves a new version of "
                "the agent, as a save on the Agents screen does, and undo saves "
                f"v{version} back."
            ),
            "table": {
                "title": f"Runs that held {need} through {agent['id']}",
                "columns": [
                    {"label": "Runs of", "kind": "text"},
                    {"label": "Tool", "kind": "mono"},
                    {"label": "Runs", "kind": "mono"},
                    {"label": "Calls", "kind": "mono"},
                ],
                "rows": [
                    [
                        {"text": _where(w, r)},
                        {"text": r["tool"]},
                        {"text": str(r["held"])},
                        {"text": str(r["calls"])},
                    ]
                    for w, r in rows[:TABLE_ROWS]
                ],
                "foot": (
                    f"{len(rows) - TABLE_ROWS} more · judged runs from the last {WINDOW_DAYS} days"
                    if len(rows) > TABLE_ROWS
                    else f"Judged runs from the last {WINDOW_DAYS} days"
                ),
            },
            "replay_title": f"{agent['id']} after the change",
            "prediction": None,
            "no_prediction": (
                "The follow-up does not measure an agent's tool needs, so there is nothing it could check a prediction against"
            ),
            "replay_rows": [
                {
                    "label": "Needs it holds",
                    "now": str(len(needs)),
                    "next": str(len(rest)),
                    "effect": "same",
                },
                {
                    "label": f"Calls to {need} in the sample",
                    "now": "0",
                    "next": "0",
                    "effect": "same",
                },
            ],
        },
    }


def _where(w: dict[str, Any], r: dict[str, Any]) -> str:
    """Its own runs, or the compose workflow and the phase that names it."""
    if r["phase"] is None:
        return "Its own runs"
    return f"{w['name'] or w['workflow_id']} · {r['phase']}"


def _list(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " or " + items[-1]


# ---- The manifest text ------------------------------------------------------

_NEEDS_KEY = re.compile(r"^(needs|optional):[ \t]*", re.MULTILINE)


def without_need(text: str, need: str) -> str | None:
    """``text`` with ``need`` taken out of ``needs`` (and ``optional``, which may
    name only needs), every other line as written; None when the file can't be
    edited that way and still read the same otherwise."""
    from core.agents.operator_manifest import read_manifest

    out = text
    for m in reversed(list(_NEEDS_KEY.finditer(text))):
        out = _drop(out, m.end(), need)
    before, after = read_manifest(text), read_manifest(out)
    want = {
        **before,
        **{
            k: [v for v in before[k] if str(v) != need]
            for k in ("needs", "optional")
            if isinstance(before.get(k), list)
        },
    }
    return out if out != text and after == want else None


def _drop(text: str, start: int, need: str) -> str:
    """``need`` dropped from the list that starts at ``start``, flow or block."""
    item = rf"""(?:{re.escape(need)}|'{re.escape(need)}'|"{re.escape(need)}")"""
    if text.startswith("[", start):
        end = text.find("]", start)
        if end < 0:
            return text
        inner = text[start + 1 : end]
        # The item and the comma after it, else the comma before it (the last item).
        edited, n = re.subn(rf"(?<![\w-]){item}\s*,\s*", "", inner, count=1)
        if not n:
            edited, n = re.subn(rf"\s*,\s*{item}(?=\s*$)", "", inner, count=1)
        if not n:
            edited = re.sub(rf"^\s*{item}\s*$", "", inner, count=1)
        return text[: start + 1] + edited + text[end:]
    # Block style: the item's own line, among the indented lines after the key.
    line = re.compile(rf"^[ \t]*-[ \t]+{item}[ \t]*(?:#[^\n]*)?\n", re.MULTILINE)
    block = re.compile(r"(?:\n(?:[ \t]+[^\n]*|[ \t]*[-#][^\n]*|[ \t]*))*")
    body = block.match(text, text.find("\n", start))
    if body is None:
        return text
    lines = text[body.start() + 1 : body.end() + 1]
    edited, n = line.subn("", lines, count=1)
    # The last item gone: an empty list, not a null.
    empty = n and not re.search(r"^[ \t]*-[ \t]", edited, re.MULTILINE)
    # A comment after the key keeps white space before it, as YAML 1.2 requires.
    flow = ("" if text[start - 1] == " " else " ") + "[]"
    flow += "" if text[start] in "\r\n" else " "
    key = text[:start] + (flow if empty else "")
    return key + text[start : body.start() + 1] + edited + text[body.end() + 1 :]


# ---- What the page checks, and the write ------------------------------------


def current(keys: list[str], may_save: bool) -> dict[str, dict[str, Any]]:
    """Each ``agent_need.`` key as the settings list shapes a row: the agent's
    version and needs now, and whether the reader can save it."""
    from core.agents.custom_agent_service import CustomAgentService

    service = CustomAgentService()
    agents: dict[str, dict[str, Any] | None] = {}
    out = {}
    for key in keys:
        agent_id, _ = parse_key(key)
        if agent_id not in agents:
            agents[agent_id] = service.get_manifest(agent_id)
        agent = agents[agent_id]
        if agent is None or agent["version"] is None:
            out[key] = {
                "key": key,
                "value": "deleted",
                "change": {"possible": False, "reason": f"{agent_id} was deleted"},
            }
            continue
        reason = (
            None
            if may_save
            else f"Saving {agent_id} needs {SAVE_PERMISSION}, as on the Agents screen"
        )
        out[key] = {
            "key": key,
            "value": value_of(agent["version"], agent["needs"]),
            "change": {"possible": may_save, **({"reason": reason} if reason else {})},
        }
    return out


def write(key: str, expected: str, value: str, user: Any, registry: Any) -> None:
    """Save the agent from version ``expected`` to ``value`` through the Agents
    screen's save: take the need out when ``value`` is the next version, else
    save ``value``'s own version back (an undo). A save made after ``expected``
    is a 409 naming it."""
    from core.agents.custom_agent_service import CustomAgentService, StaleEdit
    from core.agents.operator_manifest import CheckUnavailable, ManifestRefused

    agent_id, need = parse_key(key)
    was, to = parse_value(expected), parse_value(value)
    if was is None or to is None:
        raise NeedChangeRefused(409, f"Vigil can't read {expected} → {value}")
    service = CustomAgentService()
    opened = service.get_version(agent_id, was[0])
    if opened is None:
        raise NeedChangeRefused(409, f"{agent_id} has no version {was[0]}")
    if to[0] > was[0]:
        text = without_need(opened["manifest"], need)
        if text is None:
            raise NeedChangeRefused(
                409,
                f"{need} can't be taken out of v{was[0]} without rewriting the file",
            )
    else:
        back = service.get_version(agent_id, to[0])
        if back is None:
            raise NeedChangeRefused(409, f"{agent_id} has no version {to[0]}")
        text = back["manifest"]
    try:
        service.save_manifest(
            agent_id, text, user, VIA, registry, opened=opened["saved_at"]
        )
    except StaleEdit as exc:
        raise NeedChangeRefused(409, str(exc)) from None
    except ManifestRefused as exc:
        raise NeedChangeRefused(422, str(exc)) from None
    except CheckUnavailable:
        raise NeedChangeRefused(
            503, "The agent service could not check the manifest"
        ) from None
