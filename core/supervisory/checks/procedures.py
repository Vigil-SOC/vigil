"""A procedure for a Compose Phase whose read calls repeat (#7754).

Rules only; nothing is executed. Per Compose workflow it reads the runs the run
judge reads (``run_judge.selection``) under the investigation model in force
(:mod:`core.supervisory.run_model`), at the workflow's current recorded version:
the ``workflow_version`` of its newest such run. Per Phase it counts the runs in
which the Phase finished (a ``phase`` event with its id).

A Phase's calls are the ones its agent chose: role = the Phase id, not the
engine's, not Vigil's bookkeeping tools, and not one a procedure made
(``procedure: true``). Each call has a form, by the shared template rules
(:mod:`core.supervisory.templates`): an argument equal to an opening key's value
(the seq-0 ``run`` event's ``spec.sections.recall_keys``) becomes ``"{value}"``
with that key's ``kind``, every other argument a constant; with none matched the
call is all constants and ``kind`` null. A run with no keys gives constants only.

With at least ``FLOOR`` such runs, a call is declared when its agent made it in
that form, and it was served, in at least ``SHARE`` of them. The card's draft is
the declared calls. A Phase gets none, and its reason goes into the coverage
subjects, when it has too few runs, its workflow no recorded version, a declared
call to a tool that is not a read ("a tool that acts", also when no call repeats
but such a tool was called in ``SHARE`` of its runs), or a read tool called in
``SHARE`` of its runs with no form that repeats ("arguments the form cannot
express").

A read is positive: Vigil's own tool when the playbook would not mark it a write
(``run_judge._vigil_writes``), an outside tool when its stored class is a read.
An unclassified or withdrawn outside tool is not one.

The card compares the draft with each counted run from the stored Ledgers, and
shows the Phase's model calls (``spend`` with its role) per run. A person applies
it into ``workflow.procedures`` (:mod:`core.supervisory.procedure`).
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from statistics import median
from typing import Any

from sqlalchemy import and_, func, literal, select

from core.integrations import bindings
from core.storage.models.workflow import WorkflowRun
from core.storage.unit_of_work import unit_of_work
from core.supervisory import procedure, store, worker
from core.supervisory.checks.run_judge import (
    _OWN_TOOLS,
    FLOOR,
    WINDOW_DAYS,
    _vigil_writes,
    models_call,
    run_kind,
    selection,
)
from core.supervisory.checks.run_start import SHARE
from core.supervisory.feedback import _naive
from core.supervisory.run_model import events as _events
from core.supervisory.run_model import in_force as model_in_force
from core.supervisory.run_model import ledger_of, run_model
from core.supervisory.templates import (
    PLACEHOLDER,
    arguments,
    leaves,
    opening,
    served,
    set_at,
)

KIND = "compose"
FEW = "too few runs"
NO_VERSION = "no recorded version"
ACTS = "a tool that acts"
FORM = "arguments the form cannot express"
# Rows a card shows, newest runs first.
MAX_ROWS = 100


def check(now: datetime | None = None) -> list[dict[str, Any]]:
    """One proposal per Phase at most: its drafted procedure."""
    end = _naive(now or datetime.now(UTC))
    model = model_in_force("investigation")
    workflows = _workflows(end, model)
    subjects: dict[str, dict[str, Any]] = {}
    judged: dict[str, dict[str, Any]] = {}
    for wid, w in workflows.items():
        reason = (
            NO_VERSION
            if w["version"] is None
            else FEW if len(w["runs"]) < FLOOR else None
        )
        subjects[wid] = {
            "counted": len(w["runs"]),
            "left_out": w["left_out"],
            "version": w["version"],
            "not_judged": reason,
            "phases": {},
        }
        if reason is None:
            judged[wid] = w
    worker.cover(
        "investigation",
        model,
        sum(s["counted"] for s in subjects.values()),
        FLOOR,
        sum(s["left_out"] for s in subjects.values()),
        subjects,
    )
    if not judged:
        return []
    ledgers = _ledgers([r["ledger"] for w in judged.values() for r in w["runs"]])
    tools = {c["tool"] for led in ledgers.values() for c in led["calls"]}
    reads = _reads(tools)
    need = _needs()
    with unit_of_work() as session:
        stored = procedure.stored(session)
        in_force = stored.value if stored is not None else {}
    out = []
    for wid, w in judged.items():
        runs = [{**r, **ledgers[r["ledger"]]} for r in w["runs"]]
        phases = sorted({p for r in runs for p in r["phases"]})
        for phase in phases:
            found = _phase(runs, phase, reads)
            if isinstance(found, str):
                subjects[wid]["phases"][phase] = found
                continue
            if found is None or "." in wid:
                continue
            key = f"{store.PROCEDURE}{wid}.{phase}"
            now_entry = procedure.entry(in_force, key)
            # One in force at this version, declared by a person, or holding
            # these calls already, stands.
            was = procedure.canonical(now_entry.get("calls") if now_entry else None)
            if now_entry and (
                now_entry.get("version") in (None, w["version"])
                or was == procedure.canonical(found["calls"])
            ):
                continue
            out.append(
                _proposal(
                    w,
                    phase,
                    found,
                    need,
                    model,
                    was,
                )
            )
    return out


def _workflows(end: datetime, model: str | None) -> dict[str, dict[str, Any]]:
    """Per Compose workflow: its name, current recorded version, the runs at it
    under ``model`` (newest first), and how many runs under another model or none."""
    ledger = ledger_of(WorkflowRun.run_id)
    its_model, models = run_model(run_kind(), ledger)
    q = (
        selection(
            end - timedelta(days=WINDOW_DAYS),
            end,
            WorkflowRun.workflow_id,
            WorkflowRun.workflow_name,
            WorkflowRun.workflow_version,
            WorkflowRun.run_id,
            ledger.label("ledger"),
            and_(models == 1, its_model == literal(model)).label("under"),
        )
        .where(ledger.isnot(None), run_kind() == KIND)
        .order_by(WorkflowRun.finished_at.desc())
    )
    with unit_of_work() as session:
        rows = session.execute(q).all()
    out: dict[str, dict[str, Any]] = {}
    for wid, name, version, run_id, led, under in rows:
        w = out.setdefault(
            wid,
            {
                "workflow_id": wid,
                "name": name,
                "version": None,
                "runs": [],
                "left_out": 0,
                "seen": False,
            },
        )
        if model is None or not under:
            w["left_out"] += 1
            continue
        if not w["seen"]:  # the newest run under the model names the version
            w["seen"], w["version"] = True, version
        if version is not None and version == w["version"]:
            w["runs"].append({"run_id": run_id, "ledger": led})
    for w in out.values():
        del w["seen"]
    return out


def _ledgers(ids: list[str]) -> dict[str, dict[str, Any]]:
    """Per Ledger: its opening keys, the Phases that finished, the model's own
    calls in order, and model calls (spend) per role."""
    out: dict[str, dict[str, Any]] = {
        i: {"keys": [], "phases": set(), "calls": [], "spend": Counter()} for i in ids
    }
    if not ids:
        return out
    e = _events.alias("e")
    p = e.c.payload
    mine = e.c.run_id.in_(ids)
    with unit_of_work() as session:
        starts = session.execute(
            select(e.c.run_id, p["spec"]["sections"]["recall_keys"]).where(
                mine, e.c.kind == "run", e.c.seq == 0
            )
        ).all()
        phases = session.execute(
            select(e.c.run_id, p["phase_id"].astext).where(mine, e.c.kind == "phase")
        ).all()
        calls = session.execute(
            select(
                e.c.run_id,
                p["role"].astext,
                p["tool"].astext,
                p["arguments"].astext,
                p["class"].astext,
                p["ok"].as_boolean(),
            )
            .where(
                mine,
                e.c.kind == "call",
                models_call(e, literal(KIND)),
                p["tool"].astext.notin_(_OWN_TOOLS),
                # A procedure's calls are not what a model chose.
                ~p.contains({"procedure": True}),
            )
            .order_by(e.c.run_id, e.c.seq)
        ).all()
        spend = session.execute(
            select(e.c.run_id, p["role"].astext, func.count())
            .where(mine, e.c.kind == "spend")
            .group_by(e.c.run_id, p["role"].astext)
        ).all()
    for r, keys in starts:
        out[r]["keys"] = keys if isinstance(keys, list) else []
    for r, phase in phases:
        if phase:
            out[r]["phases"].add(phase)
    for r, role, tool, args, cls, ok in calls:
        call = {"role": role, "tool": tool, "arguments": args, "ok": ok}
        if cls is not None:
            call["class"] = cls
        out[r]["calls"].append(call)
    for r, role, n in spend:
        out[r]["spend"][role] += n
    return out


def _reads(tools: set[str]) -> dict[str, bool]:
    """Whether each tool is positively a read."""
    from core.response.ceiling import is_read, own_tool_names, tool_classes

    own, writes = own_tool_names(), set(_vigil_writes())
    classes = tool_classes(tools)
    return {
        t: (t not in writes) if t in own else is_read(classes.get(t)) for t in tools
    }


def _needs() -> dict[str, str]:
    """Each bound tool's need: its capability in force (as ``tool_record`` names one)."""
    return {n: b.capability for n, b in bindings.merged().items() if b.capability}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _forms(call: dict[str, Any], values: dict[str, set[str]]) -> list[tuple] | None:
    """The call's forms, (tool, kind, arguments as canonical JSON), or None when
    its arguments are no object or name two opening values."""
    args = arguments(call)
    if args is None:
        return None
    hits = [
        (path, kind)
        for path, v in leaves(args)
        for kind, vals in values.items()
        if str(v).lower() in vals
    ]
    if not hits:
        return [(call["tool"], None, _canonical(args))]
    paths = {path for path, _ in hits}
    if len(paths) > 1:
        return None
    template = _canonical(set_at(args, paths.pop(), PLACEHOLDER))
    # A value that is a key of two kinds gives a form under each.
    return [(call["tool"], kind, template) for kind in sorted({k for _, k in hits})]


def _phase(
    runs: list[dict[str, Any]], phase: str, reads: dict[str, bool]
) -> dict[str, Any] | str | None:
    """The Phase's draft and comparison; its not-judged reason; or None when
    nothing it calls repeats."""
    mine = [r for r in runs if phase in r["phases"]]
    n = len(mine)
    if n < FLOOR:
        return FEW
    per_run = []
    form_runs: Counter = Counter()
    tool_runs: Counter = Counter()
    for r in mine:
        values = opening(r["keys"])
        calls = [(c, _forms(c, values) or []) for c in r["calls"] if c["role"] == phase]
        per_run.append((r, calls))
        form_runs.update({f for c, fs in calls if served(c) for f in fs})
        tool_runs.update({c["tool"] for c, _ in calls if served(c)})
    repeated = {t for t, k in tool_runs.items() if k >= SHARE * n}
    declared: dict[tuple, tuple] = {}
    for f, k in sorted(
        form_runs.items(), key=lambda x: (-x[1], x[0][0], x[0][1] or "", x[0][2])
    ):
        if k >= SHARE * n:
            declared.setdefault((f[0], f[2]), f)  # one kind per call
    # A repeated call to a tool that is not a read makes no card; so does a
    # tool that acts on most runs when no call of the Phase repeats.
    if any(not reads.get(f[0], False) for f in declared.values()) or (
        not declared and any(not reads.get(t, False) for t in repeated)
    ):
        return ACTS
    if not declared:
        return FORM if repeated else None
    forms = sorted(declared.values(), key=lambda f: (f[0], f[1] or "", f[2]))
    wanted = set(forms)
    rows = []
    for r, calls in per_run:
        made = {f for _, fs in calls for f in fs if f in wanted}
        rows.append(
            {
                "run_id": r["run_id"],
                "made": len(made),
                "not_made": len(forms) - len(made),
                "other": sum(1 for _, fs in calls if not wanted & set(fs)),
                "spend": r["spend"].get(phase, 0),
            }
        )
    return {
        "calls": [{"tool": t, "kind": k, "args": json.loads(a)} for t, k, a in forms],
        "runs": n,
        "least": min(form_runs[f] for f in forms),
        "rows": rows,
    }


def _call_words(call: dict[str, Any], need: dict[str, str]) -> str:
    """ "tool (need) {args}, {value} is the opening host"."""
    tool = call["tool"]
    answers = need.get(tool, tool)
    args = json.dumps(call["args"], sort_keys=True)
    line = f"{tool}{'' if answers == tool else f' ({answers})'} {args}"
    return line + (
        f", {PLACEHOLDER} is the opening {call['kind']}" if call["kind"] else ""
    )


def _proposal(
    w: dict[str, Any],
    phase: str,
    f: dict[str, Any],
    need: dict[str, str],
    model: str | None,
    from_value: str,
) -> dict[str, Any]:
    name, version, n = w["name"] or w["workflow_id"], w["version"], f["runs"]
    shown = f["rows"][:MAX_ROWS]
    spend = [r["spend"] for r in f["rows"]]
    calls = f["calls"]
    plural = "s" if len(calls) != 1 else ""
    return {
        "fn": "investigation",
        "key": f"{store.PROCEDURE}{w['workflow_id']}.{phase}",
        "verb": "Make the Phase's repeated reads first",
        "from_value": from_value,
        "to_value": procedure.canonical(calls),
        "widens_autonomy": False,
        "card": {
            "model": model,
            "workflow_version": version,
            "why": (
                f"The {phase} Phase of {name} made {len(calls)} read call{plural} "
                f"the same way, and had {'it' if len(calls) == 1 else 'each'} served, "
                f"in at least {f['least']} of its {n} runs at version {version}"
            ),
            "evidence": (
                f"{n} runs at version {version} · {len(calls)} declared call{plural} · "
                f"{WINDOW_DAYS} days"
            ),
            "replay": (
                f"{sum(spend)} model calls spent by the Phase · median "
                f"{median(spend):g} per run"
            ),
            "check": None,
            "plain_words": (
                f"Before the {phase} Phase's agent takes its first model turn, Vigil "
                f"makes {'these read calls' if plural else 'this read call'} and the agent "
                f"starts with the results. "
                f"It still reads them, decides, and can make any other call. "
                + "; ".join(_call_words(c, need) for c in calls)
                + ". The comparison below reads the stored Ledgers only: nothing was called."
            ),
            "table": {
                "title": "The procedure against each counted run",
                "columns": [
                    {"label": "Run", "kind": "mono"},
                    {"label": "Declared made", "kind": "mono"},
                    {"label": "Declared not made", "kind": "mono"},
                    {"label": "Other calls", "kind": "mono"},
                ],
                "rows": [
                    [
                        {"text": r["run_id"][:8]},
                        {"text": str(r["made"])},
                        {"text": str(r["not_made"])},
                        {"text": str(r["other"])},
                    ]
                    for r in shown
                ],
                "foot": (
                    f"{len(calls)} declared call{plural} · runs at version {version} by the "
                    f"first 8 characters of their id, newest first"
                    + (f" · the newest {MAX_ROWS} of {n}" if n > MAX_ROWS else "")
                ),
            },
            "replay_title": f"{phase} Phase · model calls per run, last {WINDOW_DAYS} days",
            "prediction": None,
            "no_prediction": (
                "The follow-up measures every investigation at the site, not this workflow"
            ),
            "replay_rows": [
                {
                    "label": f"Run {r['run_id'][:8]}",
                    "now": str(r["spend"]),
                    "next": "—",
                    "effect": "same",
                }
                for r in shown
            ],
        },
    }
