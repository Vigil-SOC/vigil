"""Answer at run start (#6227): a lookup most investigations make early, as a fact read.

Rules only. The tool record (:mod:`core.supervisory.tool_record`) names the
candidates: an investigate workflow's early calls by tool and opening entity
kind. Only an MCP tool bound to a capability with no fact read is considered;
Vigil's own tools cannot carry one. For each, the runs the record read
(``run_judge.selection``, the workflow's investigate runs) are read again call
by call. A run counts when, in turns 1-``EARLY_TURNS``, the tool was called with
an argument equal (without case) to the value of an opening entity key of that
kind. A fact read is suggested when, with at least ``run_judge.FLOOR`` runs:

- at least ``SHARE`` of them count, the matching argument in the same place;
- at least ``CITED`` of those calls' served results were cited by the review.

The draft is built from those calls: ``{value}`` in the matching argument, every
other argument a constant that was the same in every run, and ``rows`` and
``fields`` from the served results' shape (fields every result has, nothing
``bindings.never_stored`` names). Calls that differ otherwise, or results that
do not parse to one shape, make no card, and so does a draft
``bindings.fact_read`` or ``requested_facts`` refuses.

Only the runs under the investigation model in force count (#6956), by
:mod:`core.supervisory.run_model`; the coverage record gives each workflow's
count against the floor and the runs left out.

The card proposes the tool's stored binding with the fact read added, as the
investigation function's change: triage and every investigation read a
binding's facts, so it is site-wide. A person applies it; nothing here does.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from fractions import Fraction
from statistics import median
from typing import Any

from sqlalchemy import Integer, cast, literal, select

from core.integrations import bindings
from core.storage.models import ToolEffectClass
from core.storage.models.workflow import WorkflowRun
from core.storage.unit_of_work import unit_of_work
from core.supervisory import fact_binding, store, tool_record, worker
from core.supervisory.checks.run_judge import (
    FLOOR,
    WINDOW_DAYS,
    models_call,
    run_kind,
    selection,
)
from core.supervisory.feedback import _naive
from core.supervisory.run_model import events as _events
from core.supervisory.run_model import in_force as model_in_force
from core.supervisory.run_model import ledger_of, run_model

SHARE = Fraction(4, 5)
CITED = Fraction(1, 2)
EARLY_TURNS = tool_record.EARLY_TURNS
# The fact read joins every investigation's prompt: keep it to a screenful.
MAX_FIELDS = 20
KIND = "investigate"
_BODY = re.compile(r"^<vigil:tool_result[^>]*>\n?(.*?)\n?</vigil:tool_result>$", re.S)


def check(now: datetime | None = None) -> list[dict[str, Any]]:
    """One proposal per tool at most: its binding with the drafted fact read."""
    end = _naive(now or datetime.now(UTC))
    in_force = bindings.merged()
    # A person's "facts": null keeps the tool reading no facts on purpose.
    refused = {n for n, raw in bindings.stored().items() if "facts" in (raw or {})}
    best: dict[str, dict[str, Any]] = {}
    model = model_in_force("investigation")
    # Under no model nothing counts: every run is left out.
    workflows = [
        w if model else {**w, "left_out": w["runs"], "runs": 0}
        for w in tool_record.record(now, model=model)["workflows"]
        if w["kind"] == KIND
    ]
    subjects = {
        w["workflow_id"]: {"counted": w["runs"], "left_out": w["left_out"]}
        for w in workflows
    }
    worker.cover(
        "investigation",
        model,
        sum(s["counted"] for s in subjects.values()),
        FLOOR,
        sum(s["left_out"] for s in subjects.values()),
        subjects,
    )
    for w in workflows:
        if w["runs"] < FLOOR:
            continue
        for e in w["early"]:
            b = in_force.get(e["tool"])
            if (
                e["entity_kind"] is None
                or e["runs"] < SHARE * w["runs"]
                or not _bare(b)
                or e["tool"] in refused
            ):
                continue
            found = _judge(w, e["tool"], e["entity_kind"], b, end, model)
            if found and found["matched"] > best.get(e["tool"], {}).get("matched", -1):
                best[e["tool"]] = found
    return [_proposal(f, model) for f in best.values()]


def _bare(b: bindings.Binding | None) -> bool:
    """An MCP tool bound to a capability, with no fact read."""
    return (
        b is not None
        and b.server is not None
        and b.capability not in (None, bindings.EMULATION)
        and not b.facts
    )


def _runs(workflow_id: str, tool: str, end: datetime, model: str):
    """Per run of the workflow the record read (under ``model``): its opening
    keys, its early calls of ``tool`` in order, and the refs its review cited."""
    ledger = ledger_of(WorkflowRun.run_id)
    its_model, models = run_model(run_kind(), ledger)
    runs = (
        selection(end - timedelta(days=WINDOW_DAYS), end, ledger.label("ledger"))
        .where(
            ledger.isnot(None),
            WorkflowRun.workflow_id == workflow_id,
            run_kind() == KIND,
            models == 1,
            its_model == model,
        )
        .cte("start_runs")
    )
    facts, call, review = (_events.alias(n) for n in ("facts", "call", "review"))
    p = call.c.payload
    with unit_of_work() as session:
        ledgers = [r for (r,) in session.execute(select(runs.c.ledger))]
        keys = session.execute(
            select(facts.c.run_id, facts.c.payload["keys"])
            .join(runs, runs.c.ledger == facts.c.run_id)
            .where(facts.c.kind == "facts")
            .order_by(facts.c.seq.desc())
        ).all()
        calls = session.execute(
            select(call.c.run_id, p)
            .join(runs, runs.c.ledger == call.c.run_id)
            .where(
                call.c.kind == "call",
                p["tool"].astext == tool,
                cast(p["turn"].astext, Integer) <= EARLY_TURNS,
                models_call(call, literal(KIND)),
            )
            .order_by(call.c.seq)
        ).all()
        cited = session.execute(
            select(review.c.run_id, review.c.payload["cited"])
            .join(runs, runs.c.ledger == review.c.run_id)
            .where(review.c.kind == "review")
        ).all()
    out = {r: {"keys": [], "calls": [], "cited": set()} for r in ledgers}
    for r, k in keys:  # the first facts event wins: read last
        out[r]["keys"] = k if isinstance(k, list) else []
    for r, payload in calls:
        out[r]["calls"].append(payload)
    for r, refs in cited:
        out[r]["cited"] |= set(refs if isinstance(refs, list) else [])
    return out


def _leaves(value: Any, path: tuple = ()):
    """(path, value) for each scalar in a call's arguments."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _leaves(v, (*path, k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _leaves(v, (*path, i))
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        yield path, value


def _set(args: Any, path: tuple, to: Any) -> Any:
    if not path:
        return to
    if isinstance(args, dict):
        return {
            k: _set(v, path[1:], to) if k == path[0] else v for k, v in args.items()
        }
    return [_set(v, path[1:], to) if i == path[0] else v for i, v in enumerate(args)]


def _match(run: dict[str, Any], kind: str):
    """The run's first early call whose argument is an opening key's value of
    ``kind``: (call, argument path, arguments), or None."""
    values = {
        k.split(":", 1)[1].lower()
        for k in run["keys"]
        if isinstance(k, str) and k.split(":", 1)[0] == kind and ":" in k
    }
    for call in run["calls"]:
        try:
            args = json.loads(call.get("arguments") or "null")
        except ValueError:
            continue
        if not isinstance(args, dict):
            continue
        for path, v in _leaves(args):
            if str(v).lower() in values:
                return call, path, args
    return None


def _served(call: dict[str, Any]) -> bool:
    if "class" in call:
        return call["class"] == "served"
    return call.get("ok") is True


def _rows(result: str) -> list | None:
    """The rows a rendered result holds, or None when it does not parse."""
    found = _BODY.match(result or "")
    body = found.group(1) if found else (result or "")
    # The rows are the JSON under the header line (services/agent/core/security.ts
    # renderRows); the call records their count, not the rows. A failure or a
    # result cut at the cap does not parse.
    _, _, rest = body.partition("\n")
    try:
        rows = json.loads(rest)
    except ValueError:
        return None
    return rows if isinstance(rows, list) else None


def _wrapper(answers: list[list]) -> tuple[bool, str | None]:
    """(consistent, the list of records every answer wraps, as {results: [...]}).

    The wrapper is the one list of records some single-row answer holds; every
    other answer must then be one row holding that list, empty when it found
    nothing. With none, the rows are the records."""
    keys = {
        k
        for rows in answers
        if len(rows) == 1 and isinstance(rows[0], dict)
        for k, v in rows[0].items()
        if isinstance(v, list) and v and all(isinstance(x, dict) for x in v)
    }
    if not keys:
        return True, None
    if len(keys) > 1:
        return False, None
    wrap = keys.pop()
    held = all(
        len(rows) == 1
        and isinstance(rows[0], dict)
        and isinstance(rows[0].get(wrap), list)
        for rows in answers
    )
    return held, wrap


def _fields(rows: list, wrap: str | None) -> list[str] | None:
    """The field paths of an answer's first record, or None when it holds none."""
    records = (rows[0].get(wrap) or []) if wrap else rows
    record = records[0] if records else None
    if not isinstance(record, dict) or record.get("found") is False:
        return None
    paths = []
    for k, v in record.items():
        if isinstance(v, dict):
            paths += [f"{k}.{k2}" for k2, v2 in v.items() if _scalars(v2)]
        elif _scalars(v):
            paths.append(k)
    return paths


def _scalars(v: Any) -> bool:
    """A value a fact keeps: a scalar or a list of them (``bindings._kept``)."""
    if isinstance(v, list):
        return all(isinstance(x, (str, int, float, bool)) for x in v)
    return isinstance(v, (str, int, float, bool))


def _judge(
    w: dict[str, Any],
    tool: str,
    kind: str,
    b: bindings.Binding,
    end: datetime,
    model: str,
) -> dict[str, Any] | None:
    runs = _runs(w["workflow_id"], tool, end, model)
    n = len(runs)
    if n < FLOOR:
        return None
    matches = [(m, r) for r in runs.values() if (m := _match(r, kind))]
    if not matches:
        return None
    # The argument in one place across runs, or the form cannot say it.
    paths = [p for (_, p, _), _ in matches]
    where = max(set(paths), key=paths.count)
    found = [(c, a, r) for (c, p, a), r in matches if p == where]
    if Fraction(len(found)) < SHARE * n:
        return None
    templates = {
        json.dumps(_set(a, where, "{value}"), sort_keys=True) for _, a, _ in found
    }
    if len(templates) != 1:
        return None  # another argument differed between runs
    cited = sum(1 for c, _, r in found if _served(c) and c.get("ref") in r["cited"])
    if Fraction(cited) < CITED * len(found):
        return None
    answers = []
    for c, _, _ in found:
        if not _served(c):
            continue
        rows = _rows(c.get("result", ""))
        if rows is None:
            return None
        if rows:
            answers.append(rows)
    # Every answer wraps its records the same way, or the form cannot say it.
    consistent, wrap = _wrapper(answers)
    if not consistent:
        return None
    shapes = [p for p in (_fields(rows, wrap) for rows in answers) if p is not None]
    if not shapes:
        return None
    common = set.intersection(*(set(p) for p in shapes))
    fields = [
        p
        for p in shapes[0]
        if p in common and p.lower() != "found"
        # A path the form takes: no whitespace (bindings._name).
        and not any(ch.isspace() for ch in p) and not bindings.never_stored(p)
    ][:MAX_FIELDS]
    if not fields:
        return None
    call: dict[str, Any] = {"args": json.loads(next(iter(templates)))}
    if wrap:
        call["rows"] = wrap
    call["fields"] = {p: p for p in fields}
    draft = {"label": b.server, "kinds": {kind: [call]}}
    try:
        facts = bindings.requested_facts(tool, b.server, bindings.fact_read(draft), {})
    except bindings.InvalidBinding:
        return None
    with unit_of_work() as session:
        row = session.get(ToolEffectClass, tool)
        stored = row.binding if row is not None else None
    durations = [
        c["duration_ms"]
        for c, _, _ in found
        if isinstance(c.get("duration_ms"), (int, float))
    ]
    return {
        "workflow": w["name"] or w["workflow_id"],
        "tool": tool,
        "kind": kind,
        "runs": n,
        "matched": len(found),
        "cited": cited,
        # Model turns its calls took in those runs: each a turn a fact read saves.
        "turns": sum(len({c.get("turn") for c in r["calls"]}) for _, _, r in found),
        "median_ms": round(median(durations)) if durations else None,
        "argument": ".".join(str(p) for p in where),
        "facts": facts,
        "from": fact_binding.canonical(stored),
        "to": fact_binding.canonical(
            bindings.stored_form(b.capability, b.server, facts)
        ),
    }


def _pct(part: int, whole: int) -> str:
    return f"{round(100 * part / whole)}%" if whole else "—"


def _proposal(f: dict[str, Any], model: str) -> dict[str, Any]:
    call = f["facts"]["kinds"][f["kind"]][0]
    ms = "—" if f["median_ms"] is None else f"{f['median_ms']:,} ms"
    args = json.dumps(call["args"], sort_keys=True)
    return {
        "fn": "investigation",
        "key": store.FACTS + f["tool"],
        "verb": "Answer at run start",
        "from_value": f["from"],
        "to_value": f["to"],
        "widens_autonomy": False,
        "card": {
            "model": model,
            "why": (
                f"{f['matched']} of {f['runs']} runs of {f['workflow']} called "
                f"{f['tool']} on the opening {f['kind']} in turns 1–{EARLY_TURNS}, "
                f"and {f['cited']} of those answers cited what it returned"
            ),
            "evidence": (
                f"{f['runs']} judged runs · {_pct(f['matched'], f['runs'])} called it "
                f"early · {_pct(f['cited'], f['matched'])} cited · {WINDOW_DAYS} days"
            ),
            "replay": f"{f['turns']} model turns spent · median call {ms}",
            "check": None,
            "plain_words": (
                f"Read {f['tool']} for each {f['kind']} before the first turn, with "
                f"the fact read below, so a run starts with the answer instead of "
                f"spending a turn on it. The change is site-wide: triage and every "
                f"investigation read this binding's facts, not only {f['workflow']}."
            ),
            "table": {
                "title": "The draft fact read keeps",
                "columns": [
                    {"label": "Field", "kind": "text"},
                    {"label": "Read from", "kind": "mono"},
                ],
                "rows": [
                    [{"text": label}, {"text": ", ".join(spec["path"])}]
                    for label, spec in call["fields"].items()
                ],
                "foot": (
                    f"Called as {f['tool']} {args}"
                    + (f", records under {call['rows']}" if call["rows"] else "")
                    + f" · {{value}} is the {f['kind']}, in {f['argument']}"
                ),
            },
            "replay_title": f"{f['workflow']} · last {WINDOW_DAYS} days, and with the fact read",
            "prediction": None,
            "no_prediction": (
                "The follow-up does not measure model turns or runs that start with the answer"
            ),
            "replay_rows": [
                {
                    "label": "Model turns spent on the lookup",
                    "now": str(f["turns"]),
                    "next": "0",
                    "effect": "better",
                },
                {
                    "label": "Runs that start with the answer",
                    "now": "0",
                    "next": str(f["matched"]),
                    "effect": "better",
                },
            ],
        },
    }
