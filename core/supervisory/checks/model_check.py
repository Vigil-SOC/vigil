"""Which model each function should use, by rules only, from the model record.

Per function (``investigation``, ``triage``), at most one proposal a tick:

- A candidate is a row of the record (:mod:`core.supervisory.model_record`) on
  an active configured provider, not the current model, whose provider type
  passes ``settings.model_processing``, whose class is no farther than the
  current model's (``local_by_address`` < ``your_cloud`` < ``hosted`` <
  ``unknown``), and that has ``FLOOR`` scored cases live or, for investigation,
  in the latest replay.
- One model is clearly worse than another on a measure both have ``FLOOR`` of:
  agreement with people (per workflow and over all) when its Wilson high is
  under the other's Wilson low; false closes, missed attacks and false alarms
  when its Wilson low is over the other's high; run flags by the run judge's
  ``GAP`` and ``GAP_RUNS`` (live runs only: a replay records no flags).
- A candidate holds the work when it is clearly worse on none. Of those, the
  nearer class wins, then lower cost per case, then less time per case, each
  weighed at the current model's mix of run kinds. It is suggested when its
  class is nearer, or it is ``followup.SHARE_MARGIN`` cheaper or faster, or
  the current model is clearly worse than it.
- ``preview_model_change`` is called first. A candidate whose preview drops an
  Act workflow is passed over unless the current model fails the floor on that
  workflow too. The card says what the preview found.

The card names provider and model as ``<provider_id>/<model_id>``. Applying it
from the page writes the assignment as AI models does, so it needs
platform.write as well as ai_autonomy.write.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterator
from typing import Any, Optional

from core.supervisory import followup, model_record
from core.supervisory.checks import run_judge
from core.supervisory.followup import Measure

logger = logging.getLogger(__name__)

CLASS_WORDS = {
    "local_by_address": "local by address",
    "your_cloud": "your cloud",
    "hosted": "hosted",
    "unknown": "unknown",
}


def check() -> Iterator[dict[str, Any]]:
    """A generator: a function that fails is raised after the other's proposal,
    so the tick still names this check as failed."""
    read = _gateway()
    record = model_record.read(read[0])
    processing: dict[str, Optional[str]] = {}

    def passes(ptype: str) -> bool:
        from core.reporting.day1 import provider_processing

        if ptype not in processing:
            processing[ptype] = provider_processing(ptype, read)
        return processing[ptype] is None

    failed = None
    for fn in record["functions"]:
        try:
            proposal = _propose(fn, passes, record["days"])
        except Exception as exc:  # noqa: BLE001 - one function must not stop the other
            failed = exc
            continue
        if proposal is not None:
            yield proposal
    if failed is not None:
        raise failed


def _gateway() -> tuple:
    """Gateway residency and the Vertex region hash, read on a loop of this
    thread's own; (None, None) when they cannot be read."""
    from core.reporting.day1 import read_gateway

    try:
        return asyncio.run(read_gateway())
    except RuntimeError:  # a loop already runs here: read as unknown
        return None, None


def _evidence(row: dict, fn: str) -> Optional[dict]:
    """The sample the check judges ``row`` on: live with FLOOR cases, else the
    replay with FLOOR (investigation only); None when neither."""
    if row["source"] == "live" and row["cases"] >= model_record.FLOOR:
        return {**row, "kind": "live"}
    replay = row.get("replay")
    if fn == "investigation" and replay and replay["cases"] >= model_record.FLOOR:
        return {
            **row,
            "kind": "replay",
            "cases": replay["cases"],
            "agreement": replay["agreement"],
            "false_closes": replay["false_closes"],
            "workflows": replay["workflows"],
            "flags": [],
            "by_kind": [],
            "cost_per_case": None,
            "seconds_per_case": None,
        }
    return None


def _above(a: Optional[dict], b: Optional[dict]) -> bool:
    """``a``'s rate is clearly above ``b``'s: a's Wilson low over b's high."""
    return bool(
        a
        and b
        and a["of"] >= model_record.FLOOR
        and b["of"] >= model_record.FLOOR
        and a["low"] is not None
        and b["high"] is not None
        and a["low"] > b["high"]
    )


def worse_on(a: dict, b: dict, fn: str) -> list[str]:
    """The measures on which ``a`` is clearly worse than ``b``."""
    out = []
    if fn == "triage":
        if _above(a["missed"], b["missed"]):
            out.append("missed attacks")
        if _above(a["false_alarms"], b["false_alarms"]):
            out.append("false alarms")
        return out
    if _above(b["agreement"], a["agreement"]):
        out.append("agreement with people")
    theirs = {w["workflow_id"]: w for w in b["workflows"]}
    for w in a["workflows"]:
        other = theirs.get(w["workflow_id"])
        if other and _above(other["agreement"], w["agreement"]):
            out.append(f"agreement on {w['workflow_id']}")
    if _above(a["false_closes"], b["false_closes"]):
        out.append("false closes")
    mine = {f["kind"]: f for f in a["flags"]}
    for f in b["flags"]:
        kind, x = f["kind"], mine.get(f["kind"])
        if x is None or min(x["runs"], f["runs"]) < run_judge.FLOOR:
            continue
        if run_judge._clearly_worse(_stats(x), _stats(f), kind):
            out.append(f"{run_judge.KIND_LABELS[kind].lower()} flags")
    return out


def _stats(flag: dict) -> dict[str, int]:
    return {"runs": flag["runs"], **flag["flagged"]}


def _measure(row: dict) -> Measure:
    """Cost and time in the follow-up's shape, so its weighing by kind is reused."""
    by_kind = {
        k["kind"]: (k["costed"], k["cost_usd"], k["timed"], k["seconds"])
        for k in row["by_kind"]
    }
    return Measure(0, 0, 0, row["cost_per_case"], row["seconds_per_case"], by_kind)


def _spend(cand: dict, cur: dict) -> tuple:
    """(candidate cost, current cost, candidate time, current time) per case, the
    candidate's weighed at the current model's mix of run kinds."""
    a, b = _measure(cand), _measure(cur)
    cost = followup._means(a, b, 0, a.cost, b.cost)
    seconds = followup._means(a, b, 2, a.seconds, b.seconds)
    return cost[0], cost[1], seconds[0], seconds[1]


def _less(a: Optional[float], b: Optional[float]) -> bool:
    """``a`` is at least SHARE_MARGIN under ``b``."""
    return (
        a is not None
        and b is not None
        and b > 0
        and a <= b * (1 - followup.SHARE_MARGIN)
    )


def _propose(fn_record: dict, passes, days: int) -> Optional[dict[str, Any]]:
    fn = fn_record["function"]
    rows = fn_record["rows"]
    current_row = next((r for r in rows if r["current"]), None)
    # An unknown class is not a class to compare against: nothing is nearer.
    if current_row is None or current_row["residency"] == "unknown":
        return None
    cur = _evidence(current_row, fn) or {**current_row, "kind": "none"}
    held = []
    for row in rows:
        if (
            row["current"]
            or not row["configured"]
            or model_record.class_rank(row["residency"])
            > model_record.class_rank(current_row["residency"])
        ):
            continue
        cand = _evidence(row, fn)
        if cand is None or worse_on(cand, cur, fn) or not passes(row["provider_type"]):
            continue
        cost, cur_cost, secs, cur_secs = _spend(cand, cur)
        nearer = model_record.class_rank(row["residency"]) < model_record.class_rank(
            current_row["residency"]
        )
        beats = worse_on(cur, cand, fn)
        reasons = (
            (["a nearer provider class"] if nearer else [])
            + (["lower cost per case"] if _less(cost, cur_cost) else [])
            + (["less time per case"] if _less(secs, cur_secs) else [])
        )
        order = (
            not beats,
            model_record.class_rank(row["residency"]),
            cost if cost is not None else float("inf"),
            secs if secs is not None else float("inf"),
        )
        held.append((order, cand, beats, reasons, (cost, cur_cost, secs, cur_secs)))
    held.sort(key=lambda h: h[0])
    for _, cand, beats, reasons, spend in held:
        # Only the preferred candidate is weighed for a gain; one passed over for
        # its preview hands on to the next.
        if not beats and not reasons:
            return None
        preview = _preview(fn, cand)
        if preview is None:
            continue
        return _proposal(fn, cur, cand, beats, reasons, spend, preview, days)
    return None


def _preview(fn: str, cand: dict) -> Optional[str]:
    """What the preview says, or None when it drops an Act workflow the current
    model holds, or cannot be made."""
    from core.response import ceiling

    try:
        preview = ceiling.preview_model_change(fn, cand["provider_id"], cand["model"])
    except Exception:  # noqa: BLE001 - not judged is not suggested
        logger.exception("model check: no preview for %s", cand["model"])
        return None
    drops = [w for w in preview["workflows"] if w.get("outcome") == "drop"]
    if not preview["moves"]:
        return "Autonomy: the investigation model does not move, so no Act workflow is judged"
    if drops:
        failing = _current_fails(drops)
        if failing is None or any(w["workflow_id"] not in failing for w in drops):
            return None
        names = ", ".join(w["workflow_id"] for w in drops)
        return (
            f"Autonomy: {names} would move to Assist, and the current model "
            "already fails the floor there"
        )
    kept = sum(1 for w in preview["workflows"] if w.get("outcome") == "keep")
    return (
        f"Autonomy: no Act workflow moves to Assist ({kept} keep Act)"
        if kept
        else "Autonomy: no Act workflow moves to Assist"
    )


def _current_fails(drops: list[dict]) -> Optional[set[str]]:
    """The dropped workflows whose current model fails the floor on its own record."""
    from core.response import ceiling
    from core.storage.unit_of_work import unit_of_work

    stored = ceiling.try_read_stored_ceiling()
    if stored is None:
        return None
    with unit_of_work() as session:
        tallies, window_end = ceiling.agreement_by_workflow(session)
        # Each current model's own newest replay, as judge_model_change reads it.
        replays = {
            m: ceiling._latest_replay(session, m)
            for m in {w.get("from_model") for w in drops}
            if m
        }
    out = set()
    for w in drops:
        replay = replays.get(w.get("from_model"))
        entry = stored[0].workflows.get(w["workflow_id"]) or {}
        keeps, _, _ = ceiling._verdict(
            w["workflow_id"],
            entry.get("floor"),
            w.get("from_model"),
            tallies,
            replay,
            window_end,
        )
        if not keeps:
            out.add(w["workflow_id"])
    return out


def _name(row: dict) -> str:
    return f"{row['provider_id']}/{row['model']}"


def _of(rate: Optional[dict]) -> str:
    if not rate:
        return "none"
    return f"{rate['count']} of {rate['of']} · {rate['rate']:.0%}"


def _effect(now: Optional[dict], then: Optional[dict], higher_is_better: bool) -> str:
    good, bad = (then, now) if higher_is_better else (now, then)
    if _above(good, bad):
        return "better"
    if _above(bad, good):
        return "worse"
    return "same"


def _money(v: Optional[float]) -> str:
    return "not measured" if v is None else f"${v:.4f}"


def _secs(v: Optional[float]) -> str:
    return "not measured" if v is None else f"{v:.1f}s"


def _proposal(fn, cur, cand, beats, reasons, spend, preview, days) -> dict[str, Any]:
    cost, cur_cost, secs, cur_secs = spend
    sample = "replay" if cand["kind"] == "replay" else "live"
    why = (
        f"{cand['model']} on {cand['provider_id']} holds the {fn} work on "
        f"{cand['cases']} {sample} cases"
    )
    if beats:
        why += f", and {cur['model']} is clearly worse on {', '.join(beats)}"
    if reasons:
        why += f", with {' and '.join(reasons)}"
    rows = []
    if fn == "triage":
        rows += [
            {
                "label": "Missed attacks",
                "now": _of(cur["missed"]),
                "next": _of(cand["missed"]),
                "effect": _effect(cur["missed"], cand["missed"], False),
            },
            {
                "label": "False alarms",
                "now": _of(cur["false_alarms"]),
                "next": _of(cand["false_alarms"]),
                "effect": _effect(cur["false_alarms"], cand["false_alarms"], False),
            },
        ]
    else:
        rows += [
            {
                "label": "Agreement with people",
                "now": _of(cur["agreement"]),
                "next": _of(cand["agreement"]),
                "effect": _effect(cur["agreement"], cand["agreement"], True),
            },
            {
                "label": "False closes",
                "now": _of(cur["false_closes"]),
                "next": _of(cand["false_closes"]),
                "effect": _effect(cur["false_closes"], cand["false_closes"], False),
            },
        ]
        mine = {f["kind"]: f for f in cand["flags"]}
        for f in cur["flags"]:
            other = mine.get(f["kind"])
            if other is None:
                continue
            for flag in run_judge.APPLIES[f["kind"]]:
                a, b = _stats(f), _stats(other)
                rows.append(
                    {
                        "label": f"{run_judge.KIND_LABELS[f['kind']]} · "
                        f"{run_judge.LABELS[flag].lower()}",
                        "now": f"{a[flag]} of {a['runs']}",
                        "next": f"{b[flag]} of {b['runs']}",
                        "effect": (
                            "better"
                            if run_judge._gap(a, b, flag)
                            else "worse" if run_judge._gap(b, a, flag) else "same"
                        ),
                    }
                )
    rows += [
        {
            "label": "Provider class",
            "now": CLASS_WORDS.get(cur["residency"], cur["residency"]),
            "next": CLASS_WORDS.get(cand["residency"], cand["residency"]),
            "effect": (
                "better"
                if model_record.class_rank(cand["residency"])
                < model_record.class_rank(cur["residency"])
                else "same"
            ),
        },
        {
            "label": "Cost per case",
            "now": _money(cur_cost),
            "next": _money(cost),
            "effect": (
                "better"
                if _less(cost, cur_cost)
                else "worse" if _less(cur_cost, cost) else "same"
            ),
        },
        {
            "label": "Model time per case",
            "now": _secs(cur_secs),
            "next": _secs(secs),
            "effect": (
                "better"
                if _less(secs, cur_secs)
                else "worse" if _less(cur_secs, secs) else "same"
            ),
        },
    ]
    unit = "findings judged" if fn == "triage" else "scored closes"
    differ = (cand.get("replay") or {}).get("false_close_cases") or []
    if cand["kind"] == "replay":
        # Only Cases that name no reader: every reader of the page sees the card.
        shown = model_record.open_cases({e["case_id"] for e in differ})
        table_rows = [
            [
                {"text": e["case_id"]},
                {"text": str(e.get("closure_category") or "")},
                {"text": str(e.get("disposition") or "")},
            ]
            for e in differ
            if e["case_id"] in shown
        ]
        left = len(differ) - len(table_rows)
        foot = (
            f"{cand['model']} dismissed these Cases on replay; a person closed each "
            "as real"
            if differ
            else f"On replay {cand['model']} dismissed no Case a person closed as real"
        ) + (f"; {left} restricted Cases are not named" if left else "")
    else:
        table_rows = []
        foot = (
            f"Each {'finding' if fn == 'triage' else 'Case'} is counted under the one "
            "model that answered it, so none has both models' answers; the "
            "measures compare each model's own cases"
        )
    plain = (
        f"Over the last {days} days {cand['model']} was not clearly worse than "
        f"{cur['model']} on any measure both have enough cases for. Clearly worse "
        "means the Wilson bounds do not overlap, or for run flags the run judge's "
        "gap. The check prefers a nearer provider class, then lower cost, then less "
        "time, and asks for a 10% margin on cost or time. Applying it needs "
        "platform.write; the follow-up counts any model incident Medic opens "
        "after it against the change."
    )
    return {
        "fn": fn,
        "key": f"model.{fn}",
        "verb": "Change",
        "from_value": _name(cur),
        "to_value": _name(cand),
        "widens_autonomy": False,
        "card": {
            "why": why,
            "evidence": f"{cur['cases']} and {cand['cases']} {unit} · {days} days",
            "replay": preview,
            "check": None,
            "plain_words": plain,
            "table": {
                "title": "Cases where the two models differ",
                "columns": [
                    {"label": "Case", "kind": "case"},
                    {"label": "Closed as", "kind": "text"},
                    {"label": f"{cand['model']} said", "kind": "text"},
                ],
                "rows": table_rows,
                "foot": foot,
            },
            "replay_title": f"{_name(cur)} → {_name(cand)}",
            "replay_rows": rows,
        },
    }
