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
  ``GAP`` and ``GAP_RUNS`` (live runs only: a replay records no flags); must
  use case scenario expectations not held, by the same gap with no floor, on
  the scenarios both sides' kept comparison results ran to passed or failed.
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

MUSTS = "must scenario expectations"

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
    musts = _musts(a, b)
    if musts and run_judge._gap(musts[0], musts[1], "unheld"):
        out.append(MUSTS)
    mine = {f["kind"]: f for f in a["flags"]}
    for f in b["flags"]:
        kind, x = f["kind"], mine.get(f["kind"])
        if x is None or min(x["runs"], f["runs"]) < run_judge.FLOOR:
            continue
        if run_judge._clearly_worse(_stats(x), _stats(f), kind):
            out.append(f"{run_judge.KIND_LABELS[kind].lower()} flags")
    return out


def _scenarios(row: dict) -> list:
    """The scenarios of the kept result a row is judged on: an effort side's own,
    else its model's newest kept result."""
    if "scenarios" in row:
        return row["scenarios"] or []
    return (row.get("replay") or {}).get("scenarios") or []


def _words(e: dict) -> str:
    what = e.get("tool") or ", ".join(e.get("in") or e.get("with") or ())
    return f"{e.get('kind') or 'expectation'} {what}".strip()


def _musts(a: dict, b: dict) -> Optional[tuple[dict, dict, list]]:
    """Unheld must expectations on the scenarios both ran to an outcome, as run
    judge stats for ``a`` and ``b``, and the scenarios where they differ as
    (scenario, a's unheld, b's unheld). None when either side counts none."""
    sides = [
        {
            s["scenario"]: s
            for s in _scenarios(r)
            if s.get("scenario") and s.get("outcome") in model_record.RAN
        }
        for r in (a, b)
    ]
    stats = [{"runs": 0, "unheld": 0}, {"runs": 0, "unheld": 0}]
    differ = []
    for sid in (sid for sid in sides[0] if sid in sides[1]):
        unheld = []
        for n, side in enumerate(sides):
            musts = [
                e
                for e in side[sid].get("expectations") or ()
                if e.get("mark") == "must"
            ]
            unheld.append(sorted(_words(e) for e in musts if not e.get("held")))
            stats[n]["runs"] += len(musts)
            stats[n]["unheld"] += len(unheld[-1])
        if unheld[0] != unheld[1]:
            differ.append((sid, *unheld))
    if not stats[0]["runs"] or not stats[1]["runs"]:
        return None
    return stats[0], stats[1], differ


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
    if fn == "investigation":
        held += _efforts(current_row)
    held.sort(key=lambda h: h[0])
    for _, cand, beats, reasons, spend in held:
        # Only the preferred candidate is weighed for a gain; one passed over for
        # its preview hands on to the next.
        if not beats and not reasons:
            return None
        preview = _preview(fn, cand)
        if preview is None:
            continue
        base = cand.get("base", cur)
        return _proposal(fn, base, cand, beats, reasons, spend, preview, days)
    return None


def _efforts(current_row: dict) -> list[tuple]:
    """The current investigation model at another effort, each judged on the
    cases it and a kept result at the current effort both replayed, in the
    shape ``_propose`` ranks. None without a kept result at the current effort:
    live spend records no effort, so nothing live stands in for it."""
    from fastapi import HTTPException

    from core.auth.permissions import builtin_reader
    from core.llm.target import resolve_effort
    from core.reporting.investigation_replay import compare_results
    from core.storage.unit_of_work import unit_of_work

    effort = resolve_effort("investigation")
    pair = (current_row["provider_id"], current_row["model"])
    out = []
    with unit_of_work() as session:
        kept = [
            p
            for p in model_record.kept(session)
            if (p["provider_id"], p["model_id"]) == pair
        ]
        base = next((p for p in kept if p["effort"] == effort), None)
        for p in kept if base else ():
            if p is base:
                continue
            try:
                # Every case counts in the figures, read as Vigil's own work; the
                # card names none of them.
                with builtin_reader():
                    read = compare_results(session, [base["id"], p["id"]])
            except HTTPException as exc:  # gone since read: not judged
                logger.info("model check: effort %s not compared: %s", p["effort"], exc)
                continue
            held = _effort(current_row, effort, read)
            if held is not None:
                out.append(held)
    return out


def _effort(current_row: dict, effort: Optional[str], read: dict) -> Optional[tuple]:
    """One effort candidate from ``compare_results``' read of (current, other)."""
    from core.model_assignment import with_effort
    from core.reporting.investigation_replay import _OUTCOMES

    (a, b), pair = read["results"], read["pairs"][0]
    total, ids = pair["total"], (a["id"], b["id"])
    if min(total["a"]["scored"], total["b"]["scored"]) < model_record.FLOOR:
        return None
    # A stated difference names the higher side; agreement up is better,
    # false closes up worse.
    parts = [("agreement with people", total["agreement"], ids)]
    parts += [
        (f"agreement on {wf}", part["agreement"], ids)
        for wf, part in pair["by_workflow"].items()
    ]
    parts.append(("false closes", total["false_close"], ids[::-1]))
    worse = [w for w, d, (good, bad) in parts if d["shown"] and d["higher"] == good]
    beats = [w for w, d, (good, bad) in parts if d["shown"] and d["higher"] == bad]
    # Must expectations on the scenarios both results ran, by the run judge's gap.
    musts = _musts({"scenarios": b["scenarios"]}, {"scenarios": a["scenarios"]})
    if musts and run_judge._gap(musts[0], musts[1], "unheld"):
        worse.append(MUSTS)
    if musts and run_judge._gap(musts[1], musts[0], "unheld"):
        beats.append(MUSTS)
    if worse:
        return None
    shared = set.intersection(
        *(
            {e["case_id"] for e in p["cases"] if e.get("outcome") in _OUTCOMES}
            for p in (a, b)
        )
    )

    def per_case(p: dict, key: str, scale: float) -> Optional[float]:
        got = [
            e[key] / scale
            for e in p["cases"]
            if e["case_id"] in shared and isinstance(e.get(key), (int, float))
        ]
        return round(sum(got) / len(got), 6) if got else None

    def side(p: dict, figures: dict) -> dict:
        return {
            **current_row,
            "kind": "effort",
            "effort": p["effort"],
            "result_id": p["id"],
            "old": p["old"],
            "cases": figures["scored"],
            "agreement": model_record._rate(figures["agreed"], figures["scored"]),
            "false_closes": model_record._rate(
                figures["false_closes"], figures["replayed"]
            ),
            "flags": [],
            "replay": None,
            "scenarios": p["scenarios"],
            "current": p is a,
        }

    cur, cand = side(a, total["a"]), side(b, total["b"])
    cand["base"] = cur
    cand["stated"] = {
        "agreement": "better" if "agreement with people" in beats else "same",
        "false_closes": "better" if "false closes" in beats else "same",
    }
    cur["value"] = with_effort(_name(current_row), effort)
    cand["value"] = with_effort(_name(current_row), b["effort"])
    cost, cur_cost = per_case(b, "cost_usd", 1), per_case(a, "cost_usd", 1)
    secs, cur_secs = per_case(b, "duration_ms", 1000), per_case(a, "duration_ms", 1000)
    reasons = (["lower cost per case"] if _less(cost, cur_cost) else []) + (
        ["less time per case"] if _less(secs, cur_secs) else []
    )
    # One with nothing to gain must not rank ahead of a model card that has.
    if not beats and not reasons:
        return None
    order = (
        not beats,
        model_record.class_rank(current_row["residency"]),
        cost if cost is not None else float("inf"),
        secs if secs is not None else float("inf"),
    )
    return order, cand, beats, reasons, (cost, cur_cost, secs, cur_secs)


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
    return row.get("value") or f"{row['provider_id']}/{row['model']}"


def _results(cur: dict, cand: dict) -> list[tuple[int, list[str]]]:
    """The comparison results the card rests on, with why each is old."""
    out = []
    # A live row rests on its kept result too when its scenarios were compared.
    scenarios = _musts(cur, cand) is not None
    for row in (cur, cand):
        if row["kind"] == "effort":
            out.append((row["result_id"], row["old"]))
        elif row["kind"] == "replay" or (scenarios and row.get("replay")):
            out.append((row["replay"]["result_id"], row["replay"]["old"]))
    return out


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


def _prediction(fn: str, cur: dict, cand: dict) -> dict[str, Any]:
    """The card's prediction, from the rates its replay rows show. Only triage's
    are counted by the follow-up's own rule (``followup.triage_judged``)."""
    if fn != "triage":
        return {
            "prediction": None,
            "no_prediction": "False closes and spend are counted by another rule "
            "than the follow-up's, so it could not check a prediction",
        }
    measures = [
        {
            "measure": measure,
            "now": cur[field]["rate"],
            "predicted": cand[field]["rate"],
            "examples_now": cur[field]["of"],
            "examples": cand[field]["of"],
        }
        for measure, field in (
            ("missed_attacks", "missed"),
            ("false_alarms", "false_alarms"),
        )
        if cur.get(field) and cand.get(field)
    ]
    if not measures:
        return {
            "prediction": None,
            "no_prediction": "One of the two models has no judged findings to rate",
        }
    return {"prediction": measures, "no_prediction": None}


def _proposal(fn, cur, cand, beats, reasons, spend, preview, days) -> dict[str, Any]:
    cost, cur_cost, secs, cur_secs = spend
    effort = cand["kind"] == "effort"
    sample = "replay" if cand["kind"] == "replay" else "live"
    if effort:
        why = (
            f"{cand['model']} on {cand['provider_id']} at effort "
            f"{cand['effort'] or 'default'} holds the {fn} work on the "
            f"{cand['cases']} cases it and effort {cur['effort'] or 'default'} "
            "both replayed"
        )
        if beats:
            why += f", and effort {cur['effort'] or 'default'} is clearly worse on {', '.join(beats)}"
    else:
        why = (
            f"{cand['model']} on {cand['provider_id']} holds the {fn} work on "
            f"{cand['cases']} {sample} cases"
        )
        if beats:
            why += f", and {cur['model']} is clearly worse on {', '.join(beats)}"
    if reasons:
        why += f", with {' and '.join(reasons)}"
    results = _results(cur, cand)
    old = [f"result {i} {w}" for i, reasons_ in results for w in reasons_]
    if old:
        why += (
            f". The comparison evidence is old ({'; '.join(old)}), so Vigil "
            "won't apply it itself"
        )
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
                "effect": (
                    cand["stated"]["agreement"]
                    if effort
                    else _effect(cur["agreement"], cand["agreement"], True)
                ),
            },
            {
                "label": "False closes",
                "now": _of(cur["false_closes"]),
                "next": _of(cand["false_closes"]),
                "effect": (
                    cand["stated"]["false_closes"]
                    if effort
                    else _effect(cur["false_closes"], cand["false_closes"], False)
                ),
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
    musts = _musts(cur, cand) if fn == "investigation" else None
    if musts:
        now, then, differ = musts
        rows.append(
            {
                "label": "Must scenario expectations",
                "now": f"{now['unheld']} unheld of {now['runs']}",
                "next": f"{then['unheld']} unheld of {then['runs']}",
                "effect": (
                    "better"
                    if run_judge._gap(now, then, "unheld")
                    else "worse" if run_judge._gap(then, now, "unheld") else "same"
                ),
            }
        )
        # Each scenario where a must held on one side and not the other.
        rows += [
            {
                "label": sid,
                "now": "; ".join(x) or "all held",
                "next": "; ".join(y) or "all held",
                "effect": (
                    "better"
                    if len(y) < len(x)
                    else "worse" if len(y) > len(x) else "same"
                ),
            }
            for sid, x, y in differ
        ]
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
    if effort:
        table_rows = []
        foot = (
            f"Figures are on the cases both results replayed ({cur['cases']} and "
            f"{cand['cases']} scored), every Case counted; none is named here. "
            "Kept results shows them side by side"
        )
    elif cand["kind"] == "replay":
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
        f"Comparison results of {cand['model']} at two efforts, each kept within "
        f"the last {days} days, read side by side on the cases both replayed. "
        "Clearly worse means that read states a difference: both have 20 scored "
        "closes and the Wilson intervals do not overlap, or for must scenario "
        "expectations the run judge's gap on the scenarios both ran. Effort is suggested "
        "when it is clearly better, or 10% cheaper or faster per case and not "
        "clearly worse. Applying it writes the effort with the same provider and "
        "model, and keeps the fallback; it needs platform.write. Vigil never "
        "applies it itself on an old comparison result."
        if effort
        else f"Over the last {days} days {cand['model']} was not clearly worse than "
        f"{cur['model']} on any measure both have enough cases for. Clearly worse "
        "means the Wilson bounds do not overlap, or for run flags and must scenario "
        "expectations (on the scenarios both kept comparison results ran) the run "
        "judge's gap. The check prefers a nearer provider class, then lower cost, then less "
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
            "evidence_results": [i for i, _ in results],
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
            **_prediction(fn, cur, cand),
        },
    }
