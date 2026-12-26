"""Business value in the Proof Report, from figures Vigil measures.

Stored at ``evidence["proof.value"]``. Nothing is typed in and nothing is
projected. Four figures:

- (a) work taken off the team: alerts Vigil resolved with no person touching
  them, as a count and a share of the alerts it received, triage and Cases
  apart. The classifier and the shares are ``production_alerts``'s.
- (d) cost per alert: investigation runs and triage calls in the window over
  alerts given a first verdict in it. Runs are ``production_spend``'s; calls are
  the Settings spend panel's own classes (``analytics_service``).

The window is the declared Production Start to the run's end. With no start it
is the latest frozen Parallel Run's, named; with neither, "not in production
yet". A failed read is "not checked"; the other modules still complete.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any, Optional

from core.auth.permissions import missing_permission
from core.ingestion.sample_alerts import PRACTICE_SOURCES, is_practice_source
from core.reporting import parallel_run
from core.reporting.analytics_service import get_calls_served
from core.reporting.checks import NOT_IN_PRODUCTION
from core.reporting.day1 import _parse
from core.reporting.model_price import is_local, model_price
from core.reporting.production_alerts import _share, _span, classified
from core.reporting.production_spend import (
    _gather,
    _investigations,
    _reason,
    _Run,
    classify,
)
from core.storage.models import Finding
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

_CHUNK = 5000
_BASIS = "all alerts Vigil received in the window, without sample, probe and restricted-Case alerts"
_TRIAGE_DEF = (
    "Alerts the agent marked as noise at triage. A person's dismissal in the console"
    " is not counted. A dismissal with no recorded marker is not claimed either."
)
_CASES_DEF = (
    "Alerts on a Case one of Vigil's own workflow runs closed. A close from chat,"
    " with an API token, by an outside MCP client or the local account, or one whose"
    " closer was not recorded (a Case with no closure record included), is not Vigil's."
)
_TOTAL_DEF = (
    "Dismissed at triage by the agent, plus on a Case one of Vigil's own runs closed."
)
_LEFT_OUT = (
    ("restricted", "Restricted cases", "On a Case that names a reader."),
    ("sample", "Sample alerts", "Vigil's sample alerts."),
    ("probe", "Probe alerts", "Vigil's known-answer probes."),
)
_LABEL = "Spend per alert"
_COST_DEF = (
    "Alert work in the window over the alerts given a first verdict in the window,"
    " without sample and probe alerts: investigation runs by when they were created"
    " and triage calls by when they were made. It is not paired alert by alert, so a"
    " triage call that gave no verdict, or on an alert first given a verdict outside"
    " the window, counts. Dollars come only from runs where every call is priced and"
    " from priced calls."
)
_FLOOR = (
    "Left out: runs and calls with no dollar figure; hunts, chat, insights and other"
    " callers, which are not alert work and stay in the Spend section; calls with no"
    " recorded caller, which are not counted as triage; triage calls and"
    " investigations whose alert can't be found."
)
_NO_RUN = "No Parallel Run has been paired, so this is not measured."
_SPEED_DEF = (
    "Speed on the same alerts: the analysts' close over Vigil's close of the same"
    " alert, from the Parallel Run's pairing. Only two closes are compared, never an"
    " approximate one and never a first verdict."
)
_UNREACHED_DEF = (
    "Alerts the old process had not reached: paired alerts whose analysts' ticket was"
    " still open at the cut-off, or closed after it, and which Vigil had already given a verdict."
)
_READ_FAILED = "not checked: could not read this figure."
_CALLS_FAILED = "not checked: could not read the calls recorded outside runs."


def value(
    started_at: Optional[str], window_end: datetime, pairing: Any = None
) -> dict[str, Any]:
    """The body stored at ``evidence["proof.value"]``.

    ``pairing`` is the stored ``proof.pairing`` body of the same report: its two
    lines are read from it, not worked out again.
    """
    try:
        window = _window(started_at, window_end)
        if window is None:
            return {"not_checked": NOT_IN_PRODUCTION}
        start, end, name, run_id = window
        if end < start:
            return {"not_checked": "not checked: the window ends before it starts."}
        span = {**_span(start, end), "window_name": name}
        return {
            "window": {
                "start": span["window_start"],
                "end": span["window_end"],
                "length": span["window_length"],
                "name": name,
                "parallel_run": run_id,
            },
            "taken_off": _guard(_taken_off, start, end, span),
            "cost": _guard(_cost, start, end, span),
            "paired": _paired(pairing),
        }
    except Exception as exc:  # noqa: BLE001 - the other modules still complete
        logger.error("Proof Report could not read value: %s", type(exc).__name__)
        return {
            "not_checked": f"not checked: could not read business value ({type(exc).__name__})."
        }


def _paired(pairing: Any) -> dict[str, Any]:
    """Speed on the same alerts, and the alerts the old process had not reached: one
    entry per frozen run with tickets, each with its own window, never pooled."""
    runs = pairing.get("runs") if isinstance(pairing, dict) else None
    if not isinstance(runs, list):
        note = (
            pairing.get("not_checked")
            if isinstance(pairing, dict) and pairing.get("not_checked")
            else _NO_RUN
        )
        return {"none": note, "runs": []}
    entries = [
        _entry(r)
        for r in runs
        if isinstance(r, dict)
        and r.get("frozen_at")
        and isinstance(r.get("tickets"), dict)
    ]
    out: dict[str, Any] = {"runs": entries}
    if pairing.get("none_since"):
        # No run froze since the last report: the pairing's own note, in both lines.
        out["none_since"] = pairing["none_since"]
    elif not entries:
        out["none"] = _NO_RUN
    return out


def _entry(run: dict) -> dict[str, Any]:
    time = run.get("time") if isinstance(run.get("time"), dict) else {}
    speed = time.get("speed")
    return {
        "run_id": run.get("run_id"),
        "window": run.get("window"),
        "speed": (
            {"definition": _SPEED_DEF, "pools": speed}
            if isinstance(speed, dict)
            else {"none": time.get("not_checked") or _READ_FAILED}
        ),
        "unreached": {
            "definition": _UNREACHED_DEF,
            "count": run.get("open_with_verdict") or 0,
        },
    }


def present(user_id: str, stored: Any) -> Any:
    """A reader without ``cases.read`` gets each run's speed line without the Case pool."""
    paired = stored.get("paired") if isinstance(stored, dict) else None
    if not isinstance(paired, dict):
        return stored
    # A record written before #5500 holds one run's lines at the top.
    runs = paired.get("runs") if isinstance(paired.get("runs"), list) else [paired]
    if not any(_has_cases(r) for r in runs):
        return stored
    with unit_of_work() as session:
        if missing_permission(user_id, "cases.read", session) is None:
            return stored
    shown = [_without_cases(r) if _has_cases(r) else r for r in runs]
    if isinstance(paired.get("runs"), list):
        return {**stored, "paired": {**paired, "runs": shown}}
    return {**stored, "paired": shown[0]}


def _has_cases(entry: Any) -> bool:
    speed = entry.get("speed") if isinstance(entry, dict) else None
    pools = speed.get("pools") if isinstance(speed, dict) else None
    return isinstance(pools, dict) and "cases" in pools


def _without_cases(entry: dict) -> dict:
    speed = entry["speed"]
    return {
        **entry,
        "speed": {
            **speed,
            "pools": {k: v for k, v in speed["pools"].items() if k != "cases"},
            "cases_note": "Cases closed by Vigil alone need cases.read.",
        },
    }


def _guard(figure: Any, *args: Any) -> dict[str, Any]:
    try:
        return figure(*args)
    except Exception as exc:  # noqa: BLE001 - one figure, not the section
        logger.error("Proof Report value figure failed: %s", type(exc).__name__)
        return {"not_checked": _READ_FAILED}


def _window(
    started_at: Optional[str], window_end: datetime
) -> Optional[tuple[datetime, datetime, str, Optional[str]]]:
    """``(start, end, name, run_id)``. A declared start wins over a frozen run."""
    start, end = _parse(started_at), _parse(window_end)
    if start is not None and end is not None:
        return start, end, "since Production Start", None
    run = parallel_run.latest_frozen()
    if run is None:
        return None
    start, end = _parse(run["started_at"]), _parse(run["planned_end"])
    if start is None or end is None:
        return None
    return start, end, "the latest frozen Parallel Run", run["run_id"]


def _figure(
    label: str, definition: str, k: int, n: int, span: dict[str, str]
) -> dict[str, Any]:
    return {
        **_share(k, n),
        "label": label,
        "definition": f"{definition} Share of {_BASIS}.",
        **span,
    }


def _taken_off(start: datetime, end: datetime, span: dict[str, str]) -> dict[str, Any]:
    counted, left, states = classified(start, end)
    ids = [finding_id for _source, finding_id in counted]
    dismissed = [i for i in ids if states.get(i, ("waiting", None))[0] == "dismissed"]
    kinds = _mark_kinds(dismissed)
    by_agent = sum(1 for i in dismissed if kinds.get(i) == "agent")
    by_person = sum(1 for i in dismissed if kinds.get(i) == "analyst")
    unrecorded = len(dismissed) - by_agent - by_person
    on_cases = sum(
        1 for i in ids if states.get(i, ("waiting", None))[0] == "resolved_auto"
    )
    n = len(ids)
    return {
        "received": n,
        "triage": _figure("Dismissed at triage", _TRIAGE_DEF, by_agent, n, span),
        "cases": _figure(
            "On a Case Vigil's own runs closed", _CASES_DEF, on_cases, n, span
        ),
        "total": _figure(
            "Resolved with no person touching them",
            _TOTAL_DEF,
            by_agent + on_cases,
            n,
            span,
        ),
        "dismissed_by_person": by_person,
        "dismissed_unrecorded": unrecorded,
        "left_out": [
            {
                "key": key,
                "label": label,
                "count": sum(counter[key] for counter in left.values()),
                "definition": definition,
            }
            for key, label, definition in _LEFT_OUT
        ],
    }


def _mark_kinds(finding_ids: list[str]) -> dict[str, Optional[str]]:
    kinds: dict[str, Optional[str]] = {}
    with unit_of_work() as session:
        for at in range(0, len(finding_ids), _CHUNK):
            rows = session.query(
                Finding.finding_id, Finding.noise_marked_by_kind
            ).filter(Finding.finding_id.in_(finding_ids[at : at + _CHUNK]))
            kinds.update(rows)
    return kinds


def _synthetic(ids: list[str]) -> dict[str, bool]:
    """Each alert found, True when it is a sample or probe alert. A deleted one is absent."""
    found: dict[str, bool] = {}
    with unit_of_work() as session:
        for at in range(0, len(ids), _CHUNK):
            rows = session.query(Finding.finding_id, Finding.data_source).filter(
                Finding.finding_id.in_(ids[at : at + _CHUNK])
            )
            found.update((fid, is_practice_source(source)) for fid, source in rows)
    return found


def _alert_id(served: Optional[str]) -> Optional[str]:
    """The alert a triage call served: ``finding:<id>``."""
    return (
        served[len("finding:") :] if served and served.startswith("finding:") else None
    )


def _alert_work(
    runs: list[_Run], start: datetime, end: datetime
) -> tuple[list[_Run], int, dict[str, int]]:
    """The runs and triage calls that count, by one rule: work done for sample or
    probe alerts is out; work whose alerts can't be found is out and counted."""
    with unit_of_work() as session:
        served = get_calls_served(session, "triage", start, end)
    named = {i for run in runs for i in run.triggers}
    ids = {row["served"]: _alert_id(row["served"]) for row in served}
    found = _synthetic(list(named | {i for i in ids.values() if i}))
    kept: list[_Run] = []
    unfound_runs = 0
    for run in runs:
        states = [found.get(i) for i in run.triggers]
        if not states or False in states:
            kept.append(run)
        elif None in states:
            unfound_runs += 1
    triage = dict.fromkeys(
        (
            "calls",
            "priced_calls",
            "unpriced_calls",
            "uncosted_failed_calls",
            "unfound_calls",
        ),
        0,
    )
    triage["cost_usd"] = 0.0
    for row in served:
        fid = ids[row["served"]]
        if fid not in found:
            triage["unfound_calls"] += row["calls"]
        elif not found[fid]:
            for key in (
                "calls",
                "priced_calls",
                "unpriced_calls",
                "uncosted_failed_calls",
            ):
                triage[key] += row[key]
            triage["cost_usd"] += row["cost_usd"]
    return kept, unfound_runs, triage


def _cost(start: datetime, end: datetime, span: dict[str, str]) -> dict[str, Any]:
    with unit_of_work() as session:
        runs = _investigations(session, start, end)
        alerts = int(
            session.query(Finding.finding_id)
            .filter(
                Finding.first_verdict_at >= start,
                Finding.first_verdict_at <= end,
                Finding.data_source.notin_(PRACTICE_SOURCES),
            )
            .count()
        )
        source, provider_type = model_price(session)
    base = {
        "label": _LABEL,
        "definition": _COST_DEF,
        "floor": _FLOOR,
        "alerts": alerts,
        **span,
    }
    try:
        runs, unfound_runs, triage = _alert_work(runs, start, end)
    except (
        Exception
    ) as exc:  # noqa: BLE001 - this figure only; the other figure completes
        logger.error("Proof Report value could not read calls: %s", type(exc).__name__)
        return {**base, "not_checked": _CALLS_FAILED}
    try:
        results = asyncio.run(_gather([run.run_id for run in runs if run.run_id]))
    except Exception as exc:  # noqa: BLE001 - the agent layer, not the other figure
        logger.error("Proof Report value could not read spend: %s", type(exc).__name__)
        return {**base, "not_checked": _reason(exc)}
    errors = [item for item in results if isinstance(item, Exception)]
    if results and len(errors) == len(results):
        return {**base, "not_checked": _reason(errors[0])}
    priced, unpriced, partial, no_calls, unread = classify(runs, results)
    rows = priced + unpriced + partial
    walls = [row["wall_ms"] for row in rows if isinstance(row.get("wall_ms"), int)]
    zero = source == "zero"
    body: dict[str, Any] = {
        **base,
        "runs": len(rows),
        # every counted call: the runs' and the triage calls', failed and stopped too
        "calls": sum(int(row["calls"]) for row in rows) + triage["calls"],
        "wall_ms": sum(walls) if walls else None,
        "wall_recorded": len(walls),
        "wall_unrecorded": len(rows) - len(walls),
        "priced_runs": len(priced),
        "unpriced_runs": len(unpriced) + len(partial),
        "no_calls": no_calls,
        "unread": unread,
        "triage_calls": triage["calls"],
        "priced_triage_calls": triage["priced_calls"],
        "unpriced_triage_calls": triage["unpriced_calls"],
        "uncosted_failed_triage_calls": triage["uncosted_failed_calls"],
        "unfound_triage_calls": triage["unfound_calls"],
        "unfound_runs": unfound_runs,
        "dollars": (
            round(sum(float(row["cost_usd"]) for row in priced) + triage["cost_usd"], 4)
            if priced or triage["priced_calls"]
            else None
        ),
        "priced_at_zero": zero,
        "local_model": zero and is_local(provider_type),
    }
    return body
