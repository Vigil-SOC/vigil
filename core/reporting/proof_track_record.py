"""Each investigate workflow's autonomy track record, for the Proof Report.

Figures from the closures of the 30 days before the run, over the Cases a
report may show. Neither a check nor a gate: raising a workflow stays in
Settings. The record stores counts, not a case id or an account name.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Optional

from sqlalchemy.orm import Session

from core.detections.inventory.accurate import MIN_JUDGED
from core.reporting.analytics_service import _CLOSURE_VERDICTS, agent_agreement
from core.reporting.day1 import _iso, _parse
from core.reporting.production_agreement import _figure, _open_case, _restricted
from core.response.ceiling import (
    ACT,
    AGREEMENT_WINDOW,
    ASSIST,
    REVERSIBLE,
    investigation_model,
    model_tally,
    read_stored_ceiling,
    stored_act,
)
from core.response.config import applied_intent
from core.storage.unit_of_work import unit_of_work
from core.workflows.workflows_service import INVESTIGATE_RUN_KIND, WorkflowsService

logger = logging.getLogger(__name__)

_READ_FAILED = "not checked: could not read closures or the autonomy ceiling."
_NO_WINDOW = "not checked: the run has no window end."
_SAME_SIDE = (
    "share of scored closures where the investigation and the closure"
    " took the same side"
)
_ENOUGH = "not enough closes to judge"
_MEASURE = (
    "The words follow the agreement count over scored closes, with its range"
    f" from {MIN_JUDGED}. Under {MIN_JUDGED} scored closes nothing is judged."
    " A sampled false-close rate is not read here."
    " Each step's bands are the step-score bands stored when each run ended."
)
_BAND_SAME_SIDE = "closes at this step and band where the investigation and the closure took the same side"
_BANDS = ("high", "medium", "low")
_APART = ("unknown", "none", "unscored")
_NO_RUN = "No frozen Parallel Run was paired in this report."
_SETS = (
    {"where": "This report", "cases": "Cases that name no readers"},
    {"where": "Settings", "cases": "Cases the person viewing may read"},
    {"where": "A raise", "cases": "all Cases"},
)
# The Settings list leaves this investigate workflow out.
_LEFT_OUT = frozenset({"re-decision"})


def track_record(window_end: datetime, pairing: Any = None) -> dict[str, Any]:
    """The body stored at ``evidence["proof.track_record"]``.

    ``pairing`` is the stored ``proof.pairing`` body of the same report: each
    workflow's Parallel Run agreement is read from it, beside the tally, never in it.
    """
    end = _parse(window_end)
    if end is None:
        return {"not_checked": _NO_WINDOW}
    try:
        with unit_of_work() as session:
            return _record(session, end, pairing)
    except Exception as exc:  # noqa: BLE001 - this module only; the report continues
        logger.error("proof track record could not be read: %s", type(exc).__name__)
        return {"not_checked": _READ_FAILED}


def _paired_runs(pairing: Any) -> list[dict]:
    """The report's frozen runs with tickets, each with its per-workflow agreement."""
    runs = pairing.get("runs") if isinstance(pairing, dict) else None
    return [
        r
        for r in runs or []
        if isinstance(r, dict)
        and r.get("frozen_at")
        and isinstance(r.get("tickets"), dict)
    ]


def _parallel(pairing: Any) -> dict[str, Any]:
    """When the report pairs no frozen run: the one line saying so."""
    if isinstance(pairing, dict) and pairing.get("none_since"):
        return {"none_since": pairing["none_since"]}
    if isinstance(pairing, dict) and pairing.get("not_checked"):
        return {"none": pairing["not_checked"]}
    return {"none": _NO_RUN}


def _record(session: Session, end: datetime, pairing: Any) -> dict[str, Any]:
    start = end - AGREEMENT_WINDOW
    rows = list(session.execute(_CLOSURE_VERDICTS, {"start": start, "end": end}))
    dropped = _restricted(session, {row.case_id for row in rows})
    # Every reader: a case that names readers is left out. Not case_read_clause.
    scored = agent_agreement(session, start, end, readable=_open_case())
    tallies = {t["workflow_id"]: t for t in scored["by_workflow"]}
    model = investigation_model()
    stored, _found = read_stored_ceiling()
    managed = _managed()
    runs = _paired_runs(pairing)
    workflows = []
    for workflow in WorkflowsService().list_workflows():
        wid = workflow.get("id")
        if workflow.get("run_kind") != INVESTIGATE_RUN_KIND or wid in _LEFT_OUT:
            continue
        whole = tallies.get(wid)
        workflows.append(
            _workflow(
                wid,
                workflow.get("name") or wid,
                whole,
                model_tally(whole, model),
                stored,
                managed.get(wid),
                start,
                end,
            )
        )
        if runs:
            workflows[-1]["parallel_runs"] = [_run_entry(run, wid) for run in runs]
    return {
        "window_start": _iso(start),
        "window_end": _iso(end),
        "model": model,
        "restricted_left_out": dropped,
        "sets": list(_SETS),
        "measure": _MEASURE,
        # Kept apart from the 30-day tally; per workflow when a frozen run was paired.
        "parallel_run": None if runs else _parallel(pairing),
        "workflows": workflows,
    }


def _run_entry(run: dict, wid: str) -> dict[str, Any]:
    """One run's agreement on this workflow's Cases, with the run's own window."""
    tally = (run.get("by_workflow") or {}).get(wid)
    return {
        "run_id": run.get("run_id"),
        "window": run.get("window"),
        # None: the workflow had no paired Case in this run.
        "agreement": (
            tally
            if isinstance(tally, dict)
            and (tally.get("pairs") or tally.get("counted_apart"))
            else None
        ),
    }


def _managed() -> dict[str, str]:
    """Each workflow an INTENT.md manages, with where it is declared."""
    applied = applied_intent()
    if not applied.get("directory"):
        return {}
    return {
        key.split(".", 1)[1]: f"{meta.get('file')}:{meta.get('line')}"
        for key, meta in (applied.get("keys") or {}).items()
        if key.startswith("workflows.") and isinstance(meta, dict)
    }


def _workflow(
    wid: str,
    name: str,
    whole: Optional[dict],
    tally: Optional[dict],
    stored: Any,
    managed: Optional[str],
    start: datetime,
    end: datetime,
) -> dict[str, Any]:
    tally = tally or {}
    agreed = int(tally.get("agreed") or 0)
    scored = agreed + int(tally.get("disagreed") or 0)
    figure = _figure("Agreed", agreed, scored, _SAME_SIDE, start, end)
    entry = stored.workflows.get(wid)
    tier = ACT if stored_act(stored, REVERSIBLE, wid) else ASSIST
    out: dict[str, Any] = {
        "workflow_id": wid,
        "name": name,
        "tier": tier,
        "follows_fleet": entry is None,
        "managed_by": managed,
        "unattributed": int((whole or {}).get("unattributed") or 0),
        "figure": figure,
    }
    if tally:
        out["step_bands"], out["no_step"] = _step_bands(tally, start, end)
    if tier == ACT:
        out.update(_held(entry))
    elif scored < MIN_JUDGED:
        out["verdict"] = _ENOUGH
    else:
        out["lower_edge"] = figure["low"]
    return out


def _held(entry: Optional[dict]) -> dict[str, Any]:
    """An Act workflow's stored floor, and the record that keeps it there."""
    if not entry:
        return {"floor": None, "held_by": None, "replay_started_at": None}
    evidence = entry.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    source = evidence.get("source")
    return {
        "floor": entry.get("floor"),
        # "live" or "replay"; a raise stores neither, so it holds on its own record.
        "held_by": source if source in ("live", "replay") else "raise",
        "replay_started_at": (
            evidence.get("replay_started_at") if source == "replay" else None
        ),
    }


def _step_bands(
    tally: dict, start: datetime, end: datetime
) -> tuple[dict[str, Any], int]:
    """Per step, a figure per stored band and the counted-apart judged closes;
    and the judged closes whose run named no step."""
    out: dict[str, Any] = {}
    for step, bands in (tally.get("by_step_score") or {}).items():
        judged = {
            band: (int(c.get("agreed") or 0), int(c.get("disagreed") or 0))
            for band, c in bands.items()
        }
        out[step] = {
            "bands": {
                band: _figure(band, a, a + d, _BAND_SAME_SIDE, start, end)
                for band in _BANDS
                for a, d in [judged.get(band, (0, 0))]
            },
            "apart": {band: sum(judged.get(band, (0, 0))) for band in _APART},
        }
    no_step = tally.get("no_step") or {}
    return out, int(no_step.get("agreed") or 0) + int(no_step.get("disagreed") or 0)
