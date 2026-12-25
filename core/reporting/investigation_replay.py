"""Model comparison: replay person-determined cases on investigation candidates
(#4389, #6058).

A comparison is one row per candidate. Every candidate gets the same cases,
one candidate after another, and each row is written only while its own
candidate runs. Nothing replaces or deletes a row later. This module does not
change the model assignment.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from core.agents.projections import _headers, agent_route
from core.auth.permissions import case_read_clause
from core.cases.closure import closed_by_person, closure_says_real
from core.config import get_settings
from core.llm.cost.calls import CallQuote
from core.llm.defaults import EFFORT_LEVELS
from core.llm.router.router import call_row
from core.llm.target import route_profile
from core.reporting.analytics_service import (
    _CLOSURE_VERDICTS,
    _NOT_REAL,
    _REAL,
    _in_window,
    _wilson,
)
from core.reporting.production_agreement import _open_case
from core.response.ceiling import _SCORED, AGREEMENT_WINDOW
from core.storage.models import (
    Case,
    CaseClosureInfo,
    InvestigationReplay,
    LLMProviderConfig,
)
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow
from core.version import __version__
from core.workflows.playbook_resolver import DEFAULT_SPEND

logger = logging.getLogger(__name__)

# The same wall the agent resets an investigate run to
# (services/agent/core/spec.ts DEFAULT_BUDGETS.max_wall_ms).
WALL = timedelta(milliseconds=DEFAULT_SPEND["max_wall_ms"])
WALL_S = DEFAULT_SPEND["max_wall_ms"] / 1000
STALE = "no progress for one investigation wall budget"
CONCURRENCY = 2
# How often a paused candidate looks again; well inside WALL, so it never reads stale.
PAUSE_S = 15
LIVE = ("pending", "running")
MAX_CANDIDATES = 8
NO_CASES = "No closed cases were available."


@dataclass
class Candidate:
    provider_id: str
    model_id: str
    effort: Optional[str] = None
    baseline: bool = False


@dataclass
class Planned:
    """One candidate's row, as the driver needs it."""

    row_id: int
    provider_id: str
    provider_type: str
    model_id: str
    effort: Optional[str]


@dataclass
class Selected:
    case_id: str
    run_id: str
    workflow_id: str
    closure_category: str
    says_real: bool
    evidence_opened: Optional[bool]


@dataclass
class Tally:
    total: int
    replayed: int = 0
    skipped: int = 0
    false_closes: int = 0
    agreed: int = 0
    disagreed: int = 0
    abstained: int = 0
    cost_usd: float = 0.0
    false_close: list = field(default_factory=list)
    # One entry per finished case; kept on the top tally only.
    cases: list = field(default_factory=list)
    # Cases the agent never answered, and the first reason.
    errors: int = 0
    first_error: Optional[str] = None
    # Same counts per workflow id; their cost and lists go unused.
    by_workflow: dict[str, "Tally"] = field(default_factory=dict)
    # Shipped use case scenarios, as use_case_check._kept keeps them; top tally only.
    scenarios: list = field(default_factory=list)
    # Why the scenario part stopped short (the agent's harness failure), if it did.
    scenarios_reason: Optional[str] = None

    @classmethod
    def of(cls, cases: list["Selected"]) -> "Tally":
        tally = cls(total=len(cases))
        for case in cases:
            tally.by_workflow.setdefault(case.workflow_id, cls(total=0)).total += 1
        return tally


def _provider(db: Session, provider_id: str) -> LLMProviderConfig:
    # The same checks set_component_assignment makes.
    provider = db.get(LLMProviderConfig, provider_id)
    if provider is None:
        raise HTTPException(
            status_code=400, detail=f"provider not found: {provider_id}"
        )
    if not provider.is_active:
        raise HTTPException(
            status_code=400, detail=f"provider {provider_id} is not active"
        )
    return provider


def _sweep(db: Session, now: datetime) -> bool:
    """End a comparison that made no progress for one wall; True while one is live.

    A comparison's progress is the newest ``updated_at`` of any of its rows, so
    the instant between two candidates does not read as stale.
    """
    live = (
        db.query(InvestigationReplay)
        .filter(InvestigationReplay.status.in_(LIVE))
        .with_for_update()
        .all()
    )
    alive = False
    for cid in {row.comparison_id for row in live}:
        latest = db.scalar(
            select(func.max(InvestigationReplay.updated_at)).where(
                InvestigationReplay.comparison_id == cid
            )
        )
        if latest is not None and now - latest < WALL:
            alive = True
            continue
        for row in live:
            if row.comparison_id == cid:
                row.status = "failed" if row.status == "running" else "not_run"
                row.reason = STALE
                row.updated_at = now
    db.flush()
    return alive


def select_cases(db: Session, now: datetime) -> list[Selected]:
    """Person-determined closes in the agreement window, with the run agreement picks.

    Reads the shared agreement statement, so a Case opened from a re-check is left
    out as it is there. Closed in the window only (not merely sampled in it), and
    open cases only: the result is one row every platform.read holder sees.
    """
    start = now - AGREEMENT_WINDOW
    rows = [
        row
        for row in db.execute(_CLOSURE_VERDICTS, {"start": start, "end": now})
        if row.status == "closed"
        and row.run_id
        and _in_window(row.closed_at, start, now)
    ]
    if rows:
        open_ids = set(
            db.scalars(
                select(Case.case_id).where(
                    Case.case_id.in_({row.case_id for row in rows}), _open_case()
                )
            )
        )
        rows = sorted(
            (row for row in rows if row.case_id in open_ids),
            key=lambda row: row.case_id,
        )
    chosen: list[Selected] = []
    for row in rows:
        if not closed_by_person(row.close_channel):
            continue
        says_real = closure_says_real(row.closure_category)
        if says_real is None:
            continue
        chosen.append(
            Selected(
                case_id=row.case_id,
                run_id=str(row.run_id),
                workflow_id=row.workflow_id,
                closure_category=row.closure_category,
                says_real=says_real,
                evidence_opened=row.evidence_opened,
            )
        )
    return chosen


def _rates(tally: Tally) -> dict[str, Any]:
    false_rate = None
    false_low = None
    false_high = None
    if tally.replayed:
        false_rate = round(tally.false_closes / tally.replayed, 4)
        bounds = _wilson(tally.false_closes, tally.replayed)
        if bounds is not None:
            false_low, false_high = bounds
    scored = tally.agreed + tally.disagreed
    agreement = None
    agree_low = None
    agree_high = None
    if scored:
        agreement = round(tally.agreed / scored, 4)
        bounds = _wilson(tally.agreed, scored)
        if bounds is not None:
            agree_low, agree_high = bounds
    return {
        "replayed": tally.replayed,
        "skipped": tally.skipped,
        "false_closes": tally.false_closes,
        "false_close_rate": false_rate,
        "false_close_wilson_low": false_low,
        "false_close_wilson_high": false_high,
        "agreed": tally.agreed,
        "disagreed": tally.disagreed,
        "abstained": tally.abstained,
        "agreement_rate": agreement,
        "agreement_wilson_low": agree_low,
        "agreement_wilson_high": agree_high,
        "cost_usd": round(tally.cost_usd, 6),
        "false_close": list(tally.false_close),
        "cases": list(tally.cases),
        "by_workflow": {
            workflow_id: {
                "total": part.total,
                **{
                    k: v
                    for k, v in _rates(part).items()
                    if k not in ("cost_usd", "false_close", "cases", "by_workflow")
                },
            }
            for workflow_id, part in sorted(tally.by_workflow.items())
        },
    }


def payload_of(row: InvestigationReplay) -> dict[str, Any]:
    return {
        "id": row.id,
        "comparison_id": row.comparison_id,
        "status": row.status,
        "reason": row.reason,
        "provider_id": row.provider_id,
        "provider_type": row.provider_type,
        "provider_class": row.provider_class,
        "model_id": row.model_id,
        "effort": row.effort,
        "model_digest": row.model_digest,
        "vigil_version": row.vigil_version,
        "baseline": row.baseline,
        "started_by": row.started_by,
        "started_at": row.started_at.isoformat(),
        "updated_at": row.updated_at.isoformat(),
        "total": row.total,
        "replayed": row.replayed,
        "skipped": row.skipped,
        "false_closes": row.false_closes,
        "false_close_rate": row.false_close_rate,
        "false_close_wilson_low": row.false_close_wilson_low,
        "false_close_wilson_high": row.false_close_wilson_high,
        "agreed": row.agreed,
        "disagreed": row.disagreed,
        "abstained": row.abstained,
        "agreement_rate": row.agreement_rate,
        "agreement_wilson_low": row.agreement_wilson_low,
        "agreement_wilson_high": row.agreement_wilson_high,
        "cost_usd": row.cost_usd,
        "false_close": row.false_close or [],
        "by_workflow": row.by_workflow or {},
        "cases": row.cases or [],
        "scenarios": row.scenarios or [],
        "scenarios_reason": row.scenarios_reason,
        "cases_note": NO_CASES if row.total == 0 else None,
    }


def _apply(
    row: InvestigationReplay,
    tally: Tally,
    status: str,
    reason: Optional[str],
    now: datetime,
) -> None:
    rated = _rates(tally)
    row.status = status
    row.reason = reason
    row.updated_at = now
    for key, value in rated.items():
        setattr(row, key, value)
    row.scenarios = list(tally.scenarios)
    row.scenarios_reason = tally.scenarios_reason


def _candidates(db: Session, candidates: list[Candidate]) -> list[LLMProviderConfig]:
    if not candidates:
        raise HTTPException(status_code=400, detail="name at least one candidate")
    if len(candidates) > MAX_CANDIDATES:
        raise HTTPException(
            status_code=400, detail=f"at most {MAX_CANDIDATES} candidates"
        )
    if sum(1 for c in candidates if c.baseline) > 1:
        raise HTTPException(status_code=400, detail="at most one baseline")
    seen = set()
    for c in candidates:
        if c.effort is not None and c.effort not in EFFORT_LEVELS:
            raise HTTPException(
                status_code=400,
                detail=f"effort must be one of {', '.join(EFFORT_LEVELS)}",
            )
        key = (c.provider_id, c.model_id, c.effort)
        if key in seen:
            raise HTTPException(
                status_code=400, detail=f"{c.model_id} is named twice at one effort"
            )
        seen.add(key)
    return [_provider(db, c.provider_id) for c in candidates]


def begin(
    db: Session, candidates: list[Candidate], started_by: str
) -> tuple[dict[str, Any], list[Selected], list[Planned]]:
    """Validate, insert one pending row per candidate, and return the comparison
    payload plus the cases and candidates to run."""
    providers = _candidates(db, candidates)
    # Two starts at once: the second waits here and then sees the first's rows.
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('investigation_replay'))"))
    now = utcnow()
    if _sweep(db, now):
        raise HTTPException(status_code=409, detail="a comparison is already running")
    cases = select_cases(db, now)
    tally = Tally.of(cases)
    comparison_id = str(uuid.uuid4())
    rows = []
    for c, provider in zip(candidates, providers):
        row = InvestigationReplay(
            comparison_id=comparison_id,
            provider_id=c.provider_id,
            provider_type=provider.provider_type,
            model_id=c.model_id,
            effort=c.effort,
            baseline=c.baseline,
            vigil_version=__version__,
            started_by=started_by,
            started_at=now,
        )
        _apply(row, tally, "pending", None, now)
        row.total = tally.total
        db.add(row)
        rows.append(row)
    db.flush()
    planned = [
        Planned(r.id, r.provider_id, p.provider_type, r.model_id, r.effort)
        for r, p in zip(rows, providers)
    ]
    return _comparison(db, rows), cases, planned


def _readable(db: Session, payloads: list[dict[str, Any]]) -> None:
    """Drop the case-bearing entries this reader may not read, in place.

    A case restricted after the replay (or purged) is not named to a non-reader.
    """
    named = {
        entry.get("case_id")
        for p in payloads
        for key in ("false_close", "cases")
        for entry in p[key]
    }
    readable = (
        set(
            db.scalars(
                select(Case.case_id).where(Case.case_id.in_(named), case_read_clause())
            )
        )
        if named
        else set()
    )
    for p in payloads:
        for key in ("false_close", "cases"):
            p[key] = [e for e in p[key] if e.get("case_id") in readable]


def _comparison(db: Session, rows: list[InvestigationReplay]) -> dict[str, Any]:
    candidates = [payload_of(r) for r in rows]
    _readable(db, candidates)
    _mark_old(db, candidates)
    first = rows[0]
    return {
        "comparison_id": first.comparison_id,
        "started_by": first.started_by,
        "started_at": min(r.started_at for r in rows).isoformat(),
        "running": any(r.status in LIVE for r in rows),
        "candidates": candidates,
    }


def _rows(db: Session, comparison_id: str, lock: bool = False) -> list:
    query = (
        db.query(InvestigationReplay)
        .filter(InvestigationReplay.comparison_id == comparison_id)
        .order_by(InvestigationReplay.id)
    )
    rows = (query.with_for_update() if lock else query).all()
    if not rows:
        raise HTTPException(status_code=404, detail="no such comparison")
    return rows


def read_comparison(db: Session, comparison_id: str) -> dict[str, Any]:
    _sweep(db, utcnow())
    return _comparison(db, _rows(db, comparison_id))


def read_results(
    db: Session,
    model_id: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Kept results, newest first."""
    _sweep(db, utcnow())
    query = db.query(InvestigationReplay)
    if model_id:
        query = query.filter(InvestigationReplay.model_id == model_id)
    if status:
        query = query.filter(InvestigationReplay.status == status)
    rows = query.order_by(
        InvestigationReplay.started_at.desc(), InvestigationReplay.id.desc()
    ).limit(limit)
    payloads = [payload_of(r) for r in rows]
    _readable(db, payloads)
    _mark_old(db, payloads)
    return payloads


def _mark_old(db: Session, payloads: list[dict[str, Any]]) -> None:
    """Add ``old``: why each result no longer stands for its model, empty when it
    does. Computed on read from the kept rows; nothing is read live."""
    pairs = {(p["provider_id"], p["model_id"]) for p in payloads}
    digests: dict[tuple[str, str], list[tuple[int, str]]] = {}
    if pairs:
        held = db.execute(
            select(
                InvestigationReplay.id,
                InvestigationReplay.provider_id,
                InvestigationReplay.model_id,
                InvestigationReplay.model_digest,
            )
            .where(
                InvestigationReplay.model_digest.is_not(None),
                InvestigationReplay.model_id.in_({m for _, m in pairs}),
            )
            .order_by(InvestigationReplay.id)
        )
        for row_id, provider_id, model_id, digest in held:
            digests.setdefault((provider_id, model_id), []).append((row_id, digest))
    for p in payloads:
        old = []
        if p["vigil_version"] != __version__:
            old.append(f"recorded on Vigil {p['vigil_version'] or 'unknown'}")
        newer = [
            digest
            for row_id, digest in digests.get((p["provider_id"], p["model_id"]), [])
            if row_id > p["id"] and digest != p["model_digest"]
        ]
        if newer:
            old.append(f"a newer result has digest {newer[-1][:19]}")
        p["old"] = old


MAX_COMPARED = 8
_OUTCOMES = ("agreed", "disagreed", "abstained")


def _figures(entries: list[dict[str, Any]], false_ids: set[str]) -> dict[str, Any]:
    """Agreement and false-close figures over one side's entries on shared cases."""
    agreed = sum(1 for e in entries if e["outcome"] == "agreed")
    disagreed = sum(1 for e in entries if e["outcome"] == "disagreed")
    replayed = len(entries)
    false_closes = sum(1 for e in entries if e["case_id"] in false_ids)
    scored = agreed + disagreed
    agree = _wilson(agreed, scored)
    false = _wilson(false_closes, replayed)
    return {
        "replayed": replayed,
        "agreed": agreed,
        "disagreed": disagreed,
        "abstained": replayed - scored,
        "scored": scored,
        "agreement_rate": round(agreed / scored, 4) if scored else None,
        "agreement_wilson_low": agree[0] if agree else None,
        "agreement_wilson_high": agree[1] if agree else None,
        "false_closes": false_closes,
        "false_close_rate": round(false_closes / replayed, 4) if replayed else None,
        "false_close_wilson_low": false[0] if false else None,
        "false_close_wilson_high": false[1] if false else None,
    }


def _difference(
    a: dict[str, Any], b: dict[str, Any], key: str, ids: tuple[int, int]
) -> dict[str, Any]:
    """A stated difference only where both sides hold _SCORED scored closes and
    the Wilson intervals do not overlap."""
    if a["scored"] < _SCORED or b["scored"] < _SCORED:
        return {
            "shown": False,
            "higher": None,
            "why": f"fewer than {_SCORED} scored closes on the shared cases",
        }
    lo, hi = f"{key}_wilson_low", f"{key}_wilson_high"
    if None in (a[lo], a[hi], b[lo], b[hi]):
        return {"shown": False, "higher": None, "why": "no interval to compare"}
    if a[lo] > b[hi]:
        return {"shown": True, "higher": ids[0], "why": None}
    if b[lo] > a[hi]:
        return {"shown": True, "higher": ids[1], "why": None}
    return {"shown": False, "higher": None, "why": "the intervals overlap"}


def _side_by_side(
    a: dict[str, Any], b: dict[str, Any], entries: dict[int, dict[str, dict]]
) -> dict[str, Any]:
    ids = (a["id"], b["id"])
    shared = sorted(set(entries[a["id"]]) & set(entries[b["id"]]))
    false_ids = {p["id"]: {e["case_id"] for e in p["false_close"]} for p in (a, b)}
    groups: dict[str, list[str]] = {}
    for case_id in shared:
        groups.setdefault(entries[a["id"]][case_id]["workflow_id"], []).append(case_id)

    def part(case_ids: list[str]) -> dict[str, Any]:
        fa, fb = (
            _figures([entries[p["id"]][c] for c in case_ids], false_ids[p["id"]])
            for p in (a, b)
        )
        return {
            "shared": len(case_ids),
            "a": fa,
            "b": fb,
            "agreement": _difference(fa, fb, "agreement", ids),
            "false_close": _difference(fa, fb, "false_close", ids),
        }

    def word(entry: dict[str, Any]) -> Optional[str]:
        d = entry.get("disposition")
        return d.strip().lower() if isinstance(d, str) and d.strip() else None

    differing = [
        {
            "case_id": c,
            "workflow_id": entries[a["id"]][c]["workflow_id"],
            "a": {
                k: entries[a["id"]][c].get(k)
                for k in ("outcome", "disposition", "summary")
            },
            "b": {
                k: entries[b["id"]][c].get(k)
                for k in ("outcome", "disposition", "summary")
            },
        }
        for c in shared
        if word(entries[a["id"]][c]) != word(entries[b["id"]][c])
    ]
    return {
        "a": a["id"],
        "b": b["id"],
        "total": part(shared),
        "by_workflow": {wf: part(cs) for wf, cs in sorted(groups.items())},
        "differing": differing,
    }


def _recount(p: dict[str, Any], withheld: int) -> None:
    """A result's own counts over the cases left after ``_readable``, so a case
    withheld from this reader is not counted in them either."""
    false_ids = {e["case_id"] for e in p["false_close"]}

    def counts(entries: list[dict[str, Any]]) -> dict[str, Any]:
        figures = _figures(
            [e for e in entries if e.get("outcome") in _OUTCOMES], false_ids
        )
        figures.pop("scored")
        figures["skipped"] = sum(1 for e in entries if e.get("outcome") == "skipped")
        return figures

    p.update(counts(p["cases"]))
    p["total"] = max(p["total"] - withheld, 0)
    # Scenarios count toward the cost, as the stored figure has them.
    p["cost_usd"] = round(
        sum(e.get("cost_usd") or 0 for e in p["cases"] if e.get("outcome"))
        + sum(s.get("cost_usd") or 0 for s in p["scenarios"]),
        6,
    )
    groups: dict[str, list[dict[str, Any]]] = {}
    for e in p["cases"]:
        groups.setdefault(e["workflow_id"], []).append(e)
    p["by_workflow"] = {
        wf: {"total": len(entries), **counts(entries)}
        for wf, entries in sorted(groups.items())
    }


def compare_results(db: Session, result_ids: list[int]) -> dict[str, Any]:
    """Kept results side by side: per pair, figures on the cases both replayed,
    in total and per workflow, the stated differences and the shared cases whose
    dispositions differ. Computed on read, never stored; no score, no ranking."""
    ids = list(dict.fromkeys(result_ids))
    if not 2 <= len(ids) <= MAX_COMPARED:
        raise HTTPException(
            status_code=400, detail=f"name 2 to {MAX_COMPARED} kept results"
        )
    _sweep(db, utcnow())
    rows = {
        r.id: r
        for r in db.query(InvestigationReplay).filter(InvestigationReplay.id.in_(ids))
    }
    missing = [i for i in ids if i not in rows]
    if missing:
        raise HTTPException(
            status_code=404, detail=f"no such result: {', '.join(map(str, missing))}"
        )
    payloads = [payload_of(rows[i]) for i in ids]
    stored = {p["id"]: len(p["cases"]) for p in payloads}
    # A case this reader may not read never reaches the figures or the list.
    _readable(db, payloads)
    for p in payloads:
        if len(p["cases"]) < stored[p["id"]]:
            _recount(p, stored[p["id"]] - len(p["cases"]))
    _mark_old(db, payloads)
    entries = {
        p["id"]: {e["case_id"]: e for e in p["cases"] if e.get("outcome") in _OUTCOMES}
        for p in payloads
    }
    pairs = [
        _side_by_side(a, b, entries)
        for n, a in enumerate(payloads)
        for b in payloads[n + 1 :]
    ]
    # The person's closure category for every differing case, read now.
    named = {d["case_id"] for pair in pairs for d in pair["differing"]}
    categories = (
        dict(
            db.execute(
                select(CaseClosureInfo.case_id, CaseClosureInfo.closure_category).join(
                    Case, Case.case_id == CaseClosureInfo.case_id
                )
                # A reopen may keep a person's category (#7004): closed only.
                .where(
                    CaseClosureInfo.case_id.in_(named),
                    Case.status == "closed",
                    case_read_clause(),
                )
            ).all()
        )
        if named
        else {}
    )
    for pair in pairs:
        for d in pair["differing"]:
            d["closure_category"] = categories.get(d["case_id"])
    return {"running_version": __version__, "results": payloads, "pairs": pairs}


def stop(
    db: Session, comparison_id: str, reason: str = "stopped by a person"
) -> dict[str, Any]:
    """End a comparison. The driver sees its row leave running and ends; finished
    cases stay, and candidates that never started are not_run. ``reason`` goes
    on the running row."""
    rows = _rows(db, comparison_id, lock=True)
    now = utcnow()
    for row in rows:
        if row.status == "running":
            row.status, row.reason = "stopped", reason
        elif row.status == "pending":
            row.status, row.reason = "not_run", "the comparison was stopped"
        else:
            continue
        row.updated_at = now
    db.flush()
    return _comparison(db, rows)


def _note(tally: Tally, case: Selected, body: dict[str, Any]) -> None:
    outcome = _count(tally, case, body)
    _count(tally.by_workflow[case.workflow_id], case, body)
    entry: dict[str, Any] = {
        "case_id": case.case_id,
        "workflow_id": case.workflow_id,
        "outcome": outcome,
    }
    if outcome == "skipped":
        entry["skipped"] = str(body["skipped"])
    else:
        word = body.get("disposition")
        entry["disposition"] = word if isinstance(word, str) else None
        for key in ("summary", "duration_ms", "cost_usd", "error"):
            if body.get(key) is not None:
                entry[key] = body[key]
        if "error" in body:
            tally.errors += 1
            tally.first_error = tally.first_error or str(body["error"])
    tally.cases.append(entry)


def _count(tally: Tally, case: Selected, body: dict[str, Any]) -> str:
    """Fold one case in; returns agreed, disagreed, abstained or skipped."""
    if "skipped" in body:
        tally.skipped += 1
        return "skipped"
    word = body.get("disposition")
    disposition = word.strip().lower() if isinstance(word, str) else ""
    cost = body.get("cost_usd")
    if isinstance(cost, (int, float)):
        tally.cost_usd += float(cost)
    tally.replayed += 1
    took_side = disposition in _REAL or disposition in _NOT_REAL
    if not took_side:
        tally.abstained += 1
        outcome = "abstained"
    elif (disposition in _REAL) == case.says_real:
        tally.agreed += 1
        outcome = "agreed"
    else:
        tally.disagreed += 1
        outcome = "disagreed"
    if case.says_real and disposition in _NOT_REAL:
        tally.false_closes += 1
        tally.false_close.append(
            {
                "case_id": case.case_id,
                "closure_category": case.closure_category,
                "disposition": disposition,
                "evidence_opened": case.evidence_opened,
            }
        )
    return outcome


def _save(row_id: int, tally: Tally, status: str, reason: Optional[str]) -> bool:
    """Write the snapshot. False when this drive no longer owns the running row."""
    with unit_of_work() as db:
        row = db.get(InvestigationReplay, row_id, with_for_update=True)
        if row is None or row.status != "running":
            return False
        # A progress write keeps a pause reason; the pause check clears it.
        _apply(
            row, tally, status, row.reason if status == "running" else reason, utcnow()
        )
        # A case purged while this drive ran stays out of the lists it rewrites.
        named = {e["case_id"] for e in row.cases + row.false_close}
        kept = set(db.scalars(select(Case.case_id).where(Case.case_id.in_(named))))
        row.cases = [e for e in row.cases if e["case_id"] in kept]
        row.false_close = [e for e in row.false_close if e["case_id"] in kept]
        return True


def _hold(row_id: int, cause: Optional[str]) -> bool:
    """Name (or clear) the pause on the running row and refresh it, so neither a
    pause nor a case about to start reads as stale. False when the row is no
    longer running."""
    with unit_of_work() as db:
        row = db.get(InvestigationReplay, row_id, with_for_update=True)
        if row is None or row.status != "running":
            return False
        row.reason = cause
        row.updated_at = utcnow()
        return True


def _claim(row_id: int, provider_class: Optional[str], digest: Optional[str]) -> bool:
    """Move a pending candidate to running. False when it is no longer pending."""
    with unit_of_work() as db:
        row = db.get(InvestigationReplay, row_id, with_for_update=True)
        if row is None or row.status != "pending":
            return False
        now = utcnow()
        row.status = "running"
        row.started_at = now
        row.updated_at = now
        row.provider_class = provider_class
        row.model_digest = digest
        return True


def _close_pending(comparison_id: str) -> None:
    with unit_of_work() as db:
        now = utcnow()
        for row in (
            db.query(InvestigationReplay)
            .filter(
                InvestigationReplay.comparison_id == comparison_id,
                InvestigationReplay.status == "pending",
            )
            .with_for_update()
        ):
            row.status, row.reason, row.updated_at = (
                "not_run",
                "the comparison ended before this candidate",
                now,
            )


def _number(value: Any) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) else None


def _call_record(served: str, call: dict[str, Any], caller: str) -> Any:
    """One in-memory call as its facts-only row, priced as the agent ledger priced it."""
    outcome = call.get("outcome") or "not_recorded"
    # A stopped call, or one whose provider reported no usage, has no price.
    reported = call.get("usage_reported") is not False and outcome != "stopped"
    held = call.get("tokens") if isinstance(call.get("tokens"), dict) else {}
    tokens = {
        column: int(_number(held.get(key)) or 0)
        for column, key in (
            ("input_tokens", "input"),
            ("output_tokens", "output"),
            ("cache_read_tokens", "cache_read"),
            ("cache_creation_tokens", "cache_write"),
        )
    }
    rates = call.get("rates") if isinstance(call.get("rates"), dict) else None
    priced = reported and rates is not None
    quote = CallQuote(
        _number(call.get("cost_usd")) if reported else None,
        _number(rates.get("input")) if priced else None,
        _number(rates.get("output")) if priced else None,
        _number(rates.get("cache_read")) if priced else None,
        _number(rates.get("cache_write")) if priced else None,
        call.get("fetched_at") if priced else None,
    )
    attempts = [a for a in call.get("attempts") or [] if isinstance(a, dict)]
    return call_row(
        interaction_id=uuid.uuid4().hex,
        model=str(call.get("model_id") or "unknown"),
        provider_type=str(call.get("provider_type") or ""),
        caller=caller,
        served=served,
        outcome=outcome,
        error=call.get("error"),
        attempts=attempts,
        tokens=tokens,
        reported=reported,
        quote=quote,
        stop_reason=None,
        duration_ms=int(sum(_number(a.get("duration_ms")) or 0 for a in attempts)),
    )


def _record_calls(served: str, body: dict[str, Any], caller: str) -> None:
    """Write one row per in-memory call. Kept like every other facts-only row:
    nothing here or in the next run deletes them. Never fails the run.
    Investigation Replay and the use case check both write here."""
    calls = body.get("calls")
    if not isinstance(calls, list):
        return
    try:
        rows = [_call_record(served, c, caller) for c in calls if isinstance(c, dict)]
        if rows:
            with unit_of_work() as db:
                db.add_all(rows)
    except Exception as exc:  # noqa: BLE001 -- the record never fails the replay
        logger.error("%s calls of %s not recorded: %s", caller, served, exc)


async def _identity(
    provider_id: str, model_id: str
) -> tuple[Optional[str], Optional[str]]:
    """The provider's residency class and, for Ollama, the tag's digest, at the
    candidate's start. Either is None when it could not be read."""
    from core.llm.residency import provider_residency

    with unit_of_work() as db:
        held = db.get(LLMProviderConfig, provider_id)
        if held is None:
            return None, None
        row = SimpleNamespace(
            provider_type=held.provider_type,
            base_url=held.base_url,
            config=dict(held.config or {}),
        )
    try:
        cls: Optional[str] = (await provider_residency(row)).cls
    except Exception as exc:  # noqa: BLE001 -- the class is a record, not a gate
        logger.warning("provider class of %s not read: %s", provider_id, exc)
        cls = None
    digest = (
        await _ollama_digest(row.base_url, model_id)
        if row.provider_type == "ollama"
        else None
    )
    return cls, digest


async def _ollama_digest(base_url: Optional[str], model_id: str) -> Optional[str]:
    """The digest Ollama's /api/tags reports for the tag; None on any failure."""
    from core.platform.url_safety import validate_provider_url

    raw = base_url or get_settings().ollama_url or "http://localhost:11434"
    name = model_id.removeprefix("ollama/")
    wanted = {name, name if ":" in name else f"{name}:latest"}
    try:
        base = validate_provider_url(raw, allow_custom=True, allow_loopback=True)
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            resp = await client.get(f"{base.sanitized.rstrip('/')}/api/tags")
            resp.raise_for_status()
            models = resp.json().get("models") or []
        for entry in models:
            if entry.get("name") in wanted or entry.get("model") in wanted:
                digest = entry.get("digest")
                return str(digest)[:128] if digest else None
    except Exception as exc:  # noqa: BLE001 -- a missing digest never fails a candidate
        logger.warning("ollama digest of %s not read: %s", model_id, exc)
    return None


async def _pause_cause() -> Optional[str]:
    """Why live work comes first right now, or None. An unreadable queue or Medic
    does not pause, so neither can stall a comparison with no end."""
    from core.agents.queue import _run_queue, close_run_queue
    from core.supervisory.medic_hold import open_incidents

    try:
        waiting = await _run_queue().getJobCountByTypes("wait", "prioritized")
    except Exception as exc:  # noqa: BLE001
        logger.warning("run queue not read for the comparison pause: %s", exc)
        await close_run_queue()
        waiting = 0
    if waiting:
        runs = "1 live run waits" if waiting == 1 else f"{waiting} live runs wait"
        return f"Paused while {runs} in the run queue."
    try:
        incidents = await asyncio.to_thread(open_incidents)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Medic not read for the comparison pause: %s", exc)
        incidents = None
    for incident in incidents or []:
        if "investigation" in (incident.get("holds") or ()):
            title = incident.get("title")
            return f"Paused while a Medic incident holds investigation: {title}."
    return None


async def _one(
    client: httpx.AsyncClient, case: Selected, one: Planned
) -> dict[str, Any]:
    request: dict[str, Any] = {
        "run_id": case.run_id,
        "provider": one.provider_type,
        "model": one.model_id,
        "profile": route_profile(one.provider_type, one.model_id),
    }
    if one.effort:
        request["effort"] = one.effort
    try:
        response = await client.post(
            agent_route("/investigation-replay"),
            json=request,
            headers=_headers(),
            timeout=WALL_S,
        )
    except Exception as exc:  # noqa: BLE001 -- one case failing is an abstention
        logger.warning("replay case %s did not finish: %s", case.case_id, exc)
        return {
            "disposition": None,
            "cost_usd": 0,
            "error": str(exc) or type(exc).__name__,
        }
    if response.status_code != 200:
        logger.warning("replay case %s answered %s", case.case_id, response.status_code)
        return {
            "disposition": None,
            "cost_usd": 0,
            "error": f"the agent answered {response.status_code}",
        }
    try:
        body = response.json()
    except ValueError:
        return {
            "disposition": None,
            "cost_usd": 0,
            "error": "the agent's answer was not JSON",
        }
    if not isinstance(body, dict):
        return {
            "disposition": None,
            "cost_usd": 0,
            "error": "the agent's answer was not an object",
        }
    return body


def _touch(row_id: int) -> None:
    with unit_of_work() as db:
        row = db.get(InvestigationReplay, row_id, with_for_update=True)
        if row is not None and row.status == "running":
            row.updated_at = utcnow()


async def _beat(row_id: int, lock: asyncio.Lock) -> None:
    while True:
        await asyncio.sleep(PAUSE_S * 4)
        async with lock:
            await asyncio.to_thread(_touch, row_id)


async def _drive_one(
    client: httpx.AsyncClient, cases: list[Selected], one: Planned
) -> bool:
    """Run one candidate's cases at concurrency 2 and fold each into its row.
    False when the row left running under it (stopped, or failed as stale)."""
    tally = Tally.of(cases)
    gate = asyncio.Semaphore(CONCURRENCY)
    lock = asyncio.Lock()
    lost = False

    async def wait_for_live_work() -> bool:
        while True:
            cause = await _pause_cause()
            async with lock:
                if not await asyncio.to_thread(_hold, one.row_id, cause):
                    return False
            if cause is None:
                return True
            await asyncio.sleep(PAUSE_S)

    async def run(case: Selected) -> None:
        nonlocal lost
        try:
            async with gate:
                if lost or not await wait_for_live_work():
                    lost = True
                    return
                started = time.monotonic()
                body = await _one(client, case, one)
                body.setdefault("duration_ms", int((time.monotonic() - started) * 1000))
                # Real money was spent even if this drive was stopped meanwhile.
                await asyncio.to_thread(
                    _record_calls, f"case:{case.case_id}", body, "replay"
                )
            async with lock:
                if lost:
                    return
                _note(tally, case, body)
                if not await asyncio.to_thread(
                    _save, one.row_id, tally, "running", None
                ):
                    lost = True
        except Exception:
            # The other cases stop at their next check, so the next candidate
            # never runs beside this one.
            lost = True
            raise

    # Then every shipped scenario, in the same turn, under the same pause and stop.
    from core.reporting import use_case_check as check

    order: dict[str, int] = {}

    async def scenario(sid: str) -> None:
        nonlocal lost
        try:
            async with gate:
                # After a harness failure nothing more starts, as in the check.
                if tally.scenarios_reason:
                    return
                if lost or not await wait_for_live_work():
                    lost = True
                    return
                try:
                    body = await check._one(
                        client, sid, one.provider_type, one.model_id, one.effort
                    )
                except (check.HarnessFailure, ValueError) as exc:
                    # ValueError: an answer that is not JSON, the harness's too.
                    tally.scenarios_reason = tally.scenarios_reason or str(exc)
                    return
                await asyncio.to_thread(
                    _record_calls, f"scenario:{sid}", body, "replay"
                )
            async with lock:
                if lost:
                    return
                kept = check._kept(body)
                tally.scenarios.append(kept)
                tally.scenarios.sort(key=lambda s: order.get(s.get("scenario"), 0))
                cost = kept.get("cost_usd")
                if isinstance(cost, (int, float)):
                    tally.cost_usd += float(cost)
                if not await asyncio.to_thread(
                    _save, one.row_id, tally, "running", None
                ):
                    lost = True
        except Exception:
            lost = True
            raise

    results = await asyncio.gather(
        *(run(case) for case in cases), return_exceptions=True
    )
    failure = next((r for r in results if isinstance(r, Exception)), None)
    if failure is None and not lost:
        try:
            ids = await check._list(client)
        except check.HarnessFailure as exc:
            tally.scenarios_reason = str(exc)
            ids = []
        order.update((sid, n) for n, sid in enumerate(ids))
        # A scenario may run past one wall before it answers (_ANSWER_S); keep the
        # row fresh meanwhile so the sweep does not read a live candidate as stale.
        beat = asyncio.create_task(_beat(one.row_id, lock))
        try:
            results = await asyncio.gather(
                *(scenario(sid) for sid in ids), return_exceptions=True
            )
        finally:
            beat.cancel()
        failure = next((r for r in results if isinstance(r, Exception)), None)
    if failure is not None:
        logger.error("model comparison candidate %s failed: %s", one.model_id, failure)
        await asyncio.to_thread(_save, one.row_id, tally, "failed", str(failure))
        return True
    if lost:
        return False
    if tally.replayed and tally.errors == tally.replayed:
        reason = f"no case was answered: {tally.first_error}"
        await asyncio.to_thread(_save, one.row_id, tally, "failed", reason)
    elif not cases and not tally.scenarios:
        # Nothing ran at all: no closed cases and no scenario.
        reason = f"no closed cases, and no scenario ran: {tally.scenarios_reason}"
        await asyncio.to_thread(_save, one.row_id, tally, "failed", reason)
    else:
        await asyncio.to_thread(_save, one.row_id, tally, "succeeded", None)
    return True


async def drive(
    client: httpx.AsyncClient,
    comparison_id: str,
    cases: list[Selected],
    planned: list[Planned],
) -> None:
    """Run the candidates one after another. A failed candidate leaves the next
    to start; a stopped one ends the comparison."""
    try:
        for one in planned:
            cls, digest = await _identity(one.provider_id, one.model_id)
            if not await asyncio.to_thread(_claim, one.row_id, cls, digest):
                break
            if not await _drive_one(client, cases, one):
                break
    finally:
        await asyncio.to_thread(_close_pending, comparison_id)


# The payload shapes the route and the /mcp read both answer with.


class FalseCloseRow(BaseModel):
    case_id: str
    closure_category: str
    disposition: str
    evidence_opened: Optional[bool] = None


class ReplayCaseRow(BaseModel):
    case_id: str
    workflow_id: str
    # agreed, disagreed, abstained or skipped.
    outcome: Optional[str] = None
    disposition: Optional[str] = None
    skipped: Optional[str] = None
    summary: Optional[str] = None
    duration_ms: Optional[int] = None
    cost_usd: Optional[float] = None
    error: Optional[str] = None


class ScenarioExpectationRow(BaseModel):
    mark: Optional[str] = None
    kind: Optional[str] = None
    tool: Optional[str] = None
    in_: Optional[List[str]] = Field(default=None, alias="in")
    with_: Optional[List[str]] = Field(default=None, alias="with")
    held: Optional[bool] = None
    saw: Optional[str] = None

    model_config = {"populate_by_name": True, "serialize_by_alias": True}


class ReplayScenarioRow(BaseModel):
    """One shipped scenario on a candidate: pass or fail, never a score."""

    scenario: Optional[str] = None
    use_case: Optional[str] = None
    # passed, failed, stopped or not_configured, as the agent answered.
    outcome: Optional[str] = None
    reason: Optional[str] = None
    expectations: List[ScenarioExpectationRow] = []
    elapsed_ms: Optional[int] = None
    cost_usd: Optional[float] = None
    calls: int = 0
    unpriced: bool = False


class WorkflowReplayTally(BaseModel):
    total: int
    replayed: int
    skipped: int
    false_closes: int
    false_close_rate: Optional[float] = None
    false_close_wilson_low: Optional[float] = None
    false_close_wilson_high: Optional[float] = None
    agreed: int
    disagreed: int
    abstained: int
    agreement_rate: Optional[float] = None
    agreement_wilson_low: Optional[float] = None
    agreement_wilson_high: Optional[float] = None


class InvestigationReplayResponse(BaseModel):
    """One candidate's kept result."""

    id: int
    comparison_id: str
    status: str
    reason: Optional[str] = None
    provider_id: str
    provider_type: Optional[str] = None
    provider_class: Optional[str] = None
    model_id: str
    effort: Optional[str] = None
    model_digest: Optional[str] = None
    vigil_version: Optional[str] = None
    baseline: bool = False
    started_by: str
    started_at: str
    updated_at: str
    total: int
    replayed: int
    skipped: int
    false_closes: int
    false_close_rate: Optional[float] = None
    false_close_wilson_low: Optional[float] = None
    false_close_wilson_high: Optional[float] = None
    agreed: int
    disagreed: int
    abstained: int
    agreement_rate: Optional[float] = None
    agreement_wilson_low: Optional[float] = None
    agreement_wilson_high: Optional[float] = None
    cost_usd: float
    false_close: List[FalseCloseRow]
    by_workflow: Dict[str, WorkflowReplayTally] = {}
    cases: List[ReplayCaseRow] = []
    scenarios: List[ReplayScenarioRow] = []
    # Why the scenario part stopped short, when it did.
    scenarios_reason: Optional[str] = None
    # Set when the comparison found no closed cases to replay.
    cases_note: Optional[str] = None
    # Why this result no longer stands for its model; empty when it does.
    old: List[str] = []


class SharedFigures(BaseModel):
    replayed: int
    agreed: int
    disagreed: int
    abstained: int
    scored: int
    agreement_rate: Optional[float] = None
    agreement_wilson_low: Optional[float] = None
    agreement_wilson_high: Optional[float] = None
    false_closes: int
    false_close_rate: Optional[float] = None
    false_close_wilson_low: Optional[float] = None
    false_close_wilson_high: Optional[float] = None


class StatedDifference(BaseModel):
    shown: bool
    # The result id with the higher rate, when a difference is shown.
    higher: Optional[int] = None
    why: Optional[str] = None


class SharedPart(BaseModel):
    shared: int
    a: SharedFigures
    b: SharedFigures
    agreement: StatedDifference
    false_close: StatedDifference


class CaseAnswer(BaseModel):
    outcome: Optional[str] = None
    disposition: Optional[str] = None
    summary: Optional[str] = None


class ComparedCase(BaseModel):
    case_id: str
    workflow_id: str
    closure_category: Optional[str] = None
    a: CaseAnswer
    b: CaseAnswer


class ResultPair(BaseModel):
    a: int
    b: int
    total: SharedPart
    by_workflow: Dict[str, SharedPart] = {}
    differing: List[ComparedCase] = []


class SideBySideResponse(BaseModel):
    running_version: str
    results: List[InvestigationReplayResponse]
    pairs: List[ResultPair]
