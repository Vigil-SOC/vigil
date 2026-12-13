"""Each model's evidence for a function, in one read (#6060). Stores nothing.

For ``investigation`` and ``triage``, one row per configured model and per model
with evidence in the last ``WINDOW_DAYS``. It combines reads that exist:

- investigation: agreement with people and false closes per workflow and model
  (``agent_agreement``'s ``by_model``, with its Wilson bounds), run flags per
  kind and model (:func:`core.supervisory.checks.run_judge.rates`), cost and
  model time per run from the spend events (``_RUN_CALLS``), and each
  provider and model's newest succeeded comparison result in the agreement
  window, at any effort, with its effort and ``old`` reasons (the comparison's
  own marking: another Vigil version, or a newer result with another digest),
  and its use case scenario must expectations held of counted over the
  scenarios that ran to passed or failed. Every agent-run kind that
  investigates takes its model from this one function, so their flags and
  spend all count here.
- triage: missed and false alarm on person-judged findings, counted by the
  follow-up's rule (:func:`core.supervisory.followup.triage_judged`). A
  finding's model is the one model among its answered triage calls; one whose
  calls name more than one counts under none (the rule of
  :mod:`core.supervisory.run_model`). Cost and time come from the same calls.

Evidence carries a model id and a provider type, never a provider id. It goes
to a configured provider only when exactly one active provider of that type
serves the model; otherwise it is counted ``unattributed``. Agreement and flags
name only the model, so they take the provider type the model's spend in the
window names, and none when it names more than one. No provider or class is
guessed. A configured model with no evidence is a row with ``source`` none.

A row's class is the provider's (:mod:`core.llm.residency`). ``cases`` is the
scored sample of ``source``: live is closes scored (investigation) or findings
judged (triage) in the window; replay is its replay's scored closes, used only
when the live sample is under ``FLOOR``.
"""

from __future__ import annotations

import logging
from datetime import UTC as _UTC
from datetime import timedelta
from types import SimpleNamespace
from typing import Any, Literal, Optional

from pydantic import BaseModel
from sqlalchemy import select, text

from core.auth.permissions import case_read_clause
from core.llm import residency
from core.reporting.analytics_service import _RUN_CALLS, _wilson
from core.storage.unit_of_work import unit_of_work
from core.supervisory import followup
from core.supervisory.checks import run_judge
from core.supervisory.run_model import attributed
from core.time import utcnow

logger = logging.getLogger(__name__)

FUNCTIONS = ("investigation", "triage")
WINDOW_DAYS = 30
# The scored sample #5216 and the run judge ask for.
FLOOR = 20
CLASS_ORDER = (
    residency.LOCAL_BY_ADDRESS,
    residency.YOUR_CLOUD,
    residency.HOSTED,
    residency.UNKNOWN,
)
# A use case scenario outcome that got the model's answer; stopped and
# not_configured did not.
RAN = ("passed", "failed")

# Per investigating run: its one model and provider type (or how many), its
# cost when every answered call was priced, and its summed request time. A run's
# model counts only its own calls, by the rule of run_model: the run's agent for
# investigate and hunt, every role but the reader for the rest.
_RUN_SPEND = text(f"""
WITH calls AS ({_RUN_CALLS.format(run="AND e.run_kind = ANY(:kinds)")}),
timed AS (
    SELECT c.caller, c.run_id, c.model, c.provider_type, c.cost_usd, c.outcome,
           c.usage_reported,
           CASE WHEN c.caller IN ('investigate', 'hunt') THEN own.role = 'agent'
                ELSE own.role IS NOT NULL AND own.role <> 'reader' END AS own,
           (SELECT sum((a->>'duration_ms')::numeric)
              FROM jsonb_array_elements(CASE WHEN jsonb_typeof(c.attempts) = 'array'
                                             THEN c.attempts ELSE '[]'::jsonb END) a
             WHERE jsonb_typeof(a->'duration_ms') = 'number') AS ms
    FROM calls c
    JOIN LATERAL (
        SELECT e.payload->>'role' AS role FROM agent_events e
        WHERE e.run_id = c.run_id::uuid AND e.seq = split_part(c.key, ':', 2)::int
    ) own ON true
)
SELECT caller AS kind, run_id,
       min(model) FILTER (WHERE own) AS model,
       count(DISTINCT model) FILTER (WHERE own) AS models,
       min(provider_type) FILTER (WHERE own) AS provider_type,
       count(DISTINCT provider_type) FILTER (WHERE own) AS provider_types,
       count(*) FILTER (WHERE own AND provider_type IS NULL) AS untyped,
       sum(cost_usd) AS cost,
       count(*) FILTER (WHERE cost_usd IS NULL
                        AND outcome IN ('ok', 'not_recorded')) AS unpriced,
       sum(ms) AS ms
FROM timed GROUP BY caller, run_id
""")

# Per finding: its answered triage calls' one model and provider type, and the
# cost and time of every triage call for it in the window.
_TRIAGE_CALLS = text("""
SELECT substring(l.served FROM 9) AS finding_id,
       min(l.model) FILTER (WHERE l.outcome = 'ok') AS model,
       count(DISTINCT l.model) FILTER (WHERE l.outcome = 'ok') AS models,
       min(l.provider_type) FILTER (WHERE l.outcome = 'ok') AS provider_type,
       count(DISTINCT l.provider_type) FILTER (WHERE l.outcome = 'ok') AS provider_types,
       count(*) FILTER (WHERE l.outcome = 'ok' AND l.provider_type IS NULL) AS untyped,
       sum(l.cost_usd) AS cost,
       count(*) FILTER (WHERE l.cost_usd IS NULL
                        AND coalesce(l.outcome, 'ok') = 'ok') AS unpriced,
       sum(l.duration_ms) AS ms
FROM llm_interaction_logs l
WHERE l.caller = 'triage' AND l.served LIKE 'finding:%'
  AND l.created_at >= :start AND l.created_at <= :end
GROUP BY l.served
""")


def read(gateway: Optional[dict] = None, now=None) -> dict[str, Any]:
    """The record. ``gateway`` is :func:`core.llm.residency.gateway_residency`'s
    read (None when the gateway could not be read, so gateway rows read unknown).
    """
    end = now or utcnow()
    start = end - timedelta(days=WINDOW_DAYS)
    providers, configured = _configured()
    classes = {p.provider_id: residency.row_residency(p, gateway) for p in providers}
    with unit_of_work() as session:
        from core.response.ceiling import agreement_by_workflow

        tallies, _ = agreement_by_workflow(session)
        replays = _replays(session)
        spend = session.execute(
            _RUN_SPEND,
            {
                "start": start.replace(tzinfo=_UTC),
                "end": end.replace(tzinfo=_UTC),
                "kinds": list(run_judge.KINDS),
            },
        ).all()
        calls = session.execute(_TRIAGE_CALLS, {"start": start, "end": end}).all()
        # The cutoff is compared with aware close and mark times.
        judged = followup.triage_judged(session, start, end, end.replace(tzinfo=_UTC))
    flags = run_judge.rates(end)
    owner = _Owner(providers, configured)
    functions = [
        _investigation(owner, tallies, replays, spend, flags, end),
        _triage(owner, calls, judged, end),
    ]
    for fn in functions:
        _finish(fn, owner, classes, end)
    return {"days": WINDOW_DAYS, "as_of": _iso(end), "functions": functions}


class _Owner:
    """Which configured provider evidence keyed by (provider type, model) belongs to."""

    def __init__(self, providers: list, configured: set):
        self.providers = providers
        self.configured = configured

    def of(self, ptype: Optional[str], model: Optional[str]):
        """The one active provider of ``ptype`` that serves ``model``, else None."""
        if not ptype or not model:
            return None
        from core.llm.target import can_serve

        serving = [
            p
            for p in self.providers
            if p.provider_type == ptype
            and ((p.provider_id, model) in self.configured or can_serve(p, model))
        ]
        return serving[0] if len(serving) == 1 else None


def _configured() -> tuple[list, set]:
    """Active provider rows (plain copies), and each configured (provider id,
    model): a provider's default model, and every assignment's model and fallback."""
    from core.llm.providers.registry import FALLBACK_KEY, get_registry
    from core.llm.target import blank_model
    from core.storage.models import LLMProviderConfig

    with unit_of_work() as session:
        providers = [
            SimpleNamespace(
                provider_id=r.provider_id,
                provider_type=r.provider_type,
                name=r.name,
                base_url=r.base_url,
                config=dict(r.config or {}),
                default_model=r.default_model,
            )
            for r in session.execute(
                select(LLMProviderConfig)
                .where(LLMProviderConfig.is_active.is_(True))
                .order_by(LLMProviderConfig.created_at)
            ).scalars()
        ]
    active = {p.provider_id for p in providers}
    configured = {
        (p.provider_id, p.default_model) for p in providers if p.default_model
    }
    for a in get_registry().get_all_assignments().values():
        for model in (a.model_id, blank_model((a.settings or {}).get(FALLBACK_KEY))):
            if model and a.provider_id in active:
                configured.add((a.provider_id, model))
    return providers, configured


def kept(session) -> list[dict[str, Any]]:
    """Per (provider, model, effort), its newest succeeded comparison result in
    the agreement window, as :func:`payload_of` reads it, with ``old`` marked."""
    from core.reporting.investigation_replay import _mark_old, payload_of
    from core.response.ceiling import AGREEMENT_WINDOW
    from core.storage.models import InvestigationReplay

    rows = (
        session.query(InvestigationReplay)
        .filter(
            InvestigationReplay.status == "succeeded",
            InvestigationReplay.started_at >= utcnow() - AGREEMENT_WINDOW,
        )
        .order_by(InvestigationReplay.started_at.desc(), InvestigationReplay.id.desc())
        .all()
    )
    out, seen = [], set()
    for r in rows:
        if (r.provider_id, r.model_id, r.effort) not in seen:
            seen.add((r.provider_id, r.model_id, r.effort))
            out.append(payload_of(r))
    _mark_old(session, out)
    return out


def _replays(session) -> list[dict[str, Any]]:
    """Per (provider, model), its newest kept result at any effort (a baseline
    counts: it replays that model)."""
    out, seen = [], set()
    for p in kept(session):
        if (p["provider_id"], p["model_id"]) not in seen:
            seen.add((p["provider_id"], p["model_id"]))
            out.append(p)
    return out


def must_counts(scenarios: Optional[list]) -> Optional[dict[str, int]]:
    """A result's must expectations held of counted, over its scenarios that ran
    to an outcome; None when none did."""
    ran = [s for s in scenarios or () if s.get("outcome") in RAN]
    if not ran:
        return None
    musts = [
        e for s in ran for e in s.get("expectations") or () if e.get("mark") == "must"
    ]
    return {
        "held": sum(1 for e in musts if e.get("held")),
        "counted": len(musts),
        "scenarios": len(ran),
    }


def _rate(count: int, of: int) -> Optional[dict[str, Any]]:
    if not of:
        return None
    low, high = _wilson(count, of) or (None, None)
    return {
        "count": count,
        "of": of,
        "rate": round(count / of, 4),
        "low": low,
        "high": high,
    }


def _row(key: tuple) -> dict[str, Any]:
    return {
        "provider_id": key[0],
        "model": key[1],
        "cases": 0,
        "agreement": None,
        "false_closes": None,
        "missed": None,
        "false_alarms": None,
        "workflows": [],
        "flags": [],
        "by_kind": [],
        "runs": 0,
        "cost_per_case": None,
        "seconds_per_case": None,
        "replay": None,
        "_live": False,
        "_agreed": [0, 0],
        "_false": [0, 0],
    }


def _types_by_model(spend) -> dict[str, set]:
    """The provider types each model's attributed runs name in the window."""
    types: dict[str, set] = {}
    for r in spend:
        if attributed(r.model, r.models) and r.provider_types == 1 and not r.untyped:
            types.setdefault(r.model, set()).add(r.provider_type)
    return types


def _investigation(owner, tallies, replays, spend, flags, end) -> dict[str, Any]:
    rows: dict[tuple, dict] = {}
    unattributed = {"cases": 0, "runs": 0}
    types = _types_by_model(spend)

    def owner_of(model: str):
        """The provider evidence that names only ``model`` belongs to."""
        named = types.get(model, set())
        return owner.of(next(iter(named)), model) if len(named) == 1 else None

    # Cost and time, per run kind.
    by_kind: dict[tuple, dict[str, list]] = {}
    for r in spend:
        model = attributed(r.model, r.models)
        p = (
            owner.of(r.provider_type, model)
            if model and r.provider_types == 1 and not r.untyped
            else None
        )
        if p is None:
            unattributed["runs"] += 1
            continue
        key = (p.provider_id, model)
        rows.setdefault(key, _row(key))["_live"] = True
        kind = by_kind.setdefault(key, {}).setdefault(r.kind, [0, 0, 0.0, 0, 0.0])
        kind[0] += 1
        if not r.unpriced and r.cost is not None:
            kind[1], kind[2] = kind[1] + 1, kind[2] + float(r.cost)
        if r.ms is not None:
            kind[3], kind[4] = kind[3] + 1, kind[4] + float(r.ms) / 1000
    for key, kinds in by_kind.items():
        row = rows[key]
        row["by_kind"] = [
            {
                "kind": k,
                "runs": n,
                "costed": costed,
                "cost_usd": round(cost, 6),
                "timed": timed,
                "seconds": round(seconds, 3),
            }
            for k, (n, costed, cost, timed, seconds) in sorted(kinds.items())
        ]
        row["runs"] = sum(k[0] for k in kinds.values())
        costed = sum(k[1] for k in kinds.values())
        timed = sum(k[3] for k in kinds.values())
        row["cost_per_case"] = (
            round(sum(k[2] for k in kinds.values()) / costed, 6) if costed else None
        )
        row["seconds_per_case"] = (
            round(sum(k[4] for k in kinds.values()) / timed, 3) if timed else None
        )

    # Agreement and false closes, per workflow.
    for wid, tally in sorted(tallies.items()):
        unattributed["cases"] += tally.get("unattributed") or 0
        for m in tally.get("by_model") or ():
            scored = (m.get("agreed") or 0) + (m.get("disagreed") or 0)
            p = owner_of(m["model"])
            if p is None:
                unattributed["cases"] += scored
                continue
            key = (p.provider_id, m["model"])
            row = rows.setdefault(key, _row(key))
            row["_live"] = True
            agreed, answered = m.get("agreed") or 0, m.get("answered") or 0
            closes = m.get("false_closes") or 0
            row["workflows"].append(
                {
                    "workflow_id": wid,
                    "agreement": _rate(agreed, scored),
                    "false_closes": _rate(closes, answered),
                }
            )
            row["_agreed"][0] += agreed
            row["_agreed"][1] += scored
            row["_false"][0] += closes
            row["_false"][1] += answered

    # Run flags, per kind.
    for kind, by_model in flags["kinds"].items():
        for model, stats in by_model.items():
            p = owner_of(model)
            if p is None:
                continue
            key = (p.provider_id, model)
            row = rows.setdefault(key, _row(key))
            row["_live"] = True
            row["flags"].append(
                {
                    "kind": kind,
                    "runs": stats["runs"],
                    "flagged": {f: stats[f] for f in run_judge.APPLIES[kind]},
                }
            )

    # Each replay names its provider.
    for replay in replays:
        provider_id = replay["provider_id"]
        key = (provider_id, replay["model_id"])
        if any(p.provider_id == provider_id for p in owner.providers):
            row = rows.setdefault(key, _row(key))
            workflows, agreed, scored, closes, answered = [], 0, 0, 0, 0
            for wid, part in sorted(replay["by_workflow"].items()):
                a, d = part.get("agreed") or 0, part.get("disagreed") or 0
                n, fc = part.get("replayed") or 0, part.get("false_closes") or 0
                workflows.append(
                    {
                        "workflow_id": wid,
                        "agreement": _rate(a, a + d),
                        "false_closes": _rate(fc, n),
                    }
                )
                agreed, scored = agreed + a, scored + a + d
                closes, answered = closes + fc, answered + n
            row["replay"] = {
                "result_id": replay["id"],
                "effort": replay["effort"],
                "vigil_version": replay["vigil_version"],
                "old": replay["old"],
                "started_at": replay["started_at"],
                "cases": scored,
                "agreement": _rate(agreed, scored),
                "false_closes": _rate(closes, answered),
                "workflows": workflows,
                # The model check compares these lists; the record shows the counts.
                "scenarios": replay["scenarios"],
                "musts": must_counts(replay["scenarios"]),
                "false_close_cases": [
                    {
                        "case_id": str(e.get("case_id")),
                        "closure_category": e.get("closure_category"),
                        "disposition": e.get("disposition"),
                    }
                    for e in replay["false_close"]
                    if e.get("case_id")
                ],
            }

    for row in rows.values():
        row["agreement"] = _rate(*row["_agreed"])
        row["false_closes"] = _rate(*row["_false"])
        row["cases"] = row["_agreed"][1]
    return {"function": "investigation", "rows": rows, "unattributed": unattributed}


def _triage(owner, calls, judged, end) -> dict[str, Any]:
    rows: dict[tuple, dict] = {}
    unattributed = {"cases": 0, "runs": 0}
    counts: dict[tuple, list] = {}
    seen = set()
    for c in calls:
        seen.add(c.finding_id)
        model = attributed(c.model, c.models)
        p = (
            owner.of(c.provider_type, model)
            if model and c.provider_types == 1 and not c.untyped
            else None
        )
        if p is None:
            unattributed["runs"] += 1
            if c.finding_id in judged:
                unattributed["cases"] += 1
            continue
        key = (p.provider_id, model)
        rows.setdefault(key, _row(key))["_live"] = True
        # findings, costed, cost, timed, seconds, judged, missed, false alarms
        n = counts.setdefault(key, [0, 0, 0.0, 0, 0.0, 0, 0, 0])
        n[0] += 1
        if not c.unpriced and c.cost is not None:
            n[1], n[2] = n[1] + 1, n[2] + float(c.cost)
        if c.ms is not None:
            n[3], n[4] = n[3] + 1, n[4] + float(c.ms) / 1000
        if c.finding_id in judged:
            missed, false_alarm = judged[c.finding_id]
            n[5] += 1
            n[6] += missed
            n[7] += false_alarm
    # Judged findings with no triage call in the window name no model.
    unattributed["cases"] += sum(1 for fid in judged if fid not in seen)
    for key, (n, costed, cost, timed, seconds, labelled, missed, fa) in counts.items():
        row = rows[key]
        row.update(
            runs=n,
            cases=labelled,
            missed=_rate(missed, labelled),
            false_alarms=_rate(fa, labelled),
            cost_per_case=round(cost / costed, 6) if costed else None,
            seconds_per_case=round(seconds / timed, 3) if timed else None,
        )
    return {"function": "triage", "rows": rows, "unattributed": unattributed}


def _finish(fn: dict, owner: _Owner, classes: dict, end) -> None:
    """Add every configured model, mark the current one, and shape the rows."""
    from core.llm.target import resolve_dispatch

    rows = fn["rows"]
    for key in owner.configured:
        rows.setdefault(key, _row(key))
    current = None
    resolved = resolve_dispatch(fn["function"])
    if resolved is not None:
        current = {"provider_id": resolved[0].provider_id, "model": resolved[1]}
        key = (current["provider_id"], current["model"])
        if any(p.provider_id == key[0] for p in owner.providers):
            rows.setdefault(key, _row(key))
    by_id = {p.provider_id: p for p in owner.providers}
    shaped = []
    for (pid, model), row in rows.items():
        p = by_id.get(pid)
        if p is None:
            continue
        res = classes[pid]
        live = row.pop("_live")
        row.pop("_agreed")
        row.pop("_false")
        if live and (row["cases"] >= FLOOR or row["replay"] is None):
            source, as_of = "live", _iso(end)
        elif row["replay"] is not None:
            source, as_of = "replay", row["replay"]["started_at"]
            row["cases"] = row["replay"]["cases"]
        else:
            source, as_of = "none", None
        shaped.append(
            {
                **row,
                "provider_name": p.name,
                "provider_type": p.provider_type,
                "residency": res.cls,
                "configured": (pid, model) in owner.configured,
                "current": current is not None
                and (pid, model) == (current["provider_id"], current["model"]),
                "source": source,
                "as_of": as_of,
            }
        )
    shaped.sort(
        key=lambda r: (
            not r["current"],
            r["source"] == "none",
            -r["cases"],
            r["provider_id"],
            r["model"],
        )
    )
    fn["rows"] = shaped
    fn["current"] = current


def class_rank(cls: str) -> int:
    return CLASS_ORDER.index(cls) if cls in CLASS_ORDER else len(CLASS_ORDER) - 1


def _iso(at) -> str:
    return at.replace(tzinfo=_UTC).isoformat()


# The record's shape, shared by the API route and the /mcp tool.
class Rate(BaseModel):
    count: int
    of: int
    rate: float
    low: Optional[float] = None
    high: Optional[float] = None


class WorkflowRates(BaseModel):
    workflow_id: str
    agreement: Optional[Rate] = None
    false_closes: Optional[Rate] = None


class KindFlags(BaseModel):
    kind: str
    runs: int
    flagged: dict[str, int]


class KindSpend(BaseModel):
    kind: str
    runs: int
    costed: int
    cost_usd: float
    timed: int
    seconds: float


class DifferingCase(BaseModel):
    case_id: str
    closure_category: Optional[str] = None
    disposition: Optional[str] = None


class MustCounts(BaseModel):
    held: int
    counted: int
    # Scenarios that ran to an outcome (passed or failed).
    scenarios: int


class ReplayEvidence(BaseModel):
    result_id: int
    effort: Optional[str] = None
    vigil_version: Optional[str] = None
    # Why the result no longer stands for its model; empty when it does.
    old: list[str]
    started_at: str
    cases: int
    agreement: Optional[Rate] = None
    false_closes: Optional[Rate] = None
    workflows: list[WorkflowRates]
    false_close_cases: list[DifferingCase]
    # Use case scenario must expectations; None when no scenario ran to an outcome.
    musts: Optional[MustCounts] = None


class ModelRow(BaseModel):
    provider_id: str
    provider_name: str
    provider_type: str
    residency: residency.ResidencyClass
    model: str
    # A provider's default model, or an assignment's model or fallback.
    configured: bool
    current: bool
    source: Literal["live", "replay", "none"]
    as_of: Optional[str] = None
    cases: int
    agreement: Optional[Rate] = None
    false_closes: Optional[Rate] = None
    missed: Optional[Rate] = None
    false_alarms: Optional[Rate] = None
    workflows: list[WorkflowRates]
    flags: list[KindFlags]
    by_kind: list[KindSpend]
    runs: int
    cost_per_case: Optional[float] = None
    seconds_per_case: Optional[float] = None
    replay: Optional[ReplayEvidence] = None


class CurrentModel(BaseModel):
    provider_id: str
    model: str


class Unattributed(BaseModel):
    cases: int
    runs: int


class FunctionRecord(BaseModel):
    function: Literal["investigation", "triage"]
    current: Optional[CurrentModel] = None
    rows: list[ModelRow]
    unattributed: Unattributed


class ModelRecord(BaseModel):
    days: int
    as_of: str
    functions: list[FunctionRecord]


async def public() -> dict[str, Any]:
    """The record as the route and the /mcp tool both return it, with the replay's
    cases cut to those the caller may read."""
    import asyncio

    gateway = await residency.gateway_residency()

    def readable() -> dict[str, Any]:
        record = read(gateway)
        for fn in record["functions"]:
            for row in fn["rows"]:
                if row["replay"] is not None:
                    cases = row["replay"]["false_close_cases"]
                    keep = _cases({c["case_id"] for c in cases}, case_read_clause())
                    row["replay"]["false_close_cases"] = [
                        c for c in cases if c["case_id"] in keep
                    ]
        return record

    record = await asyncio.to_thread(readable)
    return ModelRecord.model_validate(record).model_dump(mode="json")


def open_cases(ids: set[str]) -> set[str]:
    """Of ``ids``, the Cases that name no reader, for a card any page reader sees."""
    from sqlalchemy import func

    from core.storage.models import Case

    return _cases(
        ids,
        func.coalesce(func.cardinality(Case.reader_principal_ids), 0) == 0,
        func.coalesce(func.cardinality(Case.reader_team_ids), 0) == 0,
    )


def _cases(ids: set[str], *where) -> set[str]:
    from core.storage.models import Case

    if not ids:
        return set()
    with unit_of_work() as session:
        return set(
            session.scalars(select(Case.case_id).where(Case.case_id.in_(ids), *where))
        )
