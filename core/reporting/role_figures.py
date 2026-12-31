"""Per workflow, role and model: tool-sequence repetition, share of spend and model
time, and a person's reversals (#7739, epic #7738).

Worked out when read, over finished runs that started in the window; nothing is
stored and nothing is changed. A row is one workflow, its version, one role and the
set of models that answered that role in a run, so figures are never blended across
models or Playbook edits. Counts only: no case, target or person is named.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Dict, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.orm import Session

from core.agents.run_record import FIRST_TERMINAL
from core.cases.disagreements import disagreements
from core.detections.inventory.accurate import MIN_JUDGED
from core.reporting.analytics_service import (
    CLASS_PRICED,
    CLASS_UNPRICED,
    CLASS_UNREPORTED,
    _spend_window,
    _window_params,
)
from core.reporting.model_price import is_local
from core.response.proposal_targets import DONE_STATE
from core.response.reversals import _run_of, by_person
from core.storage.models import ApprovalAction

AGENT_ROLE = "agent"  # a call or spend naming no role is the run's own agent
_UUID = "^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$"
# A console id that is not a uuid has no ledger. Matched case-sensitively: the ledger
# reads its ids back lowercase, so only a lowercase id joins both ways.
_RUN_UUID = "CASE WHEN r.run_id ~ :uuid THEN CAST(r.run_id AS uuid) END"
# The case kinds where a person overruled the agent (reopened_agent_close,
# concluded_over_agent); the others are the agent disagreeing with a person.
_CASE_SOURCES = ("reopened", "concluded")

# Workflow runs started in the window, each with why it is left out, or NULL.
_RUNS = f"""
SELECT r.run_id, r.workflow_id, r.workflow_version,
       CASE
         WHEN EXISTS (SELECT 1 FROM agent_events e
                      WHERE e.run_id = {_RUN_UUID} AND {FIRST_TERMINAL}) THEN NULL
         WHEN EXISTS (SELECT 1 FROM agent_events e
                      WHERE e.run_id = {_RUN_UUID}) THEN 'not_finished'
         ELSE 'no_ledger'
       END AS left_out
FROM workflow_runs r
WHERE r.deleted_at IS NULL AND r.started_at >= :start_naive AND r.started_at <= :end_naive
"""
# Ledger runs in the window with no live run record (a conversation, a deleted run).
# A child's spend is on its parent's ledger; a grandchild's would count here.
_NO_RUN_RECORD = """
SELECT count(DISTINCT e.run_id) FROM agent_events e
WHERE e.kind = 'spend' AND e.ts >= :start AND e.ts <= :end
  AND NOT EXISTS (SELECT 1 FROM workflow_runs r WHERE r.run_id = e.run_id::text
                  AND r.deleted_at IS NULL)
"""
# Child runs of the counted runs, from their seq-0 run event: their calls go to the
# role that started them.
_CHILDREN = """
SELECT c.run_id::text AS child, c.payload->'parent'->>'run_id' AS parent,
       coalesce(c.payload->'parent'->>'role', :agent) AS role
FROM agent_events c
WHERE c.kind = 'run' AND c.seq = 0 AND c.payload->'parent'->>'run_id' = ANY(:ids)
"""
# Each run's spend by role and model, a child's included (it is on the parent's
# ledger). Model time is the sum of timed requests; a call with none is not recorded.
_SPEND = f"""
WITH s AS (
    SELECT e.run_id::text AS run_id, coalesce(e.payload->>'role', :agent) AS role,
           coalesce(e.payload->>'model_id', 'unknown') AS model,
           e.payload->>'provider_type' AS provider_type,
           e.payload->>'pricing_source' AS pricing_source,
           coalesce((e.payload->'tokens'->>'input')::numeric, 0) AS input_tokens,
           coalesce((e.payload->'tokens'->>'output')::numeric, 0) AS output_tokens,
           CASE WHEN e.payload->>'usage_reported' = 'false' THEN NULL
                ELSE (e.payload->>'cost_usd')::numeric END AS cost_usd,
           coalesce(e.payload->>'outcome', 'not_recorded') AS outcome,
           (e.payload->>'usage_reported')::boolean AS usage_reported,
           (SELECT sum((a->>'duration_ms')::numeric)
            FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.payload->'attempts') = 'array'
                                           THEN e.payload->'attempts' ELSE '[]'::jsonb END) a
            WHERE jsonb_typeof(a->'duration_ms') = 'number') AS ms
    FROM agent_events e
    WHERE e.kind = 'spend' AND e.run_id = ANY(CAST(:ids AS uuid[]))
)
SELECT run_id, role, model, provider_type, pricing_source,
       count(*) AS calls,
       sum(input_tokens) AS input_tokens, sum(output_tokens) AS output_tokens,
       coalesce(sum(cost_usd) FILTER (WHERE {CLASS_PRICED}), 0) AS cost_usd,
       count(*) FILTER (WHERE {CLASS_PRICED}) AS priced_calls,
       count(*) FILTER (WHERE {CLASS_UNPRICED}) AS unpriced_calls,
       count(*) FILTER (WHERE {CLASS_UNREPORTED}) AS unreported_calls,
       coalesce(sum(ms), 0) AS ms,
       count(*) FILTER (WHERE ms IS NULL) AS untimed_calls,
       count(*) FILTER (WHERE usage_reported IS FALSE) AS untokened_calls
FROM s GROUP BY run_id, role, model, provider_type, pricing_source
"""
# Tool names in order, per ledger and role; arguments out, failed calls in, a
# procedure's calls out (the model did not choose them).
_CALLS = """
SELECT e.run_id::text AS run_id, coalesce(e.payload->>'role', :agent) AS role,
       array_agg(coalesce(e.payload->>'tool', '') ORDER BY e.ts, e.seq) AS tools,
       array_agg(e.ts ORDER BY e.ts, e.seq) AS ats
FROM agent_events e
WHERE e.kind = 'call' AND e.run_id = ANY(CAST(:ids AS uuid[]))
  AND e.payload->>'procedure' IS DISTINCT FROM 'true'
GROUP BY e.run_id, coalesce(e.payload->>'role', :agent)
"""


def _share(k: float, n: float) -> Optional[float]:
    return round(k / n, 4) if n else None


def _empty() -> Dict[str, Any]:
    return {
        "runs": set(),
        "sequences": {},  # run -> tuple of tool names
        "calls": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "ms": 0,
        "untimed_calls": 0,
        "untokened_calls": 0,
        "cost_usd": 0.0,
        "priced_calls": 0,
        "unpriced_calls": 0,
        "unreported_calls": 0,
        "local_calls": 0,
        "containment": 0,
        "declined": 0,
    }


def _add_spend(acc: Dict[str, Any], s: Any) -> None:
    # A model on the operator's own hardware has no dollar figure, priced or not.
    local = s.pricing_source == "zero" and is_local(s.provider_type)
    acc["calls"] += int(s.calls)
    acc["input_tokens"] += int(s.input_tokens)
    acc["output_tokens"] += int(s.output_tokens)
    acc["ms"] += int(s.ms)
    acc["untimed_calls"] += int(s.untimed_calls)
    acc["untokened_calls"] += int(s.untokened_calls)
    if local:
        acc["local_calls"] += int(s.calls)
    else:
        acc["cost_usd"] += float(s.cost_usd)
        acc["priced_calls"] += int(s.priced_calls)
        acc["unpriced_calls"] += int(s.unpriced_calls)
        acc["unreported_calls"] += int(s.unreported_calls)


def _figures(
    acc: Dict[str, Any], total: Dict[str, Any], judged: bool
) -> Dict[str, Any]:
    """A row's counts, with each share of the workflow's total once judged."""

    def share(key: str) -> Optional[float]:
        return _share(acc[key], total[key]) if judged else None

    tokens, total_tokens = (
        acc["input_tokens"] + acc["output_tokens"],
        total["input_tokens"] + total["output_tokens"],
    )
    timed = acc["calls"] - acc["untimed_calls"]
    return {
        "model_calls": {"count": acc["calls"], "share": share("calls")},
        "tokens": {
            "input": acc["input_tokens"],
            "output": acc["output_tokens"],
            "total": tokens,
            "share": _share(tokens, total_tokens) if judged else None,
            # zeros nobody measured: the provider sent no usage
            "not_reported_calls": acc["untokened_calls"],
        },
        # Timed requests only; a call with none is "not recorded", never 0 ms.
        "model_time": {
            "ms": acc["ms"] if timed else None,
            "share": share("ms") if timed else None,
            "timed_calls": timed,
            "not_recorded_calls": acc["untimed_calls"],
        },
        # Dollars over priced calls only; the rest is counted beside, never $0.
        "dollars": {
            "cost_usd": round(acc["cost_usd"], 6) if acc["priced_calls"] else None,
            "share": share("cost_usd") if acc["priced_calls"] else None,
            "priced_calls": acc["priced_calls"],
            "not_priced_calls": acc["unpriced_calls"],
            "usage_not_reported_calls": acc["unreported_calls"],
            "local_calls_no_dollar_figure": acc["local_calls"],
        },
    }


def get_role_figures(
    db: Session,
    time_range: str,
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
) -> Dict[str, Any]:
    """The figures over finished workflow runs that started in the window."""
    start, end, _ = _spend_window(time_range, start, end)
    window = _window_params(start, end)
    db.execute(text("SET LOCAL jit = off"))
    db.execute(text("SET LOCAL work_mem = '64MB'"))

    left_out: Counter = Counter()
    runs: Dict[str, Tuple[str, Optional[int]]] = {}  # run -> (workflow, version)
    for r in db.execute(text(_RUNS), {**window, "uuid": _UUID}):
        if r.left_out:
            left_out[r.left_out] += 1
        else:
            runs[r.run_id] = (r.workflow_id, r.workflow_version)
    left_out["no_run_record"] = int(db.execute(text(_NO_RUN_RECORD), window).scalar())

    ids = sorted(runs)
    p = {"ids": ids, "agent": AGENT_ROLE}
    children = (
        {c.child: (c.parent, c.role) for c in db.execute(text(_CHILDREN), p)}
        if ids
        else {}
    )
    spend = db.execute(text(_SPEND), p).all() if ids else []
    calls = (
        db.execute(text(_CALLS), {**p, "ids": ids + sorted(children)}).all()
        if ids
        else []
    )

    # (run, role) -> its models and its tool sequence
    models: Dict[Tuple[str, str], set] = defaultdict(set)
    for s in spend:
        models[(s.run_id, s.role)].add(s.model)
    # A child's calls interleave with the parent's by time, under the role that ran it.
    timed: Dict[Tuple[str, str], list] = defaultdict(list)
    for c in calls:
        run, role = children.get(c.run_id, (c.run_id, c.role))
        # (ts, ledger, position) keeps the ledger's own order on a tied ts
        timed[(run, role)].extend(
            (at, c.run_id, i, tool) for i, (at, tool) in enumerate(zip(c.ats, c.tools))
        )
    sequence = {k: [t for *_, t in sorted(v)] for k, v in timed.items()}

    rows: Dict[Tuple, Dict[str, Any]] = defaultdict(_empty)
    totals: Dict[Tuple, Dict[str, Any]] = defaultdict(_empty)

    def row_of(run: str, role: Optional[str]) -> Dict[str, Any]:
        wf, version = runs[run]
        key = (wf, version, role, tuple(sorted(models.get((run, role), ()))))
        rows[key]["runs"].add(run)
        return rows[key]

    for run, (wf, version) in runs.items():
        totals[(wf, version)]["runs"].add(run)
    for s in spend:
        _add_spend(row_of(s.run_id, s.role), s)
        _add_spend(totals[runs[s.run_id]], s)
    for (run, role), tools in sequence.items():
        if run in runs:
            row_of(run, role)["sequences"][run] = tuple(tools)

    # Containment a person rejected or undid, on the Phase that proposed it.
    originals = [
        a
        for a in db.query(ApprovalAction)
        .filter(
            ApprovalAction.action_type.in_(list(DONE_STATE)),
            (ApprovalAction.workflow_run_id.in_(ids))
            | (ApprovalAction.parameters["run_id"].astext.in_(ids)),
        )
        .all()
        if not (a.parameters or {}).get("undoes") and (_run_of(a) or "") in runs
    ]
    undone = {
        u.parameters.get("undoes")
        for u in db.query(ApprovalAction)
        .filter(
            ApprovalAction.parameters["undoes"].astext.in_(
                [a.action_id for a in originals]
            ),
            ApprovalAction.status != "rejected",
        )
        .all()
        if by_person(u.approved_by, u.approved_by_principal_id)
    }
    workflow_reversals: Dict[Tuple, Counter] = defaultdict(Counter)
    for a in originals:
        rejected = a.status == "rejected" and by_person(
            a.approved_by, a.approved_by_principal_id
        )
        if not (rejected or a.action_id in undone):
            continue
        run = _run_of(a)
        if a.workflow_phase_id:
            row_of(run, a.workflow_phase_id)["containment"] += 1
        else:
            workflow_reversals[runs[run]]["containment"] += 1

    # A Phase a person declined never ran: its own row, with no model.
    for d in db.execute(
        text(
            "SELECT run_id, phase_id FROM workflow_run_phases "
            "WHERE approval_state = 'rejected' AND run_id = ANY(:ids)"
        ),
        {"ids": ids},
    ):
        wf, version = runs[d.run_id]
        acc = rows[(wf, version, d.phase_id, None)]
        acc["runs"].add(d.run_id)
        acc["declined"] += 1

    # A person's reopen or close against the run's conclusion: on the workflow row.
    found, _ = disagreements(db, window["start"], window["end"])
    for row in found:
        run = (row.agent or {}).get("run_id")
        if row.source in _CASE_SOURCES and run in runs:
            workflow_reversals[runs[run]]["case"] += 1

    workflows = []
    for (wf, version), total in totals.items():
        roles = []
        for (rwf, rversion, role, model_set), acc in rows.items():
            if (rwf, rversion) != (wf, version):
                continue
            n = len(acc["runs"])
            judged = n >= MIN_JUDGED
            declined = model_set is None
            # every run of the role has a sequence; one with no calls is the empty one
            seqs = Counter(
                () if declined else [acc["sequences"].get(r, ()) for r in acc["runs"]]
            )
            top = seqs.most_common(1)[0][1] if seqs else 0
            roles.append(
                {
                    "role": role,
                    "models": list(model_set or ()),
                    "model_note": (
                        "declined before it ran"
                        if declined
                        else None if model_set else "no model recorded"
                    ),
                    "runs": n,
                    "judged": judged,
                    "note": None if judged else "not enough runs to judge",
                    "tool_sequences": {
                        "runs_with_calls": len(acc["sequences"]),
                        "distinct": len(seqs),
                        "most_common_runs": top,
                        "most_common_share": (
                            _share(top, n) if judged and not declined else None
                        ),
                    },
                    **_figures(acc, total, judged),
                    "reversals": {
                        "containment": acc["containment"],
                        "phase_declined": acc["declined"],
                    },
                }
            )
        roles.sort(key=lambda r: (-r["model_calls"]["count"], r["role"], r["models"]))
        reversed_ = workflow_reversals[(wf, version)]
        workflows.append(
            {
                "workflow_id": wf,
                "workflow_version": version,
                "version_note": None if version is not None else "version not recorded",
                "runs": len(total["runs"]),
                "judged": len(total["runs"]) >= MIN_JUDGED,
                "totals": _figures(total, total, False),
                # Reversals that name no role; never summed with the roles' counts.
                "reversals": {
                    "containment": reversed_["containment"],
                    "case": reversed_["case"],
                },
                "roles": roles,
            }
        )
    workflows.sort(
        key=lambda w: (-w["runs"], w["workflow_id"], w["workflow_version"] or -1)
    )
    return {
        "window": {
            "start": window["start"].isoformat(),
            "end": window["end"].isoformat(),
        },
        "floor": MIN_JUDGED,
        "runs": {
            "counted": len(runs),
            "left_out": {
                "not_finished": left_out["not_finished"],
                "no_ledger": left_out["no_ledger"],
                "no_run_record": left_out["no_run_record"],
            },
        },
        "workflows": workflows,
    }
