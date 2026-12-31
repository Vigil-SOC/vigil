"""Each workflow's tools in one read (#6225): held, called, failed, cited, time.

Read-only, stores nothing. Over the last ``run_judge.WINDOW_DAYS`` it reads the
runs the run judge reads (:func:`core.supervisory.checks.run_judge.selection`)
and, per workflow (``workflow_runs.workflow_id``), per phase for compose runs,
and per tool:

- held: runs one of whose own frames offered the tool, by the role rule of
  :mod:`core.supervisory.run_model`: investigate and hunt frames of role
  ``agent``; for the rest every role but the reader's (a compose phase's frames
  carry its id).
- calls: the model's own calls by the run judge's role rule, Vigil's
  bookkeeping tools (``_OWN_TOOLS``) left out.
- failed: calls whose class is not ``served``. A call journaled before calls
  carried their class is read by the agent layer's ``classOf``.
- cited: served calls whose ref the run's review cited. Only investigate writes
  ``review.cited``, so it is null, never 0, for every other kind.
- median_ms: the calls' median ``duration_ms``.

Each tool names the need it answers: its binding's capability in force, else
the tool itself (as ``playbook_resolver.candidates_for`` names a need that is no
capability).

Per workflow it also counts calls in turns 1-``EARLY_TURNS`` by tool and entity
kind. A call's entity kind is that of an opening entity key (the run's ``facts``
event ``keys``, ``kind:value``) whose value is one of the call's argument
values, compared without case. A call matching keys of two kinds counts under
each; one matching none counts under no kind (``entity_kind`` null).

Given a model id, it reads only the runs under that model
(:mod:`core.supervisory.run_model`), and each workflow says how many it left
out (``left_out``): the read the checks on a model's work make (#6956). The
page's record reads every run.

The page's record also gives each compose Phase its procedure standing
(:func:`standings`, #7755), worked out when read.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import (
    Float,
    Integer,
    and_,
    case,
    cast,
    func,
    literal,
    literal_column,
    select,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB

from core.integrations import bindings
from core.shared_facts import FAILURE_KIND_PROPS
from core.storage.models.workflow import WorkflowRun
from core.storage.unit_of_work import unit_of_work
from core.supervisory.checks.run_judge import (
    _OWN_TOOLS,
    WINDOW_DAYS,
    models_call,
    run_kind,
    selection,
)
from core.supervisory.feedback import _naive
from core.supervisory.run_model import AGENT_ONLY, SIDE_ROLES
from core.supervisory.run_model import events as _events
from core.supervisory.run_model import ledger_of, run_model

EARLY_TURNS = 3
# classOf (services/agent/core/record.ts): a failure the estate caused, or might have (undetermined).
_GAP_FAILURES = tuple(k for k, v in FAILURE_KIND_PROPS.items() if v["visibility_gap"])


def record(
    now: datetime | None = None, days: int = WINDOW_DAYS, model: str | None = None
) -> dict[str, Any]:
    """The tool record: per workflow, its runs, tools and early lookups. With
    ``model``, only the runs under it, and per workflow the runs left out."""
    end = _naive(now or datetime.now(UTC))
    ledger = ledger_of(WorkflowRun.run_id)
    if model is None:
        under = true()
    else:
        its_model, models = run_model(run_kind(), ledger)
        under = and_(models == 1, its_model == model)
    every = (
        selection(
            end - timedelta(days=days),
            end,
            WorkflowRun.workflow_id.label("workflow_id"),
            WorkflowRun.workflow_name.label("workflow_name"),
            run_kind().label("kind"),
            ledger.label("ledger"),
            under.label("under"),
        )
        .where(ledger.isnot(None))
        .cte("tool_every_run")
    )
    runs = select(every).where(every.c.under).cte("tool_runs")
    key = (runs.c.workflow_id, runs.c.kind)

    # Held: one row per run, phase and tool its own frames offered.
    frame = _events.alias("frame")
    frame_role = frame.c.payload["role"].astext
    offered = (
        func.jsonb_array_elements(frame.c.payload["tools"])
        .table_valued("value", joins_implicitly=True)
        .render_derived()
    )
    offered_id = offered.c.value.op("->>")("id")
    compose = runs.c.kind == "compose"
    frame_phase = case((compose, frame_role))
    held = (
        select(
            *key,
            frame_phase.label("phase"),
            offered_id.label("tool"),
            func.count(func.distinct(runs.c.ledger)).label("held"),
        )
        .select_from(runs)
        .join(frame, and_(frame.c.run_id == runs.c.ledger, frame.c.kind == "frame"))
        .join(offered, true())
        .where(
            case(
                (runs.c.kind.in_(AGENT_ONLY), frame_role == "agent"),
                else_=frame_role.notin_(SIDE_ROLES),
            ),
            offered_id.notin_(_OWN_TOOLS),
        )
        .group_by(*key, frame_phase, offered_id)
    )

    # Calls: the model's own, each with its class and whether it was cited.
    call = _events.alias("call")
    payload = call.c.payload
    tool = payload["tool"].astext
    served = (
        func.coalesce(
            payload["class"].astext,
            case(
                (payload["ok"].as_boolean().is_(True), "served"),
                (payload["failure"].astext.in_(_GAP_FAILURES), "visibility_gap"),
                else_="defect",
            ),
        )
        == "served"
    )
    review = _events.alias("review")
    cited = (
        select(literal(1))
        .where(
            review.c.run_id == call.c.run_id,
            review.c.kind == "review",
            review.c.payload["cited"].has_key(payload["ref"].astext),
        )
        .exists()
    )
    calls = (
        select(
            *key,
            runs.c.ledger,
            case((compose, payload["role"].astext)).label("phase"),
            tool.label("tool"),
            served.label("served"),
            and_(served, cited).label("cited"),
            cast(payload["duration_ms"].astext, Float).label("duration_ms"),
            cast(payload["turn"].astext, Integer).label("turn"),
            payload["arguments"].astext.label("arguments"),
        )
        .select_from(runs)
        .join(call, and_(call.c.run_id == runs.c.ledger, call.c.kind == "call"))
        .where(models_call(call, runs.c.kind), tool.notin_(_OWN_TOOLS))
        .cte("tool_calls")
    )
    c = calls.c
    called = select(
        c.workflow_id,
        c.kind,
        c.phase,
        c.tool,
        func.count().label("calls"),
        func.count().filter(~c.served).label("failed"),
        func.count().filter(c.cited).label("cited"),
        func.percentile_cont(0.5).within_group(c.duration_ms).label("median_ms"),
    ).group_by(c.workflow_id, c.kind, c.phase, c.tool)

    # Early lookups: which opening entity kinds each early call's arguments name.
    args = case(
        (
            func.pg_input_is_valid(c.arguments, "jsonb"),
            cast(c.arguments, JSONB),
        )
    )
    value = (
        func.jsonb_path_query(args, literal_column("'strict $.**'::jsonpath"))
        .table_valued("value", joins_implicitly=True)
        .render_derived()
        .alias("arg")
    )
    facts = _events.alias("facts")
    opening = (
        func.jsonb_array_elements_text(facts.c.payload["keys"])
        .table_valued("value", joins_implicitly=True)
        .render_derived()
        .alias("opening")
    )
    entity_kind = func.split_part(opening.c.value, ":", 1)
    matched = (
        select(entity_kind.label("entity_kind"))
        .distinct()
        .select_from(facts)
        .join(opening, true())
        .join(value, true())
        .where(
            facts.c.run_id == c.ledger,
            facts.c.kind == "facts",
            func.jsonb_typeof(value.c.value).in_(("string", "number")),
            # Keys of most kinds are case-folded where they are made.
            func.lower(
                func.substr(opening.c.value, func.strpos(opening.c.value, ":") + 1)
            )
            == func.lower(value.c.value.op("#>>")(literal_column("'{}'::text[]"))),
        )
        .lateral("matched")
    )
    early = (
        select(
            c.workflow_id,
            c.kind,
            c.tool,
            matched.c.entity_kind,
            func.count().label("calls"),
            func.count(func.distinct(c.ledger)).label("runs"),
        )
        .select_from(calls)
        .outerjoin(matched, true())
        .where(c.turn <= EARLY_TURNS)
        .group_by(c.workflow_id, c.kind, c.tool, matched.c.entity_kind)
    )

    # Every run, so a workflow whose runs were all left out still says so.
    per_run = select(
        every.c.workflow_id,
        every.c.kind,
        func.max(every.c.workflow_name),
        func.count().filter(every.c.under),
        func.count().filter(~every.c.under),
    ).group_by(every.c.workflow_id, every.c.kind)

    with unit_of_work() as session:
        workflow_rows = session.execute(per_run).all()
        held_rows = session.execute(held).all()
        called_rows = session.execute(called).all()
        early_rows = session.execute(early).all()
    out = _shape(days, workflow_rows, held_rows, called_rows, early_rows)
    if model is None:
        standing = standings()
        for w in out["workflows"]:
            del w["left_out"]
            if w["kind"] == "compose":
                w["standings"] = standing.get(w["workflow_id"], {})
    else:
        out["model"] = model
    return out


def _shape(days, workflow_rows, held_rows, called_rows, early_rows) -> dict[str, Any]:
    in_force = bindings.merged()

    def need(tool: str) -> str:
        binding = in_force.get(tool)
        return binding.capability if binding and binding.capability else tool

    workflows: dict[tuple, dict[str, Any]] = {
        (wid, kind): {
            "workflow_id": wid,
            "name": name,
            "kind": kind,
            "runs": n,
            "left_out": left,
            "tools": {},
            "early": [],
        }
        for wid, kind, name, n, left in workflow_rows
    }

    def row(wid, kind, phase, tool):
        tools = workflows[(wid, kind)]["tools"]
        return tools.setdefault(
            (phase, tool),
            {
                "phase": phase,
                "tool": tool,
                "need": need(tool),
                "held": 0,
                "calls": 0,
                "failed": 0,
                # Only investigate writes review.cited.
                "cited": 0 if kind == "investigate" else None,
                "median_ms": None,
            },
        )

    for wid, kind, phase, tool, n in held_rows:
        row(wid, kind, phase, tool)["held"] = n
    for wid, kind, phase, tool, n, failed, cited, median in called_rows:
        r = row(wid, kind, phase, tool)
        r.update(
            calls=n, failed=failed, median_ms=None if median is None else round(median)
        )
        if r["cited"] is not None:
            r["cited"] = cited
    for wid, kind, tool, entity_kind, n, n_runs in early_rows:
        workflows[(wid, kind)]["early"].append(
            {"tool": tool, "entity_kind": entity_kind, "calls": n, "runs": n_runs}
        )

    out = []
    for w in sorted(workflows.values(), key=lambda w: (-w["runs"], w["workflow_id"])):
        w["tools"] = sorted(
            w["tools"].values(),
            key=lambda r: (r["phase"] or "", -r["calls"], -r["held"], r["tool"]),
        )
        w["early"].sort(key=lambda e: (-e["calls"], e["tool"], e["entity_kind"] or "~"))
        out.append(w)
    return {"days": days, "early_turns": EARLY_TURNS, "workflows": out}


def standings() -> dict[str, dict[str, dict[str, Any]]]:
    """Per compose workflow and Phase the ``procedures`` check read, or that has
    a procedure, card or record: its standing, worked out now.

    Key ``*`` stands for every other Phase of a workflow the check read.

    - ``state``: ``promoted`` (an entry in force, ``by`` and ``at`` its own),
      ``suggested`` (a live card, by the check), ``demoted`` (Vigil's last undo
      was a demotion), ``not_judged`` with ``reason`` from the check's coverage
      subjects, or ``none``: read, and nothing it calls repeats.
    - promoted or demoted: ``promoted_runs`` and ``hand_backs`` (Compose
      ``procedure`` events in the promotion), ``calls_before`` and
      ``calls_after`` (the agent's own calls per run, procedure calls left out,
      in the ``WINDOW_DAYS`` before it and during it; null with no runs), and
      ``no_other_call`` (promoted runs in which the agent made no call).
    """
    from core.storage.models.supervisory import (
        SupervisoryHistory,
        SupervisorySuggestion,
    )
    from core.supervisory import procedure, worker
    from core.supervisory.store import LIVE, PROCEDURE

    subjects = (worker.coverage().get("procedures") or {}).get("subjects") or {}
    out: dict[str, dict[str, dict[str, Any]]] = {}

    def put(wid: str, phase: str, **standing: Any) -> None:
        out.setdefault(wid, {}).setdefault(phase, standing)

    with unit_of_work() as session:
        row = procedure.stored(session)
        value = row.value if row is not None and isinstance(row.value, dict) else {}
        live = session.execute(
            select(
                SupervisorySuggestion.setting_key,
                SupervisorySuggestion.check_name,
                SupervisorySuggestion.found_at,
            ).where(
                SupervisorySuggestion.setting_key.startswith(PROCEDURE),
                SupervisorySuggestion.state.in_(LIVE),
            )
        ).all()
        newest = (
            select(func.max(SupervisoryHistory.id))
            .where(SupervisoryHistory.setting_key.startswith(PROCEDURE))
            .group_by(SupervisoryHistory.setting_key)
        )
        last = (
            session.execute(
                select(SupervisoryHistory).where(SupervisoryHistory.id.in_(newest))
            )
            .scalars()
            .all()
        )
        applied_at = dict(
            session.execute(
                select(
                    SupervisoryHistory.suggestion_id, func.max(SupervisoryHistory.at)
                )
                .where(
                    SupervisoryHistory.suggestion_id.in_(
                        [h.suggestion_id for h in last]
                    ),
                    SupervisoryHistory.outcome == "applied",
                )
                .group_by(SupervisoryHistory.suggestion_id)
            ).all()
        )
        session.expunge_all()

    for wid, phases in value.items():
        for phase, entry in (phases if isinstance(phases, dict) else {}).items():
            if isinstance(entry, dict) and entry.get("calls"):
                at = entry.get("at")
                put(
                    wid,
                    phase,
                    state="promoted",
                    by=entry.get("by"),
                    at=at,
                    **_figures(wid, phase, at, None),
                )
    for key, check_name, found_at in live:
        wid, phase = procedure.parts(key)
        put(
            wid,
            phase,
            state="suggested",
            by=check_name or "procedures",
            at=found_at.isoformat() if found_at else None,
        )
    for h in last:
        demoted = (h.context or {}).get("demoted") if h.outcome == "undone" else None
        if demoted is None:
            continue
        wid, phase = procedure.parts(h.setting_key)
        since = applied_at.get(h.suggestion_id)
        put(
            wid,
            phase,
            state="demoted",
            by=h.actor,
            at=h.at.isoformat(),
            **_figures(wid, phase, since, h.at),
        )
    for wid, subject in subjects.items():
        if not isinstance(subject, dict):
            continue
        for phase, why in (subject.get("phases") or {}).items():
            put(wid, phase, state="not_judged", reason=why)
        # Any other Phase of a workflow read: not judged with the workflow's
        # reason, or read with nothing that repeats.
        reason = subject.get("not_judged")
        out.setdefault(wid, {})["*"] = (
            {"state": "not_judged", "reason": reason} if reason else {"state": "none"}
        )
    return out


def _figures(wid: str, phase: str, since: Any, until: Any) -> dict[str, Any]:
    """A promotion's counts from ``since`` to ``until`` (now when None)."""
    from core.supervisory.procedure_step import _at, timed_events

    since = _at(since)
    if since is None:  # no readable start: nothing counted, never a 0
        return {
            "promoted_runs": None,
            "hand_backs": None,
            "calls_before": None,
            "calls_after": None,
            "no_other_call": None,
        }
    e = timed_events.alias("e")
    p = e.c.payload
    mine = and_(
        WorkflowRun.workflow_id == wid,
        p["phase_id"].astext == phase,
        e.c.ts > since,
        *([e.c.ts <= until] if until is not None else []),
    )
    of_workflow = ledger_of(WorkflowRun.run_id) == e.c.run_id
    call = _events.alias("call")
    cp = call.c.payload
    with unit_of_work() as session:
        promoted = session.execute(
            select(e.c.run_id, p["handed_back"].astext)
            .select_from(e)
            .join(WorkflowRun, of_workflow)
            .where(e.c.kind == "procedure", mine)
        ).all()
        before = (
            session.execute(
                select(e.c.run_id)
                .distinct()
                .select_from(e)
                .join(WorkflowRun, of_workflow)
                .where(
                    e.c.kind == "phase",
                    WorkflowRun.workflow_id == wid,
                    p["phase_id"].astext == phase,
                    e.c.ts <= since,
                    e.c.ts > since - timedelta(days=WINDOW_DAYS),
                )
            )
            .scalars()
            .all()
        )
        runs = [r for r, _ in promoted] + list(before)
        calls = (
            dict(
                session.execute(
                    select(call.c.run_id, func.count())
                    .where(
                        call.c.run_id.in_(runs),
                        call.c.kind == "call",
                        cp["role"].astext == phase,
                        models_call(call, literal("compose")),
                        cp["tool"].astext.notin_(_OWN_TOOLS),
                    )
                    .group_by(call.c.run_id)
                ).all()
            )
            if runs
            else {}
        )
    after = [r for r, _ in promoted]

    def per_run(ids: list) -> float | None:
        return round(sum(calls.get(r, 0) for r in ids) / len(ids), 1) if ids else None

    return {
        "promoted_runs": len(after),
        "hand_backs": sum(1 for _, why in promoted if why),
        "calls_before": per_run(list(before)),
        "calls_after": per_run(after),
        "no_other_call": sum(1 for r in after if not calls.get(r)),
    }
