"""One reading of a case's state, shared by the case page and the list.

A case status and an investigation status are different facts. The pill is
this function, not a copy of it in the client.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Mapping, Optional, Sequence

from sqlalchemy.orm import object_session

from core.agents.projections import run_id_for
from core.cases.case_record import headline
from core.cases.closure import (
    AGENT_KINDS,
    CHANNEL_AGENT,
    REASON_NONE,
    api_category,
    closer_kind,
    exact_outcome,
    person_concluded,
    trust_word,
)
from core.cases.combined_state import budget_health as _budget_health
from core.cases.combined_state import combined_state as _combined_state
from core.storage.models import (
    LIVE_CASE_STATES,
    LIVE_INVESTIGATION_STATUSES,
    Case,
    CaseClosureInfo,
    Investigation,
    Principal,
    User,
    WorkflowRun,
)
from core.workflows.run_status import RUN_CASE_STATE, STOPPED_RUN_STATUSES


def combined_state(
    case_status: Optional[str], investigation_statuses: Sequence[str]
) -> str:
    """Newest-first investigation statuses, via the queue's one function.

    A closed case is ``closed``. The newest live investigation contributes its
    status. Otherwise the case status stands.
    """
    live = next(
        (status for status in investigation_statuses if status in LIVE_CASE_STATES),
        None,
    )
    return _combined_state(case_status, live) or "open"


def budget_health(cost_usd: float, max_cost_usd: float) -> str:
    """The queue's 75 / 90 word. No cap reads as healthy."""
    return _budget_health(cost_usd, max_cost_usd) or "healthy"


def investigation_ref(investigation: Investigation) -> dict:
    """The case page's view of one investigation.

    ``run_id`` is ``run_id_for`` of this row. A shadow adjudication is a
    different id and is not this run.
    """
    created = investigation.created_at
    return {
        "investigation_id": investigation.investigation_id,
        "status": investigation.status,
        "workflow_id": investigation.workflow_id,
        "run_id": run_id_for(investigation.investigation_id),
        "live": investigation.status in LIVE_INVESTIGATION_STATUSES,
        "cost_usd": float(investigation.cost_usd or 0),
        "max_cost_usd": float(investigation.max_cost_usd or 0),
        "budget_health": budget_health(
            float(investigation.cost_usd or 0), float(investigation.max_cost_usd or 0)
        ),
        "iteration_count": int(investigation.iteration_count or 0),
        "created_at": created.isoformat() if created is not None else None,
    }


def _is_uuid(text: str) -> bool:
    try:
        uuid.UUID(text)
        return True
    except ValueError:
        return False


def _run_name(session, case_id: str, by: str) -> Optional[str]:
    """The workflow a run id names, from its run or the case's investigation."""
    run = session.get(WorkflowRun, by)
    if run is not None:
        return run.workflow_name or run.workflow_id
    investigation = next(
        (
            row
            for row in session.query(Investigation).filter(
                Investigation.case_id == case_id
            )
            if run_id_for(row.investigation_id) == by
        ),
        None,
    )
    return investigation.workflow_id if investigation is not None else None


def _reason_giver(closure: CaseClosureInfo) -> str:
    """Who gave the standing reason, looked up from the stored id when shown."""
    by = closure.standing_reason_by
    session = object_session(closure)
    if not by or session is None:
        return ""
    principal = session.get(Principal, by)
    if principal is not None and (principal.label or "").strip():
        return principal.label.strip()
    user = session.get(User, by)
    if user is not None and user.username:
        return user.username
    named = None if principal is not None else _run_name(session, closure.case_id, by)
    # A run we no longer have, or a person erased: never the raw id.
    return named or ("" if principal is not None or _is_uuid(by) else by)


def closure_view(closure: Optional[CaseClosureInfo]) -> Optional[dict]:
    if closure is None:
        return None
    # The line names the person from the kept text. The word is derived.
    shown = (getattr(closure, "closed_by_text", None) or "").strip()
    # No username beside the principal: a run's agent, named as the record names it.
    session = object_session(closure)
    if session is not None and closure.closed_by and shown == closure.closed_by:
        principal = session.get(Principal, closure.closed_by)
        shown = (principal.label if principal else None) or shown
        # A run's dismissal stores its run id: name the workflow that closed it.
        if principal is None and closure.close_channel == CHANNEL_AGENT:
            shown = _run_name(session, closure.case_id, closure.closed_by) or (
                "agent" if _is_uuid(closure.closed_by) else shown  # never the raw id
            )
    kind = trust_word(getattr(closure, "close_channel", None))
    closer = closer_kind(
        getattr(closure, "close_channel", None),
        getattr(closure, "closed_by_run_id", None),
    )
    # The one text every reader starts from: the standing close's own reason.
    verdict = (closure.standing_reason or "").strip()
    return {
        "closure_category": api_category(closure.closure_category),
        "outcome": exact_outcome(closure.closure_category),
        "false_positive_cause": closure.false_positive_cause,
        "closed_by": shown or closure.closed_by or "",
        # analyst | agent | jira, kept for API consumers; ``closer_kind`` is the
        # full kind the console reads (person, run, chat, api_token, mcp, jira,
        # local, unrecorded), from ``closure.closer_kind`` (#7154).
        "closed_by_kind": kind,
        "closer_kind": closer,
        "closed_at": closure.closed_at.isoformat() if closure.closed_at else None,
        "concluded_at": (
            closure.concluded_at.isoformat() if closure.concluded_at else None
        ),
        # An agent's note is its whole report, shown below; the banner gets its first sentence.
        # A token's, chat's or outside client's reason has no report below it (#7154).
        "verdict": headline(verdict) if closer in AGENT_KINDS else verdict,
        "verdict_by": _reason_giver(closure) if verdict else "",
        # given | none | before: "before" is text that may be from an earlier close.
        "verdict_state": closure.standing_reason_state or REASON_NONE,
        # A person's conclusion, which stands through a reopen (#7004).
        "person_conclusion": session is not None and person_concluded(session, closure),
        # An agent's challenge to it, open or answered (#7005, #7006).
        "challenge": challenge_view(session, getattr(closure, "challenge", None)),
    }


def answer_view(session, answered: Optional[Mapping]) -> Optional[dict]:
    """A person's answer to a challenge, the answerer named live (#7006)."""
    if not isinstance(answered, Mapping):
        return None
    by = answered.get("by")
    principal = session.get(Principal, by) if session is not None and by else None
    return {
        "answer": answered.get("answer"),
        "at": answered.get("at"),
        "reason": answered.get("reason") or "",
        "by": (principal.label if principal else None) or "a person",
        "replaced": answered.get("replaced"),
        "category": answered.get("category"),
    }


def _may_open(session, case_id: Optional[str]) -> bool:
    """Whether the caller may open ``case_id``; a demo session has no row."""
    if not case_id:
        return False
    if session is None:
        return True
    from core.auth.permissions import may_read_case

    case = session.get(Case, case_id)
    return case is not None and may_read_case(case)


def challenge_view(session, challenge: Optional[Mapping]) -> Optional[dict]:
    """What the case page shows of a challenge: the agent's conclusion, its
    evidence and runs, the conclusion it questions, and any answer."""
    if not isinstance(challenge, Mapping):
        return None
    from core.cases import case_alarm

    stood = challenge.get("stood")
    raised_from = challenge.get("from_case")
    ended = challenge.get("ended")
    readable = _may_open(session, raised_from)
    pieces = [
        one for one in challenge.get("evidence") or [] if isinstance(one, Mapping)
    ]
    # A run of a case the caller can't open is that case's too: not shown.
    opens = {
        c: _may_open(session, c) for c in {p.get("from_case") for p in pieces} if c
    }
    hidden_runs = {
        p.get("run_id")
        for p in pieces
        if p.get("from_case") and not opens[p["from_case"]]
    }
    return {
        "conclusion": challenge.get("conclusion"),
        # The case that raised it (#7170), and whether the caller may open it:
        # one they can't is not named (#7172), as Needs you does.
        "from_case": raised_from if readable else None,
        "from_case_hidden": bool(raised_from) and not readable,
        # How it ended with no answer (#7172).
        "ended": (
            {"reason": ended.get("reason"), "at": ended.get("at")}
            if isinstance(ended, Mapping)
            else None
        ),
        "raised_at": challenge.get("raised_at"),
        "stood_category": stood.get("category") if isinstance(stood, Mapping) else None,
        "evidence": [
            {
                "text": one.get("text") or "",
                "finding_ids": list(one.get("finding_ids") or []),
                "run_id": (
                    None if one.get("run_id") in hidden_runs else one.get("run_id")
                ),
                "at": one.get("at"),
            }
            for one in pieces
        ],
        "finding_ids": list(challenge.get("finding_ids") or []),
        "runs": [r for r in challenge.get("runs") or [] if r not in hidden_runs],
        "answered": answer_view(session, challenge.get("answered")),
        # Who was told, the follow-up and its page (#7142).
        "followup": case_alarm.challenge_followup(session, challenge),
    }


def run_cap(run: WorkflowRun) -> float:
    """The run's cost ceiling: what the agent layer reported, else what it was asked.

    The SQL of ``case_repository._case_runs`` reads the same two, in the same order.
    A run that reported nothing and was asked nothing has no cap, which reads 0.
    """
    if run.max_cost_usd is not None:
        return float(run.max_cost_usd)
    asked = (run.trigger_context or {}).get("max_cost_usd")
    if isinstance(asked, bool) or not isinstance(asked, (int, float, str)):
        return 0.0
    try:
        return max(float(asked), 0.0)
    except ValueError:
        return 0.0


def run_ref(run: WorkflowRun, steps: int = 0) -> dict:
    """The case page's view of a run that has no ``Investigation`` row.

    A hunt's iteration is what it last reported; a run that reports none, compose,
    reads its ``steps``, the phases it has recorded.
    """
    state = RUN_CASE_STATE.get(run.status)
    cost = float(run.total_cost_usd or 0)
    cap = run_cap(run)
    return {
        "investigation_id": None,
        "status": run.status,
        "workflow_id": run.workflow_id,
        "workflow_name": run.workflow_name,
        "workflow_version": run.workflow_version,
        "run_id": run.run_id,
        "live": state is not None,
        "cost_usd": cost,
        "max_cost_usd": cap,
        "budget_health": budget_health(cost, cap),
        "iteration_count": int(
            run.iteration_count if run.iteration_count is not None else steps
        ),
        "created_at": run.started_at.isoformat() if run.started_at else None,
        "spawned_by": spawned_by(run.triggered_by),
    }


def spawned_by(triggered_by: Optional[str]) -> Optional[str]:
    """The run whose handoff started this one, from ``handoff:<run>:<case>``."""
    parts = (triggered_by or "").split(":")
    return parts[1] if len(parts) >= 3 and parts[0] == "handoff" and parts[1] else None


# A run's terminal that says its report does not stand, though status may read completed.
_SHORT_OUTCOMES = ("data_starved", "budget_exhausted", "aborted", "abandoned")
# What picked the case's run, by the tier of the run it picked.
PRIMARY_BASIS = (
    "newest grounded",
    "newest, grounding unread",
    "newest, no run on the case stands",
)


def _tier(ref: Mapping) -> int:
    """0 stands, 1 unread, 2 does not stand; checked 2, then 0, then 1.

    A missing fact is unread, never bad: a live run, a row from before the facts
    were written, a plugin that does not cite all land in 1.
    """
    count = ref.get("citation_count")
    if (
        ref.get("outcome") in _SHORT_OUTCOMES
        or ref.get("status") in STOPPED_RUN_STATUSES
        or ref.get("capped") is True
        or count == 0
        or ref.get("grounded") is False
    ):
        return 2
    if (
        ref.get("outcome") == "completed"
        and ref.get("capped") is False
        and count is not None
        and count >= 1
    ):
        return 0
    return 1


def withheld_ref(
    run_id: str, status: str, started: Optional[datetime], origin: str
) -> dict:
    """A run of a deleted case, listed for every reader: its id, state and origin.
    What describes the work (workflow, cost, steps) is not in it."""
    state = RUN_CASE_STATE.get(status)
    return {
        "investigation_id": None,
        "status": status,
        "workflow_id": "",
        "run_id": run_id,
        "live": state is not None or status in LIVE_INVESTIGATION_STATUSES,
        "created_at": started.isoformat() if started else None,
        "origin_case_id": origin,
        "withheld": True,
    }


def primary_choice(refs: Sequence[dict]) -> tuple[Optional[dict], Optional[str]]:
    """The case's run and what picked it, the one place either is decided.

    A hunt's handoff starts a root-cause run on the case it escalates, and that run
    is newer than the hunt; it is the hunt's follow-up, not the case's run. So only
    refs whose starter is not on the case are eligible, or every ref when a chain of
    handoffs leaves none. Among those, the newest of the best tier: a report that
    stands, then one unread, then one that does not stand. Newest first in, as
    ``case_run_refs`` returns them. ``(None, None)`` only when there is no ref.
    """
    refs = [ref for ref in refs if not ref.get("withheld")]
    listed = {ref["run_id"] for ref in refs}
    eligible = [ref for ref in refs if ref.get("spawned_by") not in listed] or list(
        refs
    )
    if not eligible:
        return None, None
    tier = min(_tier(ref) for ref in eligible)
    picked = next(ref for ref in eligible if _tier(ref) == tier)
    return picked, PRIMARY_BASIS[tier]


def primary_ref(refs: Sequence[dict]) -> Optional[dict]:
    """The case's run, as ``primary_choice`` picks it."""
    return primary_choice(refs)[0]


def run_ids(
    investigations: Sequence[Investigation], runs: Sequence[WorkflowRun]
) -> list[str]:
    """Every run id ``case_run_refs`` lists, for ``list_run_facts``."""
    return [run_id_for(item.investigation_id) for item in investigations] + [
        run.run_id for run in runs
    ]


def case_run_refs(
    investigations: Sequence[Investigation],
    runs: Sequence[WorkflowRun],
    steps: Mapping[str, int] = {},
    facts: Mapping[str, Mapping] = {},
    origins: Mapping[str, str] = {},
    withheld: Sequence[dict] = (),
) -> list[tuple[dict, str]]:
    """Investigation and run refs together, newest first, each with its state word.

    An investigation's run is ``run_id_for`` of it, which may also be a
    ``workflow_runs`` row; that run is listed once, as the investigation. ``steps``
    is phases recorded per run id, for a run that reports no iteration. ``facts`` is
    ``list_run_facts`` of the same ids: what each run's report stands on, merged in.
    ``origins`` names the case a run a merge moved here ran on; ``withheld`` are the
    refs of runs whose case is deleted, listed with their state only.
    """
    items: list[tuple[datetime, dict, str]] = [
        (item.created_at or datetime.min, investigation_ref(item), item.status)
        for item in investigations
    ]
    seen = {ref["run_id"] for _, ref, _ in items}
    items += [
        (
            run.started_at or datetime.min,
            run_ref(run, steps.get(run.run_id, 0)),
            RUN_CASE_STATE.get(run.status, run.status),
        )
        for run in runs
        if run.run_id not in seen
    ]
    for _, ref, _ in items:
        ref.update(facts.get(ref["run_id"], {}))
        if ref["run_id"] in origins:
            ref["origin_case_id"] = origins[ref["run_id"]]
    items += [
        (
            (
                datetime.fromisoformat(ref["created_at"])
                if ref["created_at"]
                else datetime.min
            ),
            ref,
            RUN_CASE_STATE.get(ref["status"], ref["status"]),
        )
        for ref in withheld
        if ref["run_id"] not in seen
    ]
    items.sort(key=lambda item: (item[0], item[1]["run_id"]), reverse=True)
    return [(ref, state) for _, ref, state in items]


def detail_fields(
    case_status: Optional[str],
    investigations: Sequence[Investigation],
    closure: Optional[CaseClosureInfo],
    runs: Sequence[WorkflowRun] = (),
    steps: Mapping[str, int] = {},
    facts: Mapping[str, Mapping] = {},
    origins: Mapping[str, str] = {},
    withheld: Sequence[dict] = (),
) -> dict:
    """Extras on ``GET /cases/{id}``. Inputs are newest first; so is the output."""
    refs = case_run_refs(investigations, runs, steps, facts, origins, withheld)
    primary, basis = primary_choice([ref for ref, _ in refs])
    for ref, _ in refs:
        ref["primary"] = ref is primary
    return {
        "combined_state": combined_state(case_status, [state for _, state in refs]),
        "investigations": [ref for ref, _ in refs],
        "primary_basis": basis,
        "closure": closure_view(closure),
    }
