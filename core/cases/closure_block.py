"""The disposition block appended to a case's closure notes (#6483).

One renderer. ``close_case`` appends it after the settle, in that transaction.
The preview endpoint calls the same function and does not close the case.
The date is the line under the heading and is left out of the re-close
comparison, so a later day does not append a block whose lines are unchanged.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import exists, func, or_, select
from sqlalchemy.orm import Session

from core.cases.agent_closure import actor_identity, closing_person
from core.response.approval_service import (
    ACCEPTED,
    ENDED,
    NOT_TAKEN,
    OPEN_FIX,
    PRACTICE,
    PRACTICE_WORDS,
    PROPOSED,
    REJECTED,
    ActionStatus,
    ApprovalActionRow,
    _case_ids_for_action,
    _case_lookups,
    _not_the_cases_ask,
    _restricted_cases,
    _row_to_pending,
    disposition_of,
    ended_by_close,
    settled_close_reason,
    still_proposed_elsewhere,
)
from core.response.proposal_targets import DONE_STATE, UNDONE_STATE
from core.storage.models import (
    CaseClosureInfo,
    Investigation,
    WorkflowRun,
    case_findings,
)
from core.time import utcnow

# The line a re-close finds. Exact, so the comparison is exact.
HEADING = "Vigil recommendations"

_GROUPS = (
    (ACCEPTED, "Accepted"),
    (REJECTED, "Rejected"),
    (NOT_TAKEN, "Not taken"),
    (ENDED, "Ended"),
)


def _flat(value: Optional[str]) -> str:
    return " ".join((value or "").split())


def _title(row: ApprovalActionRow) -> str:
    return _flat(row.title) or row.action_id


def _who(actor: Optional[str]) -> str:
    return _flat(actor) or "unknown"


def _again(row: ApprovalActionRow, result: dict) -> bool:
    """Whether the row was approved again after the attempt ``result`` records."""
    if result.get("state") == ActionStatus.FAILED.value:
        return True  # a failed row is approved again only by being approved again
    try:
        started = datetime.fromisoformat(result.get("started_at") or "")
    except ValueError:
        return False
    return bool(row.approved_at and row.approved_at > started)


def _fix_result(row: ApprovalActionRow, state: str) -> str:
    said = {
        "pr_opened": "pull request opened by Vigil",
        "ticket_opened": "ticket opened by Vigil",
        "in_repo": "already in the repository, nothing opened by Vigil",
    }[state]
    outcome = (row.parameters or {}).get("fix_outcome")
    word = outcome.get("outcome") if isinstance(outcome, dict) else None
    return (
        f"{said}, {word}"
        if word in ("rejected", "cleared", "reopened", "fixed")
        else said
    )


def _result(row: ApprovalActionRow, ends: bool) -> str:
    """What the act recorded at the close. "Carried out" only on the vendor's
    word; a state this does not recognise reads as unconfirmed."""
    params = row.parameters if isinstance(row.parameters, dict) else {}
    result = row.execution_result if isinstance(row.execution_result, dict) else {}
    state = result.get("state")
    not_by_vigil = "not carried out by Vigil"
    if state == PRACTICE:
        return PRACTICE_WORDS
    if row.status == ActionStatus.ACCEPTED.value:
        return not_by_vigil
    if row.action_type == OPEN_FIX and row.status == ActionStatus.EXECUTED.value:
        if state == "kept_on_row":
            return not_by_vigil
        if state in ("pr_opened", "ticket_opened", "in_repo"):
            return _fix_result(row, state)
    if row.status == ActionStatus.FAILED.value:
        return "failed"
    if row.status == ActionStatus.APPROVED.value:
        if not _row_to_pending(row).can_carry_out:
            return not_by_vigil  # older acts Vigil could not run, stored approved
        hold = ", held by the stop" if row.held else ""
        if state and _again(row, result):
            failed = state == ActionStatus.FAILED.value
            earlier = "failed" if failed else "not confirmed"
            return f"earlier attempt {earlier}, approved again and not run since{hold}"
        if state:
            return "started, result not confirmed"
        return f"not run{hold}"
    if row.status == ActionStatus.EXECUTED.value:
        done = DONE_STATE.get(row.action_type)
        undone = result.get("undone_by") or state == UNDONE_STATE.get(row.action_type)
        if undone:
            return "carried out by Vigil"
        if done is not None and state == done:
            if ends or params.get("ended"):
                return "carried out by Vigil, to be undone because the case closed"
            return "carried out by Vigil"
    return "started, result not confirmed"


def _accepted_line(row: ApprovalActionRow, ends: bool = False) -> str:
    return f"{_title(row)} — accepted by {_who(row.approved_by)}, {_result(row, ends)}"


def _rejected_line(row: ApprovalActionRow) -> str:
    reason = _flat(row.rejection_reason) or "no reason given"
    return f"{_title(row)} — rejected by {_who(row.approved_by)}: {reason}"


def _not_taken_line(title: str, actor: Optional[str], reason: Optional[str]) -> str:
    said = _flat(reason) or "no reason given"
    return f"{title} — {_who(actor)}: {said}"


def _ended_line(row: ApprovalActionRow) -> str:
    return f"{_title(row)} — {_flat(row.rejection_reason) or 'reason unknown'}"


def _still_line(row: ApprovalActionRow, others: int) -> str:
    noun = "case" if others == 1 else "cases"
    return f"{_title(row)} — still proposed on {others} other open {noun}"


def _run_of(row: ApprovalActionRow) -> Optional[str]:
    if row.workflow_run_id:
        return row.workflow_run_id
    params = row.parameters if isinstance(row.parameters, dict) else {}
    run_id = params.get("run_id")
    if isinstance(run_id, str) and run_id.strip():
        return run_id.strip()
    return None


def _runs_lines(rows: list[ApprovalActionRow]) -> list[str]:
    if not rows:
        return []
    n = len(rows)
    if n == 1:
        head = "1 step asked by runs on this case is answered in those runs"
    else:
        head = f"{n} steps asked by runs on this case are answered in those runs"
    links = sorted({run_id for row in rows if (run_id := _run_of(row))})
    return [head, *[f"/workflows?run={run_id}" for run_id in links]]


def _sort_key(row: ApprovalActionRow) -> tuple:
    created = row.created_at or datetime.min
    return (created, row.action_id)


def _rows_naming(
    session: Session, case_id: str
) -> list[tuple[ApprovalActionRow, list[str]]]:
    """Rows whose resolved cases include ``case_id``, with those cases."""
    params = ApprovalActionRow.parameters
    run_ids = select(WorkflowRun.run_id).where(
        WorkflowRun.trigger_context["case_id"].astext == case_id
    )
    investigation_ids = select(Investigation.investigation_id).where(
        Investigation.case_id == case_id
    )
    evidence_hit = exists(
        select(case_findings.c.finding_id).where(
            case_findings.c.case_id == case_id,
            func.jsonb_exists(ApprovalActionRow.evidence, case_findings.c.finding_id),
        )
    )
    rows = list(
        session.execute(
            select(ApprovalActionRow).where(
                or_(
                    params.contains({"case_id": case_id}),
                    params.contains({"case_ids": [case_id]}),
                    ApprovalActionRow.workflow_run_id.in_(run_ids),
                    params["run_id"].astext.in_(run_ids),
                    params["investigation_id"].astext.in_(investigation_ids),
                    evidence_hit,
                )
            )
        ).scalars()
    )
    if not rows:
        return []
    pending = [_row_to_pending(row) for row in rows]
    lookups = _case_lookups(pending, session)
    named = []
    for row, action in zip(rows, pending):
        cases = _case_ids_for_action(action, *lookups[:3])
        if case_id in cases:
            named.append((row, cases))
    return named


def _closer_name(session: Session, closer: Optional[str]) -> str:
    """Who a close now would record, the same string ``settle_for_close`` writes."""
    person = closing_person()
    if person:
        return person
    return actor_identity(session, closer)[1]


def _body(lines: list[str]) -> str:
    """Disposition lines, date already removed. A blank line ends the block,
    so a note written after it is not part of the comparison."""
    body = []
    for line in lines:
        if not line:
            break
        body.append(line)
    return "\n".join(body).strip()


def _comparable(block: str) -> str:
    """Lines under the heading, date excluded."""
    lines = block.splitlines()
    try:
        at = lines.index(HEADING)
    except ValueError:
        return ""
    rest = lines[at + 1 :]
    if rest:
        rest = rest[1:]
    return _body(rest)


def _latest_comparable(notes: str) -> Optional[str]:
    """The body of the last Vigil block in ``notes``, or None when there is none."""
    lines = notes.splitlines()
    indexes = [i for i, line in enumerate(lines) if line == HEADING]
    if not indexes:
        return None
    rest = lines[indexes[-1] + 1 :]
    if rest:
        rest = rest[1:]
    return _body(rest)


def render_closure_block(
    session: Session,
    case_id: str,
    *,
    for_reader: bool = False,
    closer: Optional[str] = None,
    settling: bool = True,
) -> str:
    """The block a close of ``case_id`` would append now.

    ``for_reader`` drops a row when the caller cannot read one of its cases.
    The close stores the full list. A still-pending ask with no other open
    case is Not taken when ``settling``, which is what this close's settle
    will write. A merge onto an already-closed case does not settle asks
    that were already there, so it leaves those pending rows out.
    """
    named = _rows_naming(session, case_id)
    by_id = {row.action_id: (row, cases) for row, cases in named}
    still = still_proposed_elsewhere(session, case_id)
    missing = [ask.action_id for ask, _n in still if ask.action_id not in by_id]
    if missing:
        extra = list(
            session.execute(
                select(ApprovalActionRow).where(
                    ApprovalActionRow.action_id.in_(missing)
                )
            ).scalars()
        )
        if extra:
            pending = [_row_to_pending(row) for row in extra]
            lookups = _case_lookups(pending, session)
            for row, action in zip(extra, pending):
                cases = _case_ids_for_action(action, *lookups[:3])
                if case_id in cases:
                    named.append((row, cases))
                    by_id[row.action_id] = (row, cases)
    if for_reader and named:
        hidden, _readers = _restricted_cases(
            {one for _row, cases in named for one in cases}
        )
        named = [(row, cases) for row, cases in named if not hidden.intersection(cases)]
        by_id = {row.action_id: (row, cases) for row, cases in named}

    still_rows: list[tuple[ApprovalActionRow, int]] = []
    still_ids: set[str] = set()
    for ask, others in still:
        found = by_id.get(ask.action_id)
        if found is None or _not_the_cases_ask(found[0]):
            continue
        still_rows.append((found[0], others))
        still_ids.add(ask.action_id)
    still_rows.sort(key=lambda item: _sort_key(item[0]))
    # What this close will mark ended, which only the close writes: the settle
    # has already marked them by the time a stored block is rendered.
    ending = set(ended_by_close(session, case_id)) if settling else set()

    grouped: dict[str, list[tuple[ApprovalActionRow, str]]] = {
        key: [] for key, _label in _GROUPS
    }
    run_rows: list[ApprovalActionRow] = []
    actor = None
    for row, cases in named:
        if _not_the_cases_ask(row):
            run_rows.append(row)
            continue
        if row.action_id in still_ids:
            continue
        kind = disposition_of(row)
        if kind == PROPOSED:
            # Still pending with no other open case: this close's settle marks
            # it Not taken. A row the settle does not touch stays out of that
            # group, so the preview and the stored block say the same thing.
            if not settling or not row.requires_approval:
                continue
            if actor is None:
                actor = _closer_name(session, closer)
            line = _not_taken_line(_title(row), actor, settled_close_reason(cases))
            grouped[NOT_TAKEN].append((row, line))
        elif kind == ACCEPTED:
            grouped[ACCEPTED].append(
                (row, _accepted_line(row, row.action_id in ending))
            )
        elif kind == REJECTED:
            grouped[REJECTED].append((row, _rejected_line(row)))
        elif kind == NOT_TAKEN:
            grouped[NOT_TAKEN].append(
                (
                    row,
                    _not_taken_line(_title(row), row.approved_by, row.rejection_reason),
                )
            )
        elif kind == ENDED:
            grouped[ENDED].append((row, _ended_line(row)))
        else:
            raise RuntimeError(f"unknown disposition {kind}")

    lines: list[str] = []
    for key, label in _GROUPS:
        items = sorted(grouped[key], key=lambda item: _sort_key(item[0]))
        if not items:
            continue
        lines.append(label)
        lines.extend(f"- {line}" for _row, line in items)
    lines.extend(f"- {_still_line(row, others)}" for row, others in still_rows)
    lines.extend(_runs_lines(run_rows))
    if not lines:
        return ""
    return "\n".join([HEADING, utcnow().date().isoformat(), *lines])


def _unchanged(notes: str, block: str) -> bool:
    fresh = _comparable(block)
    if not fresh:
        return True
    prior = _latest_comparable(notes)
    return prior is not None and prior == fresh


def preview_closure_block(
    session: Session, case_id: str, *, closer: Optional[str] = None
) -> str:
    """What closing now would append, or empty when the lines are unchanged.

    Visibility applies only to the text returned. Whether a block would be
    appended is decided on the full list, the same way the close decides it.
    """
    full = render_closure_block(session, case_id, closer=closer)
    closure = session.get(CaseClosureInfo, case_id)
    notes = (closure.closure_notes or "") if closure is not None else ""
    if _unchanged(notes, full):
        return ""
    return render_closure_block(session, case_id, for_reader=True, closer=closer)


def append_closure_block(
    session: Session, case_id: str, *, settling: bool = True
) -> None:
    """Append this close's block to ``closure_notes`` when its lines are new.

    Leaves every other closure field, and any earlier block or person's text,
    as they stand. No-op when the case has no closure row or nothing to record.
    ``settling`` is false for a merge onto a case that is already closed: that
    append does not mark the target's existing asks Not taken.
    """
    from core.storage.service import OPEN, case_for_write

    # The close or merge calling this holds the case already; the close's own
    # write, never sealed (#6967).
    case_for_write(session, case_id, wait=True, write=OPEN)
    closure = session.get(CaseClosureInfo, case_id)
    if closure is None:
        return
    block = render_closure_block(session, case_id, settling=settling)
    if _unchanged(closure.closure_notes or "", block):
        return
    notes = closure.closure_notes or ""
    if notes.strip():
        closure.closure_notes = notes.rstrip("\n") + "\n\n" + block
    else:
        closure.closure_notes = block
