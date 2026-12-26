"""Testing a weakness again after what was done about it (#7383, epic #7360).

``queue_due`` is the daemon's hourly ``weakness_retest`` pass. A weakness is due
when one of its acts (``act_ids``) changed after ``last_tested_at``: a block
carried out, a fix that reached ``fixed``, or a block undone or ended once a fix
is ``fixed``. Each due weakness gets one ``weakness_test`` intake row naming it,
with no person (origin schedule), unless a row already names it since that
change. The retest's hunt only tests again: it proposes nothing.

``retest_of`` and ``record`` are called where ``core.agents.tools_router`` reads
the test tool's answer, for a run whose intake row names a weakness. Only a
complete answer (``done: true``, or no handle) or a failed call counts:

* proven again: ``weaknesses._store`` already set it (reopened only from
  blocked, fixed or closed).
* not proven while a linked block is in force: ``blocked`` (``fixed`` stays
  ``fixed``: a block in force cannot show the fix worked).
* not proven, no block in force, a linked fix ``fixed`` since the weakness was
  last proven: ``closed``.
* not proven, no block, no fix: the state stays.
* the call failed or errored: ``unknown``, never closed.

The outcome, ``held`` (not proven) or ``failed`` (proven again), goes on each
act the retest speaks for, ``parameters.weakness_outcome`` (``outcome``,
``run_id``, ``at``): a block in force or ended since the weakness was last
proven, and a fix fixed since then.
Every retest writes one line on the weakness's Case and one audit entry; a
state change also appends to ``history``. :func:`mark_fixed` is the fix's own
step, called by ``open_fix.confirm`` when its PR merges or its ticket resolves.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import text

from core.auth.principals import SYSTEM_PRINCIPAL_ID
from core.detections.weaknesses import _answers, _now
from core.storage.connection import get_db_manager

logger = logging.getLogger(__name__)

ACTION_RETESTED = "weakness.retested"
ACTION_FIXED = "weakness.fixed"
OPEN_FIX = "open_fix"


def _utc(value: Any) -> Optional[datetime]:
    """A stored time (naive UTC, aware, or ISO text) as aware UTC; None unread."""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return (
        value.astimezone(timezone.utc)
        if value.tzinfo
        else value.replace(tzinfo=timezone.utc)
    )


def _stamp(at: datetime) -> str:
    return at.isoformat().replace("+00:00", "Z")


def _acts(session, ids: List[str], lock: bool = False) -> List[Dict[str, Any]]:
    if not ids:
        return []
    # Locked when their parameters are written, so a confirm meanwhile stays.
    return [
        dict(r)
        for r in session.execute(
            text("""
                SELECT action_id, action_type, status, parameters,
                       execution_result, executed_at
                FROM public.approval_actions
                WHERE action_id = ANY(:ids)
            """ + (" FOR UPDATE" if lock else "")),
            {"ids": list(ids)},
        ).mappings()
    ]


def _is_block(act: Dict[str, Any]) -> bool:
    """A carried-out act with an undo (an undo row itself is none)."""
    from core.response.proposal_targets import DONE_STATE

    return (
        act["action_type"] in DONE_STATE
        and act["status"] == "executed"
        and not (act["parameters"] or {}).get("undoes")
    )


def _in_force(act: Dict[str, Any]) -> bool:
    from core.response.proposal_targets import undone

    return _is_block(act) and not undone(act["action_type"], act["execution_result"])


def _fixed_at(act: Dict[str, Any]) -> Optional[datetime]:
    outcome = (act["parameters"] or {}).get("fix_outcome") or {}
    if act["action_type"] == OPEN_FIX and outcome.get("outcome") == "fixed":
        return _utc(outcome.get("at")) or _utc(act["executed_at"])
    return None


def _last_proven(history: List[Dict[str, Any]], skip: Optional[str] = None) -> datetime:
    """When the weakness was last proven (``skip``: a source left out, the
    retest's own run). A fix fixed before then did not hold."""
    times = [
        _utc(h.get("at"))
        for h in history or []
        if isinstance(h, dict)
        and h.get("state") in ("proven", "reopened")
        and (skip is None or h.get("source") != skip)
    ]
    return max(
        [t for t in times if t], default=datetime.min.replace(tzinfo=timezone.utc)
    )


def _holding_fix(act: Dict[str, Any], since: datetime) -> bool:
    """A fix that reached fixed after the weakness was last proven."""
    at = _fixed_at(act)
    return at is not None and at > since


def _changed_at(
    acts: List[Dict[str, Any]], history: List[Dict[str, Any]]
) -> Optional[datetime]:
    """The latest change a retest answers: a block carried out, a fix fixed, or
    a block undone or ended once a fix (not yet proven failed) is fixed."""
    since = _last_proven(history)
    fixed = any(_holding_fix(a, since) for a in acts)
    times: List[Optional[datetime]] = []
    for a in acts:
        times.append(_fixed_at(a))
        if _is_block(a):
            times.append(_utc(a["executed_at"]))
            if fixed and not _in_force(a):
                times.append(_utc((a["execution_result"] or {}).get("undone_at")))
    times = [t for t in times if t]
    return max(times) if times else None


# ---- The pass -----------------------------------------------------------------


def queue_due() -> int:
    """Insert one retest row for each due weakness; how many were inserted."""
    from core.detections import weakness_tests
    from core.response import emulation
    from core.workflows.enablement import is_enabled
    from core.workflows.routing import SCHEDULED_WORKFLOW

    with get_db_manager().session_scope() as session:
        rows = [dict(r) for r in session.execute(text("""
                    SELECT id, tool, weakness_id, target, title, state, case_id,
                           act_ids, history, last_tested_at
                    FROM public.weaknesses
                    WHERE jsonb_array_length(act_ids) > 0
                """)).mappings()]
        due = []
        for row in rows:
            changed = _changed_at(_acts(session, row["act_ids"]), row["history"])
            tested = _utc(row["last_tested_at"])
            if changed is None or (tested and changed <= tested):
                continue
            # One row per change: a retest still waiting (its test parked in
            # Approvals, say) is not asked again every hour. One that never ran
            # (expired, merged, not offered) is asked again.
            asked = session.execute(
                text("""
                    SELECT 1 FROM public.intake_triggers
                    WHERE payload->>'trigger_type' = :trigger
                      AND payload->>'weakness' = :id AND created_at > :since
                      AND state IN ('queued', 'launched')
                    LIMIT 1
                """),
                {
                    "trigger": weakness_tests.TRIGGER,
                    "id": row["id"],
                    # intake_triggers.created_at is naive UTC
                    "since": changed.replace(tzinfo=None),
                },
            ).scalar()
            if not asked:
                due.append(row)
    if not due:
        return 0
    if not is_enabled(SCHEDULED_WORKFLOW):
        logger.info("%d weakness retest(s) due; the threat hunt is off", len(due))
        return 0
    bound = set(weakness_tests.bound_tools())
    limits = emulation.read_stored()
    queued = 0
    for row in due:
        listed = limits.listed_target(row["target"])
        if row["tool"] not in bound or listed is None:
            logger.info(
                "weakness %s not retested: %s is not bound, or %s is not listed",
                row["id"],
                row["tool"],
                row["target"],
            )
            continue
        _queue(row, listed)
        queued += 1
    return queued


def _queue(row: Dict[str, Any], listed: str) -> None:
    from core.detections import weakness_tests
    from core.storage.intake_queue import insert_intake_trigger

    tool, name = row["tool"], row["weakness_id"]
    payload = weakness_tests.build_payload(
        listed,
        tool,
        f"The weakness {name} that {tool} proved on {listed} can still be "
        "exploited.",
        f"Vigil asks {tool}, the tool bound to weakness_test, to test the listed "
        f"test target {listed} again for the weakness {name}"
        + (f" ({row['title']})" if row.get("title") else "")
        + f", stored as {row['id']} and now reading {row['state']}, because a "
        "block on it was carried out, its fix merged or resolved, or its block "
        "ended. This retest only tests again: call the tool once on the target, "
        "read its answer, and propose no new block and no new fix.",
        {
            "weakness": row["id"],
            **({"case_id": row["case_id"]} if row.get("case_id") else {}),
        },
    )
    insert_intake_trigger(kind="schedule", priority="medium", payload=payload)
    logger.info("weakness %s on %s offered for a retest", row["id"], listed)


# ---- The retest's answer -----------------------------------------------------


def retest_of(
    run_id: Optional[str], tool: str, args: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    """The weakness the run's retest row names, as it reads before the answer,
    when this call (``tool`` on its target, or a handle) is its test; else None.
    Never raises."""
    if not run_id:
        return None
    try:
        with get_db_manager().session_scope() as session:
            row = (
                session.execute(
                    text("""
                    SELECT w.id, w.tool, w.weakness_id, w.target, w.state,
                           w.last_tested_at
                    FROM public.workflow_runs r
                    JOIN public.intake_triggers t
                      ON t.investigation_id = r.trigger_context->>'investigation_id'
                    JOIN public.weaknesses w ON w.id = t.payload->>'weakness'
                    WHERE r.run_id = :run AND t.payload->>'trigger_type' = :trigger
                    LIMIT 1
                """),
                    {"run": run_id, "trigger": "weakness_test"},
                )
                .mappings()
                .first()
            )
    except Exception:  # noqa: BLE001 — the answer stands either way
        logger.exception("retest of run %s not read", run_id)
        return None
    if row is None or row["tool"] != tool:
        return None
    from core.response.emulation import target_key

    asked = str(args.get("target") or "").strip()
    if asked and target_key(asked) != row["target"].lower():
        return None  # it tests another target: not this weakness's retest
    return dict(row)


def _complete(answer: Any) -> bool:
    items = _answers(answer)
    return any(a.get("done") is True for a in items) or not any(
        a.get("handle") for a in items
    )


def _proven(retest: Dict[str, Any], answer: Any) -> bool:
    from core.response.emulation import target_key

    return any(
        str(w.get("id") or "").strip() == retest["weakness_id"]
        and target_key(str(w.get("target") or "")) == retest["target"].lower()
        and w.get("proven") is True
        for a in _answers(answer)
        for w in (a.get("weaknesses") if isinstance(a.get("weaknesses"), list) else [])
        if isinstance(w, dict)
    )


def record(
    retest: Dict[str, Any],
    run_id: str,
    answer: Any = None,
    error: Optional[str] = None,
) -> Optional[str]:
    """Set what the retest's answer, or its failure (``error``), says of the
    weakness; its state after, or None when the answer is not complete yet.
    Called after ``weaknesses.store_answer``. Never raises."""
    try:
        return _record(retest, run_id, answer, error)
    except Exception:  # noqa: BLE001
        logger.exception("retest of weakness %s not recorded", retest.get("id"))
        return None


def _record(
    retest: Dict[str, Any], run_id: str, answer: Any, error: Optional[str]
) -> Optional[str]:
    if error is None and not _complete(answer):
        return None
    now = _now()
    proven = error is None and _proven(retest, answer)
    with get_db_manager().session_scope() as session:
        row = (
            session.execute(
                text("""
                SELECT id, weakness_id, target, tool, state, history, case_id,
                       act_ids
                FROM public.weaknesses WHERE id = :id FOR UPDATE
            """),
                {"id": retest["id"]},
            )
            .mappings()
            .one()
        )
        acts = _acts(session, row["act_ids"], lock=True)
        state = row["state"]
        history = list(row["history"] or [])
        since = _last_proven(history, skip=run_id)
        # Before this answer: a proven one has stamped it already.
        tested = _utc(retest.get("last_tested_at")) or since
        # The acts this retest speaks for: a block in force or ended since the
        # last test, and a fix fixed since the weakness was last proven.
        speaks_for = [
            a
            for a in acts
            if _holding_fix(a, since)
            or _in_force(a)
            or (
                _is_block(a)
                and (_utc((a["execution_result"] or {}).get("undone_at")) or tested)
                > tested
            )
        ]
        if error is not None:
            outcome, after = None, "unknown"
        elif proven:
            # _store already moved it (reopened only from a settled state).
            outcome, after = "failed", state
        else:
            outcome = "held"
            if any(_in_force(a) for a in acts):
                # A block in force cannot show the fix worked: fixed stays fixed.
                after = "fixed" if state == "fixed" else "blocked"
            elif any(_holding_fix(a, since) for a in acts):
                after = "closed"
            else:
                after = state
        if after != state:
            history.append({"state": after, "at": _stamp(now), "source": run_id})
        session.execute(
            text("""
                UPDATE public.weaknesses SET state = :state,
                    history = CAST(:history AS jsonb), updated_at = :now,
                    last_tested_at = CASE WHEN :tested THEN :now
                                          ELSE last_tested_at END
                WHERE id = :id
            """),
            {
                "id": row["id"],
                "state": after,
                "history": json.dumps(history),
                "now": now,
                # A failed call tested nothing; a proven one _store stamped.
                "tested": error is None,
            },
        )
        noted = []
        if outcome:
            said = {"outcome": outcome, "run_id": run_id, "at": _stamp(now)}
            for act in speaks_for:
                params = {**(act["parameters"] or {}), "weakness_outcome": said}
                session.execute(
                    text("""
                        UPDATE public.approval_actions
                        SET parameters = CAST(:p AS jsonb)
                        WHERE action_id = :id
                    """),
                    {"id": act["action_id"], "p": json.dumps(params)},
                )
                noted.append(act["action_id"])
        from core.auth import trail_events

        trail_events.record(
            session,
            ACTION_RETESTED,
            actor=SYSTEM_PRINCIPAL_ID,
            weakness=row["id"],
            weakness_id=row["weakness_id"],
            target=row["target"],
            tool=row["tool"],
            run_id=run_id,
            before=retest["state"],
            state=after,
            outcome=outcome,
            error=(error or "")[:300] or None,
            acts=noted or None,
        )
    before = retest["state"]
    words = (
        f"{row['tool']} could not be read ({(error or '')[:200]}): it reads unknown"
        if error is not None
        else (
            f"proven again: it reads {after}"
            if proven
            else f"not proven: it reads {after}"
        )
    )
    if before != after and error is None:
        words += f" (was {before})"
    _note(
        row["case_id"],
        f"Retest of weakness {row['weakness_id']} on {row['target']}: {words}",
        {
            "weakness": row["id"],
            "run_id": run_id,
            "before": before,
            "state": after,
            "outcome": outcome,
            "acts": noted,
        },
    )
    return after


def _note(case_id: Optional[str], line: str, details: Dict[str, Any]) -> None:
    """One line on the weakness's Case. Never raises: the record stands."""
    if not case_id:
        return
    from core.auth.permissions import builtin_reader
    from core.storage.service import OPEN
    from core.workflows.run_bridge_router import _add_activity

    try:
        # Vigil's own unattended work: it notes on restricted cases too.
        with builtin_reader():
            _add_activity(case_id, "weakness_retest", line, details, write=OPEN)
    except Exception:  # noqa: BLE001
        logger.exception("weakness line not noted on case %s", case_id)


def mark_fixed(weakness: str, action_id: str, where: Optional[str]) -> None:
    """The weakness's fix merged or resolved: it reads ``fixed``, the act its
    source, and the next pass tests it again. Never raises."""
    try:
        now = _now()
        with get_db_manager().session_scope() as session:
            row = (
                session.execute(
                    text("""
                    SELECT id, weakness_id, target, tool, state, history, case_id
                    FROM public.weaknesses WHERE id = :id FOR UPDATE
                """),
                    {"id": weakness},
                )
                .mappings()
                .first()
            )
            if row is None or row["state"] == "fixed":
                return
            history = [
                *(row["history"] or []),
                {"state": "fixed", "at": _stamp(now), "source": action_id},
            ]
            session.execute(
                text("""
                    UPDATE public.weaknesses SET state = 'fixed',
                        history = CAST(:history AS jsonb), updated_at = :now
                    WHERE id = :id
                """),
                {"id": row["id"], "history": json.dumps(history), "now": now},
            )
            from core.auth import trail_events

            trail_events.record(
                session,
                ACTION_FIXED,
                actor=SYSTEM_PRINCIPAL_ID,
                weakness=row["id"],
                weakness_id=row["weakness_id"],
                target=row["target"],
                action_id=action_id,
                before=row["state"],
                where=where,
            )
        _note(
            row["case_id"],
            f"Weakness {row['weakness_id']} on {row['target']} reads fixed "
            f"(was {row['state']}): its fix {where or action_id} merged or resolved; "
            "Vigil tests it again",
            {"weakness": row["id"], "action_id": action_id, "state": "fixed"},
        )
    except Exception:  # noqa: BLE001
        logger.exception("weakness %s not marked fixed", weakness)
