"""A carried-out ``contain_workload`` tested with one emulated step in that
workload (#7677, epic #7672).

``queue_due`` is part of the daemon's hourly ``weakness_retest`` pass. An act is
due when it is an executed ``contain_workload`` on real data, not undone, in
force or Vigil can't tell (``standing_of``), with no ``parameters.outcome`` and
no ``containment_test`` row since it was carried out that is still queued or
working. It gets one intake row for the MITRE analyst naming it (origin
schedule), unless ``weakness_retests.ceiling_hold`` says an unattended run of
the gaps workflow would not make the emulator call: then it stays test due, and
a person's Test again (``queue_again``) queues the same row as theirs.

The result, ``parameters.outcome`` (``outcome``, ``run_id``, ``at``,
``reason``), the key a weakness retest writes:

* at the emulator's answer (``test_of``/``record_answer``, called from
  ``core.agents.tools_router``), only what is already final: a failed call, or a
  complete answer with no step in the workload or no exit, is ``unknown``; exit
  0 while the act reads in force is ``failed``.
* a non-zero exit is settled by ``settle_due`` once the run finished: the run is
  scored again and ``coverage.tie_containment`` ties the step (``held``), or,
  ``reconstruction.LAG`` after it finished, it reads ``unknown``.

Each result writes one line on the act's Case and one audit entry. Not tested,
test due, testing and awaiting result are worked out when the act is read
(``attach``), never stored. Engagement steps never write a result.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import select, text

from core.auth.principals import SYSTEM_PRINCIPAL_ID
from core.storage.connection import get_db_manager

logger = logging.getLogger(__name__)

TRIGGER = "containment_test"
ACTION_TESTED = "containment.tested"
KIND = "contain_workload"
HELD, FAILED, UNKNOWN = "held", "failed", "unknown"
# ``parameters.outcome.kind`` on a containment test's result: a weakness retest
# writes the same key on the acts it speaks for, and is not this test.
KIND_TAG = TRIGGER
DUE, NOT_TESTED, TESTING, AWAITING = "due", "not_tested", "testing", "awaiting_result"
NO_FINDING = "no Finding resolving to the policy named the workload"
# A launched row whose run has not shown up yet still counts as asked this long.
_LAUNCH_GRACE = timedelta(hours=1)
# A finished run that cannot be scored is read again this long, then unknown.
_UNSCORED_WAIT = timedelta(hours=24)


class TestRefused(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code, self.detail = status_code, detail


def _utc(value: Any) -> Optional[datetime]:
    from core.detections.weakness_retests import _utc as utc

    return utc(value)


def _stamp(at: datetime) -> str:
    return at.isoformat().replace("+00:00", "Z")


# ---- The act ------------------------------------------------------------------


def _acts(session: Any, ids: Optional[Iterable[str]] = None) -> List[Any]:
    """Carried-out contain_workload rows on real data (no undo rows), oldest
    first; ``ids`` narrows them."""
    from core.response.enforce_record import _rows

    wanted = set(ids) if ids is not None else None
    return [
        r
        for r in _rows(session, [KIND])
        if r.status == "executed"
        and not (r.parameters or {}).get("undoes")
        and (wanted is None or r.action_id in wanted)
    ]


def _released(session: Any, action_id: str) -> bool:
    """An undo row (a Release) asked for this act and not rejected."""
    return bool(
        session.execute(
            text("""
                SELECT 1 FROM public.approval_actions
                WHERE parameters->>'undoes' = :id AND status <> 'rejected'
                LIMIT 1
            """),
            {"id": action_id},
        ).scalar()
    )


def _standing(row: Any) -> Dict[str, Any]:
    from core.response.approval_service import _row_to_pending

    return _row_to_pending(row).in_force or {}


def _case_of(row: Any) -> Optional[str]:
    from core.response.approval_service import _row_to_pending, case_ids_for

    try:
        cases = case_ids_for(_row_to_pending(row))
    except Exception:  # noqa: BLE001 — a test with no case line still runs
        logger.exception("case of %s not read", row.action_id)
        return None
    return cases[0] if cases else None


def _subject(session: Any, row: Any) -> Dict[str, Any]:
    """The act's workload, policy, rule and the rule's declared techniques."""
    from core.response.enforce_record import _parse, _rule_ids
    from core.storage.models import DetectionRule

    parsed = _parse(KIND, row.target) or (None, None, None)
    rule_id = _rule_ids(session, [row]).get(row.action_id)
    rule = session.get(DetectionRule, rule_id) if rule_id else None
    return {
        "workload": parsed[0],
        "policy": parsed[2],
        "rule_id": rule_id,
        "rule": rule.name if rule else None,
        "techniques": (
            sorted({str(t).strip().upper() for t in (rule.techniques or [])})
            if rule
            else []
        ),
    }


def _latest_row(session: Any, action_id: str) -> Optional[Dict[str, Any]]:
    """The newest containment_test row naming the act, with its newest run."""
    found = (
        session.execute(
            text("""
            SELECT t.id, t.state, t.created_at, t.decided_at,
                   r.run_id, r.status, r.finished_at
            FROM public.intake_triggers t
            LEFT JOIN public.workflow_runs r
              ON r.trigger_context->>'investigation_id' = t.investigation_id
            WHERE t.payload->>'trigger_type' = :trigger
              AND t.payload->>'act' = :id
            ORDER BY t.created_at DESC, r.started_at DESC NULLS LAST
            LIMIT 1
        """),
            {"trigger": TRIGGER, "id": action_id},
        )
        .mappings()
        .first()
    )
    return dict(found) if found else None


def _phase(session: Any, row: Any) -> Tuple[str, Optional[Dict[str, Any]]]:
    """``tested`` (its newest result stands), ``testing`` (a row since is queued
    or its run working), ``awaiting`` (a run since finished with no result yet,
    with that row) or ``untested``."""
    from core.workflows.run_status import LIVE_RUN_STATUSES

    said = (row.parameters or {}).get("outcome")
    mine = isinstance(said, dict) and said.get("kind") == KIND_TAG
    at = _utc(said.get("at")) if mine else None
    latest = _latest_row(session, row.action_id)
    executed = _utc(row.executed_at)
    if latest and (executed is None or _utc(latest["created_at"]) >= executed):
        if at is None or _utc(latest["created_at"]) > at:
            grace = datetime.now(timezone.utc) - _LAUNCH_GRACE
            if latest["state"] == "queued" or (
                latest["state"] == "launched"
                and (
                    latest["status"] in LIVE_RUN_STATUSES
                    or (
                        latest["run_id"] is None
                        and (_utc(latest["decided_at"]) or grace) > grace
                    )
                )
            ):
                return "testing", latest
            if latest["run_id"] and latest["status"] not in LIVE_RUN_STATUSES:
                return "awaiting", latest
    return ("tested" if at else "untested"), None


# ---- What may test it ---------------------------------------------------------


def _emulators(registry: Any) -> List[str]:
    """The emulators a gaps run is given; with no registry, those bound."""
    from core.integrations import bindings
    from core.response import emulation

    if registry is not None:
        return emulation.emulators_granted(registry)
    return sorted(bindings.emulators(fresh=True))


def _context(registry: Any = None) -> Dict[str, Any]:
    from core.response import emulation
    from core.workflows.enablement import is_enabled
    from core.workflows.routing import DETECTION_GAPS_WORKFLOW

    return {
        "emulation": emulation.read_stored(),
        "tools": _emulators(registry),
        "enabled": is_enabled(DETECTION_GAPS_WORKFLOW),
    }


def _cannot(subject: Dict[str, Any], ctx: Dict[str, Any]) -> Optional[str]:
    """Why no test can run on the act at all, or None."""
    from core.workflows.routing import DETECTION_GAPS_WORKFLOW

    if not ctx["enabled"]:
        return f"The {DETECTION_GAPS_WORKFLOW} workflow is turned off"
    listed = ctx["emulation"].listed_workload(subject["workload"] or "")
    if listed is None:
        named = ", ".join(ctx["emulation"].workloads) or "none"
        return (
            f"The workload {subject['workload']} is not listed for tests (listed workloads: "
            f"{named}; under Settings → Limits & autonomy → Emulators)"
        )
    if not ctx["tools"]:
        return "No emulator is bound and given to the MITRE analyst"
    if not subject["techniques"]:
        return (
            f"The rule of policy {subject['policy']} declares no technique, so no step "
            "can be chosen to trip it"
        )
    return None


def _hold(row: Any, subject: Dict[str, Any], ctx: Dict[str, Any]) -> Optional[str]:
    """Why an unattended run would not test it now, or None."""
    from core.detections.weakness_retests import ceiling_hold
    from core.response.emulation import WORKLOAD_KEY
    from core.workflows.routing import DETECTION_GAPS_WORKFLOW

    key = WORKLOAD_KEY + ctx["emulation"].listed_workload(subject["workload"])
    case_id = _case_of(row)
    holds = [
        ceiling_hold(tool, key, case_id, DETECTION_GAPS_WORKFLOW)
        for tool in ctx["tools"]
    ]
    # One emulator an unattended run may call is enough.
    return None if any(h is None for h in holds) else holds[0]


def _read(session: Any, row: Any, ctx: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The act's test state while it has no standing result, or None."""
    phase, latest = _phase(session, row)
    if phase == "tested":
        return None
    if phase == "testing":
        return {"state": TESTING, "reason": "A test is queued or its run is working"}
    if phase == "awaiting":
        return {"state": AWAITING, "reason": _awaiting(latest)}
    if _released(session, row.action_id):
        return {
            "state": NOT_TESTED,
            "reason": "It was released: Vigil runs no attack step against a "
            "workload it no longer protects",
        }
    standing = _standing(row)
    from core.response.containment import CANT_TELL, IN_FORCE

    if standing.get("state") not in (IN_FORCE, CANT_TELL):
        return {"state": NOT_TESTED, "reason": standing.get("words") or "Not in force"}
    subject = _subject(session, row)
    if why := _cannot(subject, ctx):
        return {"state": NOT_TESTED, "reason": why}
    hold = _hold(row, subject, ctx)
    return {
        "state": DUE,
        "reason": hold or "Vigil offers the test on its next hourly pass",
        "held": bool(hold),
    }


def _awaiting(latest: Optional[Dict[str, Any]]) -> str:
    from core.detections.reconstruction import LAG

    return (
        f"Awaiting result: its test run {(latest or {}).get('run_id')} finished, and "
        f"Vigil settles the result once Findings have had {int(LAG.total_seconds() // 60)} "
        "minutes to arrive"
    )


def attach(actions: Iterable[Any], registry: Any = None) -> None:
    """Set ``test`` on each carried-out contain_workload in ``actions`` with no
    standing result. Never raises: the list stands without it."""
    acts = [
        a
        for a in actions
        if a.action_type == KIND
        and a.status == "executed"
        and not a.restricted
        and not (a.parameters or {}).get("undoes")
    ]
    if not acts:
        return
    try:
        ctx = _context(registry)
        with get_db_manager().session_scope() as session:
            rows = {r.action_id: r for r in _acts(session, [a.action_id for a in acts])}
            for a in acts:
                if (row := rows.get(a.action_id)) is not None:
                    a.test = _read(session, row, ctx)
    except Exception:  # noqa: BLE001
        logger.exception("containment test states not read")


# ---- The pass -----------------------------------------------------------------


def objective(row: Any, subject: Dict[str, Any], listed: str) -> str:
    """The run's brief: test the act with one step, propose nothing."""
    techniques = ", ".join(subject["techniques"])
    return (
        f"Vigil tests the carried-out contain_workload {row.action_id}: Tetragon "
        f"policy {subject['policy']}"
        + (f" (rule {subject['rule']})" if subject.get("rule") else "")
        + f" enforcing on the workload {listed}. The policy's rule declares "
        f"{techniques}. Read the attack-emulation skill, then call an emulator you "
        f"hold once with workload {listed} (not a hostname) and one of those "
        "techniques, choosing a step that should trip the policy and that starts "
        "from a process already in the pod. Read its answer to the end (call again "
        "with its handle while done is false). Propose nothing: no containment, no "
        "rule, no case change. This run only tests the act; Vigil records the result."
    )


def _queue(
    row: Any, subject: Dict[str, Any], listed: str, extra: Dict[str, Any]
) -> int:
    from core.response.emulation import WORKLOAD_KEY
    from core.storage.intake_queue import insert_intake_trigger
    from core.workflows.routing import DETECTION_GAPS_WORKFLOW

    case_id = _case_of(row)
    payload = {
        "workflow_id": DETECTION_GAPS_WORKFLOW,
        "trigger_type": TRIGGER,
        "finding_ids": [],
        "act": row.action_id,
        "workload": WORKLOAD_KEY + listed,
        "techniques": subject["techniques"],
        "hypothesis": objective(row, subject, listed),
        **({"case_id": case_id} if case_id else {"no_case": True}),
        **extra,
    }
    trigger_id = insert_intake_trigger(
        kind="schedule", priority="medium", payload=payload
    )
    logger.info("containment %s on %s offered for a test", row.action_id, listed)
    return trigger_id


def queue_due(registry: Any = None) -> int:
    """Insert one test row for each due act an unattended run may test; how many
    were inserted. One it may not is left test due, for a person's Test again.
    The gaps workflow turned off reads not tested (``_cannot``)."""
    ctx = _context(registry)
    with get_db_manager().session_scope() as session:
        due = []
        for row in _acts(session):
            state = _read(session, row, ctx)
            if not state or state["state"] != DUE:
                continue
            if state.get("held"):
                logger.info(
                    "containment %s test due: %s", row.action_id, state["reason"]
                )
                continue
            due.append((row, _subject(session, row)))
    for row, subject in due:
        _queue(row, subject, ctx["emulation"].listed_workload(subject["workload"]), {})
    return len(due)


def queue_again(
    action_id: str, person: Dict[str, str], registry: Any = None
) -> Dict[str, Any]:
    """A person's Test again: the row the pass queues, carrying them. Raises
    ``TestRefused`` with the reason a person reads."""
    ctx = _context(registry)
    with get_db_manager().session_scope() as session:
        rows = _acts(session, [action_id])
        if not rows:
            raise TestRefused(
                404, f"{action_id} is not a carried-out contain_workload on real data"
            )
        row = rows[0]
        if _released(session, action_id):
            raise TestRefused(
                409,
                "It was released: Vigil runs no attack step against a workload it "
                "no longer protects",
            )
        from core.response.containment import NO_LONGER_IN_FORCE

        standing = _standing(row)
        if standing.get("state") == NO_LONGER_IN_FORCE:
            raise TestRefused(409, standing.get("words") or "It is no longer in force")
        phase, latest = _phase(session, row)
        if phase == "testing":
            raise TestRefused(
                409, "A test of it is already queued or its run is working"
            )
        if phase == "awaiting":
            raise TestRefused(409, _awaiting(latest))
        subject = _subject(session, row)
    if why := _cannot(subject, ctx):
        raise TestRefused(409, why)
    listed = ctx["emulation"].listed_workload(subject["workload"])
    trigger_id = _queue(row, subject, listed, person)
    return {"trigger_id": trigger_id, "action_id": action_id, "workload": listed}


# ---- The result ---------------------------------------------------------------


def test_of(
    run_id: Optional[str], tool: str, args: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    """The act the run's containment_test row names, when this emulator call (in
    its workload, or reading a handle) is its test; else None. Never raises."""
    if not run_id:
        return None
    from core.response.containment import NO_LONGER_IN_FORCE
    from core.response.emulation import workload_name

    try:
        with get_db_manager().session_scope() as session:
            action_id = session.execute(
                text("""
                    SELECT t.payload->>'act' FROM public.workflow_runs r
                    JOIN public.intake_triggers t
                      ON t.investigation_id = r.trigger_context->>'investigation_id'
                    WHERE r.run_id = :run AND t.payload->>'trigger_type' = :trigger
                    LIMIT 1
                """),
                {"run": run_id, "trigger": TRIGGER},
            ).scalar()
            rows = _acts(session, [action_id]) if action_id else []
            if not rows:
                return None
            subject = _subject(session, rows[0])
            # Released after the test was queued: no attack step against it.
            released = (
                _released(session, action_id)
                or _standing(rows[0]).get("state") == NO_LONGER_IN_FORCE
            )
    except Exception:  # noqa: BLE001 — the answer stands either way
        logger.exception("containment test of run %s not read", run_id)
        return None
    asked = workload_name(str(args.get("workload") or ""))
    if asked is None and not str(args.get("handle") or "").strip():
        return None  # a step on a host: not this act's test
    if asked is not None and asked.casefold() != (subject["workload"] or "").casefold():
        return None
    refusal = (
        f"{action_id} was released after its test was queued: Vigil runs no attack "
        f"step against {subject['workload']}, a workload it no longer protects"
        if released
        else None
    )
    return {"action_id": action_id, **subject, "refusal": refusal}


def record_answer(
    test: Dict[str, Any],
    run_id: str,
    answer: Any = None,
    error: Optional[str] = None,
) -> Optional[str]:
    """Write what is already final of the test's answer or failed call (``error``);
    the outcome written, or None (an answer not complete, or a non-zero exit the
    settle pass decides). Never raises."""
    try:
        return _record_answer(test, run_id, answer, error)
    except Exception:  # noqa: BLE001
        logger.exception("containment test of %s not recorded", test.get("action_id"))
        return None


def _record_answer(
    test: Dict[str, Any], run_id: str, answer: Any, error: Optional[str]
) -> Optional[str]:
    from core.detections.reconstruction import answer_steps
    from core.detections.weakness_retests import _complete
    from core.response.containment import IN_FORCE
    from core.response.emulation import workload_name

    if error is not None:
        return _write(test, run_id, UNKNOWN, f"the emulator call failed: {error[:200]}")
    if not _complete(answer):
        return None
    want = (test["workload"] or "").casefold()
    steps = [
        s
        for s in answer_steps(answer)
        if (workload_name(str(s.get("workload") or "")) or "").casefold() == want
    ]
    if not steps:
        return _write(test, run_id, UNKNOWN, "the answer holds no step in the workload")
    exits = [s.get("exit") for s in steps if "exit" in s]
    if 0 in exits:
        with get_db_manager().session_scope() as session:
            rows = _acts(session, [test["action_id"]])
            standing = _standing(rows[0]) if rows else {}
        if standing.get("state") == IN_FORCE:
            return _write(
                test,
                run_id,
                FAILED,
                "the step ran to its end (exit 0) while the act was in force",
            )
        return _write(
            test,
            run_id,
            UNKNOWN,
            "the step ran to its end (exit 0), but Vigil could not tell the act was "
            f"in force ({standing.get('words') or 'not read'})",
        )
    if any(e is not None for e in exits):
        return None  # a non-zero exit: settled once its Findings have had LAG
    return _write(test, run_id, UNKNOWN, "the runner reported no exit")


async def settle_due() -> int:
    """Settle each act whose test run finished with no result yet: the run scored
    again, its step in the workload tied (``held``), else, ``LAG`` after it
    finished, ``unknown``. How many were settled."""
    import asyncio

    from core.detections.reconstruction import LAG

    def awaiting() -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        with get_db_manager().session_scope() as session:
            out = []
            for row in _acts(session):
                phase, latest = _phase(session, row)
                if phase == "awaiting" and latest.get("finished_at"):
                    out.append(
                        ({"action_id": row.action_id, **_subject(session, row)}, latest)
                    )
            return out

    settled = 0
    now = datetime.now(timezone.utc)
    for test, latest in await asyncio.to_thread(awaiting):
        finished = _utc(latest["finished_at"])
        try:
            tied, stepped = await _tied(test, latest["run_id"], finished)
        except Exception as exc:  # noqa: BLE001 — read again on the next pass
            logger.exception("containment test run %s not scored", latest["run_id"])
            if now - finished < _UNSCORED_WAIT:
                continue
            tied, stepped, why = False, True, f"the run could not be scored ({exc})"
        else:
            why = None
        if tied:
            outcome, reason = HELD, None
        elif now - finished >= LAG:
            outcome = UNKNOWN
            reason = why or (
                NO_FINDING if stepped else "the run made no step in the workload"
            )
        else:
            continue
        try:
            await asyncio.to_thread(_write, test, latest["run_id"], outcome, reason)
            settled += 1
        except Exception:  # noqa: BLE001 — the next act still settles
            logger.exception("containment %s not settled", test["action_id"])
    return settled


async def _tied(
    test: Dict[str, Any], run_id: str, finished: datetime
) -> Tuple[bool, bool]:
    """Whether the run's step in the act's workload is tied to this act
    (``tie_containment``), and whether the run made such a step at all."""
    import asyncio

    from core.detections.inventory import coverage
    from core.memory.learning_episodes import emulation_episodes

    episodes = [
        e
        for e in await emulation_episodes(
            finished - timedelta(seconds=1), finished + timedelta(seconds=1)
        )
        if e["investigation_id"] == run_id and not e.get("engagement_id")
    ]
    runs = coverage._runs(episodes)
    want = (test["workload"] or "").casefold()
    steps = [
        s
        for run in runs
        for s in [*run.steps, *run.unknown]
        if coverage._step_workload(s) == want
    ]
    if not steps:
        return False, False

    def read() -> Dict[str, Any]:
        with get_db_manager().session_scope() as session:
            return coverage._containments(session, runs)

    held = await asyncio.to_thread(read)
    return (
        any(
            line.get("action_id") == test["action_id"]
            for s in steps
            for line in coverage.tie_containment(s, held)
        ),
        True,
    )


def _write(
    test: Dict[str, Any], run_id: str, outcome: str, reason: Optional[str]
) -> Optional[str]:
    """``parameters.outcome`` on the act, an audit entry and a case line."""
    from core.auth import trail_events
    from core.detections.weakness_retests import _note
    from core.storage.models import ApprovalAction as Row

    now = datetime.now(timezone.utc)
    said = {
        "outcome": outcome,
        "run_id": run_id,
        "at": _stamp(now),
        "reason": reason,
        "kind": KIND_TAG,
    }
    with get_db_manager().session_scope() as session:
        row = session.execute(
            select(Row).where(Row.action_id == test["action_id"]).with_for_update()
        ).scalar_one_or_none()
        if row is None:
            return None
        before = (row.parameters or {}).get("outcome") or {}
        if before.get("kind") == KIND_TAG and before.get("run_id") == run_id:
            return None  # this run's result is already on the act
        session.execute(
            text("""
                UPDATE public.approval_actions
                SET parameters = CAST(:p AS jsonb) WHERE action_id = :id
            """),
            {
                "id": row.action_id,
                "p": json.dumps({**(row.parameters or {}), "outcome": said}),
            },
        )
        trail_events.record(
            session,
            ACTION_TESTED,
            actor=SYSTEM_PRINCIPAL_ID,
            action_id=row.action_id,
            workload=test.get("workload"),
            policy=test.get("policy"),
            run_id=run_id,
            outcome=outcome,
            reason=reason,
        )
    words = {
        HELD: "held: the policy stopped the emulated step",
        FAILED: "failed: the emulated step ran to its end while the act was in force",
    }.get(outcome, f"unknown ({reason})")
    _note(
        _case_of(row),
        f"Test of the containment of {test.get('workload')} under policy "
        f"{test.get('policy')}: {words}",
        {
            "action_id": row.action_id,
            "run_id": run_id,
            "outcome": outcome,
            "reason": reason,
        },
        kind=TRIGGER,
    )
    logger.info("containment %s tested: %s", row.action_id, outcome)
    return outcome
