"""Stopping a run, in two steps.

The directive is cooperative and lets the hunt settle itself, which is the only
way to get a report out of it. The terminal is the backstop for a worker that is
dead, wedged or failing deterministically: worker.ts short-circuits on one, which
also stops the sweeper re-enqueuing the run forever.

``stop_run`` only asks. What makes sure is ``escalate_overdue``, a pass of the
orchestrator's supervision loop that reads the unanswered abort directives from the
database, so a restart of any process inside the window loses nothing. Containment
(a key-ring emergency, a restore) needs no worker and no orchestrator, so it writes
its terminal itself. A run's rows follow its terminal, through delivery of it.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Dict, Optional

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from core.agents.directives import RunAlreadyEnded, UnknownRun, enqueue_directive
from core.storage.connection import get_db_session

logger = logging.getLogger(__name__)

# How long the run gets to stop itself before one is written for it: an iteration
# boundary and the 500ms abort poll, without leaving an operator watching spend.
ESCALATE_AFTER_S = 30.0

# The stop causes this module writes (STOP_CAUSES in facts.json).
OPERATOR_STOP = "operator_stop"
CONTAINMENT = "containment"
NO_WORKER = "no_worker"
RUNTIME_BACKSTOP = "runtime_backstop"

EVENT_SCHEMA_VERSION = 1

# The reason the emergency Stop (/api/orchestrator/kill) gives the runs it ends, and
# the key a run's ending carries when that Stop ended it (#7021). Runs ended before
# the key existed lack it.
EMERGENCY_STOP_REASON = "Emergency stop"
EMERGENCY_STOP_MARK = "emergency_stop"

# The SQLSTATE agent_events_one_terminal raises for a terminal, or an opening, on a run
# that has ended.
RUN_ENDED = "VR001"


def _is_run_id(run_id: str) -> bool:
    try:
        uuid.UUID(run_id)
    except ValueError:
        return False
    return True


# The backstop. The record refuses a second terminal (migration 0166), so a run that
# settled itself keeps its outcome and its report, whoever wrote the other one. Given
# ``parked_reason``, a hunt nobody holds the lease on gets that instead: it was waiting,
# not wedged, so the stop is no fault. A run whose last call was refused is blocked,
# (and raised no checkpoint since) is blocked, waiting on a person rather than wedged: of any kind, it gets ``blocked_reason`` first.
# ``outcome`` is how the run ended: a stop is
# ``aborted``, a run no worker took ``failed``. A run not yet opened takes its kind from the row
# and gets its terminal at seq 0; one with neither gets nothing. Given ``unheld_s``, the
# terminal is written only if nobody has held the run for that long, on the database
# clock that stamped the run and its lease, in the same statement as the write.
# Given ``actor``, the terminal names who asked for the stop (``stopped_by``), as the
# directive recorded it; absent where no one was asked (containment).
def force_terminal(
    run_id: str,
    reason: str,
    parked_reason: Optional[str] = None,
    cause: str = OPERATOR_STOP,
    outcome: str = "aborted",
    unheld_s: Optional[float] = None,
    actor: Optional[str] = None,
    blocked_reason: Optional[str] = None,
) -> bool:
    if not _is_run_id(run_id):
        return False
    try:
        with get_db_session() as session:
            written = session.execute(
                text(
                    "INSERT INTO agent_events "
                    "(run_id, run_kind, seq, kind, payload, schema_version) "
                    "SELECT CAST(:run_id AS uuid), kinds.run_kind, "
                    "  coalesce((SELECT max(seq) FROM agent_events "
                    "            WHERE run_id = CAST(:run_id AS uuid)), -1) + 1, "
                    "  'terminal', jsonb_build_object('outcome', CAST(:outcome AS text), "
                    "    'stop_cause', CAST(:cause AS text), 'reason', "
                    "    CASE WHEN CAST(:blocked AS text) IS NOT NULL "
                    "          AND EXISTS (SELECT 1 FROM (SELECT seq, payload->>'failure' AS failure "
                    "               FROM agent_events "
                    "               WHERE run_id = CAST(:run_id AS uuid) AND kind = 'call' "
                    "               ORDER BY seq DESC LIMIT 1) last "
                    "               WHERE last.failure = 'denied' "
                    "                 AND NOT EXISTS (SELECT 1 FROM agent_events k "
                    "                                 WHERE k.run_id = CAST(:run_id AS uuid) "
                    "                                   AND k.kind = 'checkpoint' AND k.seq > last.seq)) "
                    "         THEN CAST(:blocked AS text) "
                    "         WHEN CAST(:parked AS text) IS NOT NULL "
                    "          AND kinds.run_kind = 'hunt' "
                    "          AND EXISTS (SELECT 1 FROM agent_run_leases "
                    "                      WHERE run_id = CAST(:run_id AS uuid) "
                    "                        AND owner IS NULL) "
                    "         THEN CAST(:parked AS text) "
                    "         ELSE CAST(:reason AS text) END) "
                    "  || CASE WHEN CAST(:actor AS text) IS NULL THEN '{}'::jsonb "
                    "          ELSE jsonb_build_object('stopped_by', CAST(:actor AS text)) END, "
                    "  :version "
                    "FROM (SELECT coalesce("
                    "  (SELECT run_kind FROM agent_events "
                    "   WHERE run_id = CAST(:run_id AS uuid) ORDER BY seq LIMIT 1), "
                    "  (SELECT trigger_context->>'run_kind' FROM workflow_runs "
                    "   WHERE run_id = :run_id)) AS run_kind) AS kinds "
                    "WHERE kinds.run_kind IS NOT NULL "
                    "  AND NOT EXISTS (SELECT 1 FROM agent_events "
                    "                  WHERE run_id = CAST(:run_id AS uuid) "
                    "                    AND kind = 'terminal') "
                    "  AND (CAST(:unheld AS double precision) IS NULL OR ("
                    "    NOT EXISTS (SELECT 1 FROM agent_run_leases "
                    "                WHERE run_id = CAST(:run_id AS uuid) "
                    "                  AND claim_until >= now() "
                    "                      - make_interval(secs => :unheld)) "
                    "    AND EXISTS (SELECT 1 FROM workflow_runs "
                    "                WHERE run_id = :run_id "
                    "                  AND started_at < timezone('utc', now()) "
                    "                      - make_interval(secs => :unheld)))) "
                    "RETURNING seq"
                ),
                {
                    "run_id": run_id,
                    "reason": reason,
                    "cause": cause,
                    "outcome": outcome,
                    "unheld": unheld_s,
                    "parked": parked_reason,
                    "blocked": blocked_reason,
                    "actor": actor or None,
                    "version": EVENT_SCHEMA_VERSION,
                },
            ).one_or_none()
            session.commit()
        if written is not None:
            logger.info("wrote a terminal for %s: it did not stop itself", run_id)
        return written is not None
    except DBAPIError as exc:
        # The loser of a race with another writer's terminal: the run has ended.
        if getattr(exc.orig, "pgcode", None) == RUN_ENDED:
            logger.info("no terminal written for %s: it had already ended", run_id)
        else:
            logger.warning("could not write a terminal for %s: %s", run_id, exc)
        return False
    except Exception as exc:  # noqa: BLE001
        logger.warning("could not write a terminal for %s: %s", run_id, exc)
        return False


# Who ended the run with the emergency Stop, or None: every abort on its record gave
# the Stop's reason, so a person who stopped it first keeps their stop. A run the Stop
# ended before any worker opened it has no directive, only the terminal ``stop_run``
# forced with that reason.
def emergency_stopper(
    run_id: str, reason: str = "", stopped_by: Optional[str] = None
) -> Optional[str]:
    if not _is_run_id(run_id):
        return None
    with get_db_session() as session:
        aborts = session.execute(
            text(
                "SELECT actor, payload->>'text' FROM agent_directives "
                "WHERE run_id = CAST(:r AS uuid) AND kind = 'abort' "
                "ORDER BY created_at DESC"
            ),
            {"r": run_id},
        ).all()
    if aborts:
        if any(said != EMERGENCY_STOP_REASON for _, said in aborts):
            return None
        return aborts[0][0] or stopped_by
    return stopped_by if stopped_by and reason == EMERGENCY_STOP_REASON else None


# An accepted stop closes the run's waiting questions at once: written by ``system``
# with a ``stopped:`` reason naming the stopper, so the trail says who ended them,
# they read as ended, and the run is never handed one as an answer (list_decisions
# leaves them out).
STOPPED_PREFIX = "stopped:"


def withdraw_on_stop(run_id: str, actor: str, reason: str) -> int:
    from core.response.checkpoints import withdraw_for_run

    why = (reason or "").strip()
    note = f"{STOPPED_PREFIX} {actor} stopped the run" + (f": {why}" if why else "")
    try:
        return withdraw_for_run(run_id, note, rejected_by="system")
    except Exception:  # noqa: BLE001 - the stop stands; delivery withdraws the rest
        logger.exception("could not withdraw the questions of %s", run_id)
        return 0


# One call for the whole stop, which only asks: the run gets its chance to end
# honestly, and ``escalate_overdue`` makes sure if it does not. A run no worker has
# opened has no ledger to ask, so it is ended where it stands and never starts.
# ``ended_now`` is that terminal; ``recorded`` is False for a run with no record at
# all (not an agent run), whose row nothing else will finish.
def stop_run(run_id: str, reason: str, actor: str) -> Dict[str, Any]:
    queued = ended = ended_now = False
    recorded = False
    if _is_run_id(run_id):
        try:
            with get_db_session() as session:
                enqueue_directive(session, run_id, "abort", reason, actor)
                session.commit()
            queued = recorded = True
        except RunAlreadyEnded:
            ended = recorded = True
        except UnknownRun:
            recorded = ended_now = force_terminal(run_id, reason, actor=actor)
        if queued or ended_now:
            withdraw_on_stop(run_id, actor, reason)
        # A wide hunt's stop is its parts' too, with the same actor and reason,
        # whether or not its lead is still running.
        from core.workflows.wide_hunt import live_parts

        for part in live_parts(run_id):
            stop_run(part, reason, actor)
    return {
        "abort_queued": queued,
        "already_ended": ended,
        "ended_now": ended_now,
        "recorded": recorded,
    }


# The reason the forced terminal gives, and the one a parked hunt gives, built as the
# hunt writes it (stopBy in hunt/book.ts) so the Record names who stopped it
# whichever side lands first.
def _reasons(text_: str, actor: str) -> tuple[str, Optional[str], str]:
    why = (text_ or "").strip()
    parked = f"{actor} stopped the hunt: {why}" if why else f"{actor} stopped the hunt"
    blocked = f"{actor} stopped the run while it was blocked"
    return (
        f"{text_} (did not stop on request)",
        parked,
        f"{blocked}: {why}" if why else blocked,
    )


# Each abort asked for and not answered within ``ESCALATE_AFTER_S``, whose run has no
# terminal: its forced ending is written. Read from agent_directives, so it holds
# across a restart of any process. A repeat is harmless: the record refuses a second
# terminal.
def escalate_overdue() -> int:
    with get_db_session() as session:
        due = session.execute(
            text(
                "SELECT DISTINCT ON (d.run_id) CAST(d.run_id AS text), d.actor, "
                "  d.payload->>'text' FROM agent_directives d "
                "WHERE d.kind = 'abort' "
                "  AND d.created_at < now() - make_interval(secs => :after) "
                "  AND NOT EXISTS (SELECT 1 FROM agent_events e "
                "                  WHERE e.run_id = d.run_id AND e.kind = 'terminal') "
                "ORDER BY d.run_id, d.created_at"
            ),
            {"after": ESCALATE_AFTER_S},
        ).all()
    forced = 0
    for run_id, actor, said in due:
        reason, parked, blocked = _reasons(said or "", actor)
        forced += force_terminal(
            run_id, reason, parked, actor=actor, blocked_reason=blocked
        )
    return forced


# Containment: the run is ended now, with no ask and no wait, because the caller (a
# key-ring emergency, a restore) has no worker and may have no orchestrator to
# finish it. Its row follows the terminal as any other. A run with no record is
# not an agent run: its row is the only thing to end.
def contain_run(run_id: str, reason: str) -> bool:
    if force_terminal(run_id, reason, cause=CONTAINMENT):
        return True
    if _is_run_id(run_id):
        with get_db_session() as session:
            if session.execute(
                text(
                    "SELECT 1 FROM agent_events WHERE run_id = CAST(:run_id AS uuid) LIMIT 1"
                ),
                {"run_id": run_id},
            ).first():
                return False
    from core.workflows.workflow_run_service import WorkflowRunService

    return bool(
        WorkflowRunService().finalize_run(run_id, status="cancelled", error=reason)
    )
