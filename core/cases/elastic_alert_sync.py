"""A case's Elastic alerts follow its status (#6895).

The one update, used by every route that closes, reopens or merges a case. It is
queued on the session that writes the change and starts only once that commits,
so a refused or rolled-back change sends nothing. It runs on its own thread: the
callers are sync (Jira read-back, agent tools, the run bridge) and a slow or
down Kibana must never delay or fail them.

The status sent is the case's own when the update runs, not the one it was
queued under, and updates for a case run one at a time, so Elastic ends on the
case's current status however closely changes land. Alerts are read without the
caller's case access: whether the case could be changed was decided earlier.

An update that was due but could not be attempted, or that Elastic did not
take, is an entry on the case with its reason (and, for each alert sent, an
intent and an outcome on the audit trail).
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections import Counter
from typing import Iterable, Optional

from sqlalchemy import event, select

from core.audit import outside, trail
from core.storage.connection import get_db_session
from core.time import utcnow

logger = logging.getLogger(__name__)

_PENDING = "elastic_alert_sync"
# Updates for one case never overlap. Striped, so the table stays fixed.
_LOCKS = [threading.Lock() for _ in range(64)]


def queue(
    session,
    case_id: str,
    signed_in: Optional[str],
    *,
    finding_ids: Optional[Iterable[str]] = None,
) -> None:
    """Send the case's current status to its alerts once ``session`` commits.

    ``finding_ids`` limits the update to those findings (a merge's alerts);
    left out, every alert the case holds. Queued twice in one transaction, the
    case is updated once, for the wider of the two.
    """
    from core.cases.case_trail import _actor

    try:
        actor = _actor(session, signed_in)
    except Exception:
        logger.exception("could not name who changed case %s", case_id)
        actor = (None, signed_in or "system", None)
    pending = session.info.setdefault(_PENDING, {})
    only = None if finding_ids is None else set(finding_ids)
    if case_id in pending:
        had = pending[case_id][1]
        only = None if had is None or only is None else had | only
    pending[case_id] = (actor, only)
    if not event.contains(session, "after_commit", _after_commit):
        event.listen(session, "after_commit", _after_commit)
        event.listen(session, "after_rollback", _after_rollback)


def _after_commit(session) -> None:
    # A SAVEPOINT release fires this too; only the outermost commit counts.
    if session.in_nested_transaction():
        return
    for case_id, (actor, only) in session.info.pop(_PENDING, {}).items():
        try:
            threading.Thread(
                target=_run, args=(case_id, actor, only), daemon=True
            ).start()
        except Exception:  # the change is committed; it must not fail for this
            logger.exception("Elastic alert update for case %s not started", case_id)


def _after_rollback(session) -> None:
    if not session.in_nested_transaction():
        session.info.pop(_PENDING, None)


def _run(case_id: str, actor: tuple, only: Optional[set]) -> None:
    try:
        with _LOCKS[hash(case_id) % len(_LOCKS)]:
            asyncio.run(_deliver(case_id, actor, only))
    except Exception:
        logger.exception("Elastic alert update for case %s failed", case_id)


def _read(case_id: str, only: Optional[set]) -> tuple[Optional[str], list[str]]:
    """The case's status now, and its Elastic alert ids. Raises when unreadable."""
    from core.storage.models import Case, Finding, case_findings

    session = get_db_session()
    try:
        status = session.scalar(select(Case.status).where(Case.case_id == case_id))
        rows = session.execute(
            select(Finding.finding_id, Finding.external_id)
            .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
            .where(case_findings.c.case_id == case_id, Finding.data_source == "elastic")
        ).all()
    finally:
        session.close()
    ids = [str(ext) for fid, ext in rows if ext and (only is None or fid in only)]
    return status, list(dict.fromkeys(ids))


async def _deliver(case_id: str, actor: tuple, only: Optional[set]) -> None:
    from core.integrations.elastic.ingestion import (
        ElasticIngestion,
        elastic_alert_status,
    )

    try:
        status, alert_ids = _read(case_id, only)
    except Exception as exc:
        _note(
            case_id, actor, "the case's alerts could not be read", {str(exc)[:200]: 1}
        )
        return
    if status is None or not alert_ids:
        return
    try:
        recording = outside.recording()
    except Exception as exc:
        # Can't tell whether a call would be unrecorded, so none is made.
        _note(
            case_id, actor, "the audit trail could not be checked", {str(exc)[:200]: 1}
        )
        return
    if not recording:
        return  # No trail, as before: nothing stored links to an alert here.
    try:
        svc = ElasticIngestion()
        # No Kibana URL (a Wazuh indexer, say): no update is due.
        if not svc.calls_kibana():
            return
    except Exception as exc:
        _note(
            case_id,
            actor,
            "the Elastic connection could not be set up",
            {str(exc)[:200]: 1},
        )
        return

    sent = elastic_alert_status(status)
    problems: Counter = Counter()
    for alert_id in alert_ids:
        if reason := await _push(svc, case_id, alert_id, status, sent, actor):
            problems[reason] += 1
    if problems:
        _note(
            case_id,
            actor,
            f"{sum(problems.values())} of {len(alert_ids)} alerts",
            problems,
            sent,
        )


async def _push(svc, case_id, alert_id, status, sent, actor) -> Optional[str]:
    """One intent, then the call, then an outcome. None when Elastic took it."""
    try:
        seq = outside.commit_intent(
            actor,
            outside.ELASTIC_INTENT,
            case_id=case_id,
            elastic_alert_id=alert_id,
            status=sent,
        )
    except Exception as exc:
        # No intent means no call.
        logger.warning("skipping elastic alert %s: %s", alert_id, exc)
        return "the audit trail would not take the entry, so nothing was sent"
    outcome, reason = trail.OUTCOME_FAILED, "Elastic did not answer"
    try:
        code = await svc.push_alert_status(alert_id, status)
    except Exception as exc:
        logger.warning("Failed to sync status to elastic alert %s: %s", alert_id, exc)
        outcome, reason = outside.error_outcome(exc), type(exc).__name__
    else:
        outcome = outside.http_outcome(code) if code is not None else outcome
        reason = f"Elastic answered {code}"
    if outcome == trail.OUTCOME_DONE:
        logger.info("Synced status '%s' to elastic alert %s", sent, alert_id)
    if seq is not None:
        outside.commit_outcome(
            actor,
            outside.ELASTIC_OUTCOME,
            intent=seq,
            outcome=outcome,
            case_id=case_id,
            elastic_alert_id=alert_id,
            status=sent,
            local_committed=True,
        )
    return None if outcome == trail.OUTCOME_DONE else f"{outcome}: {reason}"


def _note(
    case_id: str, actor: tuple, what: str, reasons: Counter | dict, sent: str = ""
) -> None:
    """An entry on the case: an update that was due and did not happen.

    Vigil's own note, so it lands whoever may read the case, on a closed one
    (marked After close) and on a stored case while demo mode is on.
    """
    from core.auth.permissions import builtin_reader
    from core.storage.service import OPEN, append_to_case, in_database

    principal, text, _ = actor
    entry = {
        "timestamp": utcnow().isoformat() + "Z",
        "activity_type": "elastic_alert_update",
        "description": (
            f"Elastic alert update not completed: {what}"
            + (f" were not set to {sent}" if sent else "")
        ),
        "details": {"reasons": dict(reasons), "status": sent or None},
        "actor_text": text,
        **({"actor": principal} if principal else {}),
    }
    logger.warning("case %s: %s %s", case_id, entry["description"], dict(reasons))
    session = get_db_session()
    try:
        with builtin_reader():
            noted = append_to_case(
                in_database(session),
                case_id,
                {"activities": entry},
                wait=True,
                write=OPEN,
            )
        if noted:
            session.commit()
    except Exception:
        session.rollback()
        logger.exception("could not note the Elastic alert update on case %s", case_id)
    finally:
        session.close()
