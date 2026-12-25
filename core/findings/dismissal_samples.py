"""The check of an agent's dismissals (#7061, epic #7055 decisions 12 to 17).

One in 20 of the dismissals an agent makes is kept in ``dismissal_samples`` for
a person to answer. An answer is ``real`` (the alert was a real one) or ``noise``
(the agent was right). It is its own record: not a noise mark, so
``finding_precedent`` never reads it, and it feeds no false-close rate, no
``drop_below_floor`` and no autonomy change. Alerts left unqueued only because
their severity is not investigated are not dismissals and are never drawn.
"""

from __future__ import annotations

import logging
import secrets
from datetime import date, datetime
from typing import Iterable, Optional

from sqlalchemy import func

from core.cases.agent_closure import actor_identity, close_channel
from core.cases.closure import CHANNEL_COOKIE
from core.storage.models import DismissalSample
from core.time import utcnow

logger = logging.getLogger(__name__)

KIND_TRIAGE = "triage"
KIND_RUN = "run"
REAL = "real"
NOISE = "noise"

# How the reason of an alert triage dismissed starts (processor.not_offered_reason).
TRIAGE_DISMISS_PREFIX = "Not offered: triage said dismiss"

NOT_COUNTED = (
    "Alerts left unqueued only because their severity is not investigated are not "
    "dismissals and are not in this sample."
)


def draw(
    session, finding_id: str, kind: str, reason: Optional[str], run_id: Optional[str]
) -> bool:
    """Draw one in 20 at the time of a dismissal; True when this one was kept.

    A finding already drawn keeps its row and is not drawn again.
    """
    if session.get(DismissalSample, finding_id) is not None:
        return False
    if secrets.randbelow(20) != 0:
        return False
    session.add(
        DismissalSample(
            finding_id=finding_id,
            drawn_at=utcnow(),
            kind=kind,
            run_id=run_id,
            reason=reason,
        )
    )
    return True


def draw_for_triage(finding_id: str, reason: str) -> None:
    """Triage's dismissal, in its own transaction. A failure is logged: it never breaks triage."""
    from core.storage.connection import get_db_manager

    try:
        with get_db_manager().session_scope() as session:
            if draw(session, finding_id, KIND_TRIAGE, reason, None):
                logger.info("dismissal of %s drawn for a check", finding_id)
    except Exception as exc:  # noqa: BLE001 - the dismissal stands without the draw
        logger.error("Failed to draw the dismissal of %s: %s", finding_id, exc)


def sample_of(session, finding_id: str) -> Optional[DismissalSample]:
    return session.get(DismissalSample, finding_id)


def answerer(session) -> Optional[str]:
    """Who answers: the signed-in console person, else None. A token, a bearer
    session, the dev-mode bypass and Jira answer nothing."""
    if close_channel() != CHANNEL_COOKIE:
        return None
    principal, name = actor_identity(session)
    return principal or name


def answer(session, finding_ids: Iterable[str], value: str) -> int:
    """Answer the unanswered samples among ``finding_ids`` as the signed-in person.

    Never overwrites an answer; 0 when the caller is not a console person.
    """
    ids = list(finding_ids)
    if not ids or (by := answerer(session)) is None:
        return 0
    return (
        session.query(DismissalSample)
        .filter(DismissalSample.finding_id.in_(ids), DismissalSample.answer.is_(None))
        .update(
            {"answer": value, "answered_by": by, "answered_at": utcnow()},
            synchronize_session=False,
        )
    )


def undone_by(session, finding) -> dict:
    """Whose dismissal an undo or a rescue is about to blank, for its trail entry."""
    kind = finding.noise_marked_by_kind
    if finding.noise_marked_at is None or not kind:
        return {}
    fields = {
        "undone_by_kind": kind,
        "undone_by": finding.noise_marked_by or "not recorded",
    }
    if kind == "agent":
        sample = sample_of(session, finding.finding_id)
        fields["undone_run"] = (
            sample.run_id if sample is not None and sample.run_id else "not recorded"
        )
    return fields


def day_bounds(day: date) -> tuple[datetime, datetime]:
    from datetime import time, timedelta

    start = datetime.combine(day, time.min)
    return start, start + timedelta(days=1)


def stats(session, drawn: Optional[date] = None) -> dict:
    """How many are drawn, not yet answered, answered, and answered wrong (``real``)."""
    query = session.query(
        func.count(),
        func.count(DismissalSample.answer),
        func.count().filter(DismissalSample.answer == REAL),
    )
    if drawn is not None:
        start, end = day_bounds(drawn)
        query = query.filter(
            DismissalSample.drawn_at >= start, DismissalSample.drawn_at < end
        )
    total, answered, wrong = query.one()
    return {
        "drawn": total,
        "unanswered": total - answered,
        "answered": answered,
        "wrong": wrong,
        "note": NOT_COUNTED,
    }
