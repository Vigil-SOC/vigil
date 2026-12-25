"""The one insert of a queued intake row.

Callers in the daemon and the API share it, and so does a removal that sends
an alert back (#4850). A second queued row for the same finding is a no-op:
``uq_intake_triggers_queued_finding`` already says so.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.storage.connection import get_db_manager
from core.storage.models import Case, IntakeTrigger
from core.time import utcnow

logger = logging.getLogger(__name__)

# Rank order for the intake queue. Alphabetically ``low`` precedes ``medium``,
# so nothing sorts on the severity string.
SEVERITY_BANDS = ("critical", "high", "medium", "low", "unknown")
_BANDS = frozenset(SEVERITY_BANDS)


def intake_severity_band(
    kind: Optional[str],
    *,
    finding_severity: Optional[str] = None,
    priority: Optional[str] = None,
) -> str:
    """Map a row onto a ranked band. Detection reads the finding; others the row."""
    raw = finding_severity if kind == "detection" else priority
    if raw is None or not str(raw).strip():
        return "unknown"
    name = str(raw).strip().lower()
    return name if name in _BANDS else "unknown"


def insert_intake_trigger(
    *,
    kind: str,
    priority: str = "medium",
    finding_id: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    session: Optional[Session] = None,
) -> Optional[int]:
    """Insert a queued trigger. None when a queued row for this finding already exists.

    ``session`` joins the caller's transaction and does not commit it. Without
    one, this opens and commits its own.
    """
    stmt = (
        pg_insert(IntakeTrigger)
        .values(
            kind=kind,
            state="queued",
            finding_id=finding_id,
            priority=priority or "medium",
            payload=payload or {},
            created_at=utcnow(),
        )
        .on_conflict_do_nothing(
            index_elements=[IntakeTrigger.finding_id],
            index_where=text("state = 'queued' AND finding_id IS NOT NULL"),
        )
        .returning(IntakeTrigger.id)
    )

    def _run(db: Session) -> Optional[int]:
        new_id = db.execute(stmt).scalar_one_or_none()
        if new_id is None and finding_id:
            logger.info("intake already has a queued row for finding %s", finding_id)
        return new_id

    if session is None:
        with get_db_manager().session_scope() as owned:
            return _run(owned)
    # A refused insert rolls back to here, so the caller's transaction stays usable.
    with session.begin_nested():
        return _run(session)


def queue_case_review(
    session: Session,
    case_id: str,
    finding_ids: Iterable[str],
    priority: str,
    route: Optional[Callable[[], Tuple[str, List[str]]]] = None,
) -> Tuple[bool, List[str]]:
    """Queue a second look at the Case for these alerts, or add them to the one
    already queued, raising its priority and keeping its workflow. The daemon and
    a case merge both write these rows, so the Case row is locked first and one
    stays queued per Case. ``route`` picks the workflow of a new row (without it
    the drain falls back). Joins the caller's session and does not commit it.
    Returns ``(inserted, notes of routes skipped choosing the workflow)``."""
    session.query(Case.case_id).filter(
        Case.case_id == case_id
    ).with_for_update().first()
    row = (
        session.query(IntakeTrigger)
        .filter(
            IntakeTrigger.kind == "case_review",
            IntakeTrigger.state == "queued",
            IntakeTrigger.payload["case_id"].astext == case_id,
        )
        .order_by(IntakeTrigger.id)
        # Held to commit, so a drain claiming it sees what this adds.
        .with_for_update()
        .first()
    )
    if row is not None:
        payload = dict(row.payload or {})
        ids = list(payload.get("finding_ids") or [])
        ids += [i for i in dict.fromkeys(finding_ids) if i not in ids]
        # A new dict, so SQLAlchemy sees the change.
        row.payload = {**payload, "finding_ids": ids}
        row.priority = min(
            (row.priority or "unknown", priority), key=SEVERITY_BANDS.index
        )
        return False, []
    payload: Dict[str, Any] = {
        "case_id": case_id,
        "finding_ids": list(dict.fromkeys(finding_ids)),
    }
    notes: List[str] = []
    if route is not None:
        payload["workflow_id"], notes = route()
    insert_intake_trigger(
        kind="case_review", priority=priority, payload=payload, session=session
    )
    return True, notes


REQUEST_KINDS = ("case_review", "human_ask", "schedule")


def move_queued_requests(
    session: Session,
    source_case_id: str,
    target_case_id: str,
    trigger_id: Optional[int] = None,
) -> List[IntakeTrigger]:
    """Move the queued requests that name a merged-away Case onto its survivor
    (#7080), or just the one ``trigger_id``. A ``case_review`` joins the survivor's
    queued review as ``queue_case_review`` adds to one, and is itself decided; a
    ``human_ask`` or ``schedule`` only changes the Case it names. Returns the rows
    moved (a joined review included, as decided). Joins the caller's session and
    does not commit it. The caller moves only onto an open survivor."""
    query = session.query(IntakeTrigger).filter(
        IntakeTrigger.state == "queued",
        IntakeTrigger.kind.in_(REQUEST_KINDS),
        IntakeTrigger.payload["case_id"].astext == source_case_id,
    )
    if trigger_id is not None:
        query = query.filter(IntakeTrigger.id == trigger_id)
    moved = []
    for row in query.order_by(IntakeTrigger.id).with_for_update():
        payload = dict(row.payload or {})
        if row.kind == "case_review":
            queue_case_review(
                session, target_case_id, payload.get("finding_ids") or [], row.priority
            )
            row.state = "merged"
            row.reason = f"Joined the review queued on {target_case_id} (merged)"
            row.decided_at = utcnow()
        else:
            # A new dict, so SQLAlchemy sees the change.
            row.payload = {**payload, "case_id": target_case_id}
        moved.append(row)
    return moved


def finding_has_intake_row(finding_id: str) -> bool:
    """Whether the Triage ledger already holds any row, in any state, for this finding."""
    with get_db_manager().session_scope() as session:
        return (
            session.query(IntakeTrigger.id).filter_by(finding_id=finding_id).first()
            is not None
        )
