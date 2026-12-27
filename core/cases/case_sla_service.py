"""
Case SLA Service - Manages SLA tracking and compliance.

Handles SLA calculation based on business hours, breach detection,
notifications, and reporting.
"""

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import and_
from sqlalchemy import case as sql_case
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.auth.permissions import may_read_case
from core.cases import case_trail
from core.cases.case_records_service import case_to_read, case_to_write
from core.cases.case_status import CLOSED
from core.storage.connection import get_db_manager
from core.storage.database_data_service import DatabaseDataService
from core.storage.models import Case, CaseSLA, SLAPolicy, case_findings
from core.storage.service import OPEN, case_for_write
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)


class SlaOutcome(str, Enum):
    """Why an assignment ended the way it did.

    Assigning used to answer ``None`` to five different questions -- no such
    case, no such policy, a policy that was retired, no default for the
    priority, and anything that raised -- and its callers each guessed
    differently. One answered 500 to an operator naming a retired policy;
    another discarded the answer.
    """

    ASSIGNED = "assigned"
    ALREADY_ASSIGNED = "already_assigned"
    NO_SUCH_CASE = "no_such_case"
    POLICY_NOT_FOUND = "policy_not_found"
    POLICY_RETIRED = "policy_retired"
    NO_DEFAULT_POLICY = "no_default_policy"
    CASE_CLOSED = "case_closed"


@dataclass(frozen=True)
class SlaAssignment:
    """What happened, and the row if there is one.

    Truthy exactly when a case has an SLA at the end of it, so a caller that
    only wants to know that still reads correctly.
    """

    outcome: SlaOutcome
    sla: Optional[CaseSLA] = None
    # The policy the caller named, so a refusal can say which one it means.
    policy_id: Optional[str] = None

    def __bool__(self) -> bool:
        return self.sla is not None


def missed_deadlines(sla, status: Optional[str], now: datetime) -> List[str]:
    """Deadlines this SLA missed, response first, from its recorded times.

    The one breach rule, read by the case page and the breached-cases metric. A
    response not recorded (``response_recorded`` false) is never breached and
    never met. A closed case whose resolution was never recorded is not breached
    for it. A deadline missed stays missed after the answer or the close.
    """
    held = bool(sla.is_paused)
    missed = []
    if sla.response_recorded and (
        sla.response_sla_met is False
        or (sla.response_completed_at is None and not held and now > sla.response_due)
    ):
        missed.append("response")
    if sla.resolution_sla_met is False or (
        sla.resolution_completed_at is None
        and status != CLOSED
        and not held
        and now > sla.resolution_due
    ):
        missed.append("resolution")
    return missed


class BusinessHoursCalculator:
    """Calculates time deltas considering business hours."""

    def __init__(
        self,
        business_start_hour: int = 9,
        business_end_hour: int = 17,
        business_days: List[int] = None,  # 0=Monday, 6=Sunday
    ):
        """
        Initialize business hours calculator.

        Args:
            business_start_hour: Start of business day (24h format)
            business_end_hour: End of business day (24h format)
            business_days: List of business days (0-6, Monday-Sunday)
        """
        self.business_start_hour = business_start_hour
        self.business_end_hour = business_end_hour
        self.business_days = business_days or [0, 1, 2, 3, 4]  # Mon-Fri default
        self.business_hours_per_day = business_end_hour - business_start_hour

    def is_business_hours(self, dt: datetime) -> bool:
        """Check if datetime falls within business hours."""
        if dt.weekday() not in self.business_days:
            return False
        if dt.hour < self.business_start_hour or dt.hour >= self.business_end_hour:
            return False
        return True

    def add_business_hours(self, start_time: datetime, hours: float) -> datetime:
        """
        Add business hours to a datetime.

        Args:
            start_time: Starting datetime
            hours: Number of business hours to add

        Returns:
            Datetime after adding business hours
        """
        if hours <= 0:
            return start_time

        current = start_time
        remaining_hours = hours

        # Move to next business hour if starting outside business hours
        if not self.is_business_hours(current):
            current = self._next_business_hour(current)

        while remaining_hours > 0:
            # Calculate hours remaining in current business day
            hours_left_today = self.business_end_hour - current.hour

            if remaining_hours <= hours_left_today:
                # Can finish today
                current = current + timedelta(hours=remaining_hours)
                remaining_hours = 0
            else:
                # Move to end of business day and continue tomorrow
                remaining_hours -= hours_left_today
                current = current.replace(
                    hour=self.business_end_hour, minute=0, second=0
                )
                current = self._next_business_hour(current)

        return current

    def _next_business_hour(self, dt: datetime) -> datetime:
        """Get the next business hour after the given datetime."""
        current = dt

        # If within business day but after hours, move to next business day start
        if (
            current.weekday() in self.business_days
            and current.hour >= self.business_end_hour
        ):
            current = current + timedelta(days=1)
            current = current.replace(hour=self.business_start_hour, minute=0, second=0)

        # Keep advancing until we hit a business day
        while current.weekday() not in self.business_days:
            current = current + timedelta(days=1)

        # Set to business start hour if before it
        if current.hour < self.business_start_hour:
            current = current.replace(hour=self.business_start_hour, minute=0, second=0)

        return current


class CaseSLAService:
    """Service for managing case SLAs."""

    def __init__(self):
        """Initialize the SLA service."""
        self.business_hours_calc = BusinessHoursCalculator()

    def assign_sla_to_case(
        self,
        case_id: str,
        sla_policy_id: Optional[str] = None,
        session: Optional[Session] = None,
        *,
        record: bool = False,
        signed_in: Optional[str] = None,
        wait: bool = False,
        response_recorded: bool = False,
    ) -> SlaAssignment:
        """
        Assign an SLA policy to a case.

        Args:
            case_id: Case ID
            sla_policy_id: SLA policy ID (if None, uses default for priority)
            session: Database session (optional)
            record: append ``case.sla.assign`` as ``signed_in``. Only a direct
                assignment does; one made while opening a case belongs to
                that action.
            wait: the gate's, for the assignment made while opening a case,
                which nothing retries.
            response_recorded: the SLA counts from the case's start, so an empty
                response time means nobody has answered. Only the assignment made
                while opening a case says so; a late one cannot know.

        Returns:
            An ``SlaAssignment`` saying what happened, carrying the row when
            there is one.

        Not wrapped in ``default_on_error``: ``core/exceptions.py`` says not to
        use it where a caller needs to tell failure from a legitimately empty
        result, and that is this method exactly. A database that cannot be read
        is a defect and reaches the error handler as one.
        """
        with unit_of_work(session) as session:
            # Through the gate; a restricted case the caller may not read is
            # not there.
            case = case_for_write(session, case_id, wait=wait)
            if not isinstance(case, Case):
                logger.info(f"Case {case_id} not found")
                return SlaAssignment(SlaOutcome.NO_SUCH_CASE)

            # Check if SLA already assigned
            existing_sla = (
                session.query(CaseSLA).filter(CaseSLA.case_id == case_id).first()
            )
            if existing_sla:
                logger.warning(f"SLA already assigned to case {case_id}")
                return SlaAssignment(
                    SlaOutcome.ALREADY_ASSIGNED,
                    existing_sla,
                    existing_sla.sla_policy_id,
                )

            # A closed case takes no new SLA, whoever asks; reopening allows one.
            if case.status == CLOSED:
                logger.info("Case %s is closed; not assigning an SLA", case_id)
                return SlaAssignment(SlaOutcome.CASE_CLOSED)

            policy = None

            # Deactivating is what an operator is told to do with a policy they
            # cannot delete, so a named policy is checked the same way the
            # default one is. Retired and missing are looked up separately so
            # the answer can say which it was.
            if sla_policy_id:
                named = (
                    session.query(SLAPolicy)
                    .filter(SLAPolicy.policy_id == sla_policy_id)
                    .first()
                )
                named_but_unusable = None
                if named is None:
                    named_but_unusable = SlaOutcome.POLICY_NOT_FOUND
                elif not named.is_active:
                    named_but_unusable = SlaOutcome.POLICY_RETIRED
                else:
                    policy = named

                if named_but_unusable:
                    logger.error(
                        "SLA policy %s cannot be assigned to case %s: %s",
                        sla_policy_id,
                        case_id,
                        named_but_unusable.value,
                    )
                    return SlaAssignment(named_but_unusable, policy_id=sla_policy_id)

            if policy is None:
                # The default for the case's priority.
                policy = (
                    session.query(SLAPolicy)
                    .filter(
                        and_(
                            SLAPolicy.priority_level == case.priority,
                            SLAPolicy.is_default.is_(True),
                            SLAPolicy.is_active.is_(True),
                        )
                    )
                    .first()
                )

            if not policy:
                logger.warning("No SLA policy found for case %s", case_id)
                return SlaAssignment(SlaOutcome.NO_DEFAULT_POLICY)

            # Calculate deadlines
            case_created = case.created_at

            if policy.business_hours_only:
                response_due = self.business_hours_calc.add_business_hours(
                    case_created, policy.response_time_hours
                )
                resolution_due = self.business_hours_calc.add_business_hours(
                    case_created, policy.resolution_time_hours
                )
            else:
                response_due = case_created + timedelta(
                    hours=policy.response_time_hours
                )
                resolution_due = case_created + timedelta(
                    hours=policy.resolution_time_hours
                )

            # Create SLA record
            case_sla = CaseSLA(
                case_id=case_id,
                sla_policy_id=policy.policy_id,
                response_due=response_due,
                resolution_due=resolution_due,
                breached=False,
                response_recorded=response_recorded,
                is_paused=False,
                total_pause_duration=0,
            )

            session.add(case_sla)
            if record:
                case_trail.append_or_legacy(
                    session,
                    action=case_trail.SLA_ASSIGN,
                    signed_in=signed_in,
                    case_id=case_id,
                    ids=lambda: {"sla_policy_id": policy.policy_id},
                )

            logger.info(
                f"SLA assigned to case {case_id}: "
                f"response_due={response_due}, resolution_due={resolution_due}"
            )

            return SlaAssignment(SlaOutcome.ASSIGNED, case_sla, policy.policy_id)

    def check_sla_breach(
        self,
        case_id: str,
        current_time: Optional[datetime] = None,
        session: Optional[Session] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if a case has breached its SLA.

        Args:
            case_id: Case ID
            current_time: Time to check against (defaults to now)
            session: Database session (optional)

        Returns:
            Tuple of (is_breached, breach_type) where breach_type is
            'response', 'resolution', or None
        """
        with unit_of_work(session) as session:
            if current_time is None:
                current_time = utcnow()

            case_sla = session.query(CaseSLA).filter(CaseSLA.case_id == case_id).first()

            if not case_sla:
                return False, None

            case = session.get(Case, case_id)
            missed = missed_deadlines(case_sla, case and case.status, current_time)
            return bool(missed), missed[0] if missed else None

    def get_sla_status(
        self, case_id: str, session: Optional[Session] = None
    ) -> Optional[Dict]:
        """
        Get comprehensive SLA status for a case.

        Args:
            case_id: Case ID
            session: Database session (optional)

        Returns:
            Dictionary with SLA status details

        Raises ``NotFoundError`` for a case the caller may not read.
        """
        with unit_of_work(session) as session:
            case = case_to_read(session, case_id)
            case_sla = session.query(CaseSLA).filter(CaseSLA.case_id == case_id).first()

            if not case_sla:
                return None

            current_time = utcnow()
            closed = case.status == CLOSED
            recorded = case_sla.response_recorded

            def clock(due, running):
                """Seconds left and percent elapsed, or None for a clock not running."""
                if not running:
                    return None, None
                total = (due - case_sla.created_at).total_seconds()
                elapsed = (current_time - case_sla.created_at).total_seconds()
                return (
                    max(0, (due - current_time).total_seconds()),
                    min(100.0, elapsed / total * 100) if total > 0 else 0.0,
                )

            # A response not recorded, or answered, is no running clock; neither
            # is the resolution of a closed case.
            response_remaining, response_percent = clock(
                case_sla.response_due,
                recorded
                and not case_sla.response_completed_at
                and not case_sla.is_paused,
            )
            resolution_remaining, resolution_percent = clock(
                case_sla.resolution_due,
                not case_sla.resolution_completed_at
                and not closed
                and not case_sla.is_paused,
            )

            missed = missed_deadlines(case_sla, case.status, current_time)
            running = [
                p for p in (response_percent, resolution_percent) if p is not None
            ]
            worst = max(running, default=0.0)

            # Health is from running clocks plus the breach rule.
            health_status = "healthy"
            if missed:
                health_status = "breached"
            elif worst >= 90:
                health_status = "critical"
            elif worst >= 75:
                health_status = "warning"

            return {
                "case_id": case_id,
                "sla_policy_id": case_sla.sla_policy_id,
                "response_due": case_sla.response_due.isoformat(),
                "resolution_due": case_sla.resolution_due.isoformat(),
                "response_remaining_seconds": response_remaining,
                "resolution_remaining_seconds": resolution_remaining,
                "response_percent_elapsed": response_percent,
                "resolution_percent_elapsed": resolution_percent or 0.0,
                "response_completed": case_sla.response_completed_at is not None,
                "resolution_completed": case_sla.resolution_completed_at is not None,
                "response_not_recorded": not recorded,
                "resolution_not_recorded": closed
                and case_sla.resolution_completed_at is None,
                # Never met while not recorded.
                "response_sla_met": case_sla.response_sla_met if recorded else None,
                "resolution_sla_met": case_sla.resolution_sla_met,
                "is_breached": bool(missed),
                "breach_type": missed[0] if missed else None,
                "missed_deadlines": missed,
                "is_paused": case_sla.is_paused,
                "health_status": health_status,
            }

    @case_trail.on_error(False)
    def pause_sla(
        self,
        case_id: str,
        reason: Optional[str] = None,
        session: Optional[Session] = None,
        *,
        signed_in: Optional[str] = None,
    ) -> bool:
        """
        Pause SLA timer for a case, on the trail as ``signed_in``.

        Args:
            case_id: Case ID
            reason: Reason for pausing, beside the entry's hash
            session: Database session (optional)

        Returns:
            True if successful
        """
        with unit_of_work(session) as session:
            case_to_write(session, case_id)
            case_sla = session.query(CaseSLA).filter(CaseSLA.case_id == case_id).first()

            if not case_sla:
                logger.error(f"No SLA found for case {case_id}")
                return False

            if case_sla.is_paused:
                logger.warning(f"SLA for case {case_id} is already paused")
                return True

            case_sla.is_paused = True
            case_sla.paused_at = utcnow()
            case_trail.append_or_legacy(
                session,
                action=case_trail.SLA_PAUSE,
                signed_in=signed_in,
                case_id=case_id,
                operator_text=reason,
                ids=lambda: {"sla_policy_id": case_sla.sla_policy_id},
            )

            logger.info(f"SLA paused for case {case_id}: {reason}")
            return True

    @case_trail.on_error(False)
    def resume_sla(
        self,
        case_id: str,
        session: Optional[Session] = None,
        *,
        signed_in: Optional[str] = None,
    ) -> bool:
        """
        Resume SLA timer for a case, on the trail as ``signed_in``.

        Args:
            case_id: Case ID
            session: Database session (optional)

        Returns:
            True if successful
        """
        with unit_of_work(session) as session:
            case_to_write(session, case_id)
            case_sla = session.query(CaseSLA).filter(CaseSLA.case_id == case_id).first()

            if not case_sla:
                logger.error(f"No SLA found for case {case_id}")
                return False

            if not case_sla.is_paused:
                logger.warning(f"SLA for case {case_id} is not paused")
                return True

            # Calculate pause duration
            if case_sla.paused_at:
                pause_duration = (utcnow() - case_sla.paused_at).total_seconds()
                case_sla.total_pause_duration += int(pause_duration)

                # Extend deadlines by pause duration
                pause_delta = timedelta(seconds=pause_duration)
                case_sla.response_due += pause_delta
                case_sla.resolution_due += pause_delta

            case_sla.is_paused = False
            case_sla.resumed_at = utcnow()
            case_trail.append_or_legacy(
                session,
                action=case_trail.SLA_RESUME,
                signed_in=signed_in,
                case_id=case_id,
                ids=lambda: {"sla_policy_id": case_sla.sla_policy_id},
            )

            logger.info(f"SLA resumed for case {case_id}")
            return True

    @case_trail.on_error(False)
    def mark_resolution_complete(
        self, case_id: str, session: Optional[Session] = None
    ) -> bool:
        """
        Mark that case resolution has been completed.

        No entry of its own: closing the case, which calls this, is the entry.

        Args:
            case_id: Case ID
            session: Database session (optional)

        Returns:
            True if successful
        """
        with unit_of_work(session) as session:
            # The close calling this holds the case already: its own write.
            case_to_write(session, case_id, wait=True, write=OPEN)
            case_sla = session.query(CaseSLA).filter(CaseSLA.case_id == case_id).first()

            if not case_sla:
                return False

            current_time = utcnow()
            case_sla.resolution_completed_at = current_time
            case_sla.resolution_sla_met = current_time <= case_sla.resolution_due

            logger.info(
                f"Resolution marked complete for case {case_id}, "
                f"SLA met: {case_sla.resolution_sla_met}"
            )
            return True

    def mark_response_complete(
        self, case_id: str, session: Optional[Session] = None
    ) -> bool:
        """Record the case's first response: a person took it, opened it as their own, or closed it.

        One conditional UPDATE, so the first response wins under concurrent writes and a
        later one changes nothing. A case with no SLA, or one already answered, is a
        quiet False. A case the caller may not read records nothing, and never raises.
        """
        now = utcnow()
        # A hold stops the clock: ``response_due`` is only pushed out on resume.
        held = and_(CaseSLA.is_paused.is_(True), CaseSLA.paused_at.is_not(None))
        met = sql_case(
            (held, CaseSLA.paused_at <= CaseSLA.response_due),
            else_=CaseSLA.response_due >= now,
        )
        with unit_of_work(session) as session:
            # Through the gate, as every write to a case's records is; a missing
            # or unreadable case records nothing, and an OPEN write is never sealed.
            if not isinstance(
                case_for_write(session, case_id, wait=True, write=OPEN), Case
            ):
                return False
            done = session.execute(
                update(CaseSLA)
                .where(
                    CaseSLA.case_id == case_id, CaseSLA.response_completed_at.is_(None)
                )
                .values(response_completed_at=now, response_sla_met=met, updated_at=now)
                .execution_options(synchronize_session="fetch")
            )
            if done.rowcount:
                logger.info("Response marked complete for case %s", case_id)
            return bool(done.rowcount)

    def get_breached_cases(self, session: Optional[Session] = None) -> List[Dict]:
        """
        Get all cases that have breached their SLA.

        Args:
            session: Database session (optional)

        Returns:
            List of case dictionaries with SLA information
        """
        with unit_of_work(session) as session:
            current_time = utcnow()

            # Open cases only; the rule reads the recorded times.
            rows = (
                session.query(CaseSLA, Case)
                .join(Case, Case.case_id == CaseSLA.case_id)
                .filter(Case.status != CLOSED)
                .all()
            )

            breached_cases = []
            for sla, case in rows:
                missed = missed_deadlines(sla, case.status, current_time)
                # A restricted case the reader may not read is left out (#4356).
                if missed and may_read_case(case):
                    breached_cases.append(
                        {
                            "case_id": case.case_id,
                            "title": case.title,
                            "priority": case.priority,
                            "status": case.status,
                            "breach_type": missed[0],
                            "response_due": sla.response_due.isoformat(),
                            "resolution_due": sla.resolution_due.isoformat(),
                        }
                    )

            return breached_cases


def open_case(
    data: DatabaseDataService,
    *,
    title: str,
    finding_ids: List[str],
    priority: str,
    description: str,
    status: str = "open",
    case_id: Optional[str] = None,
    assignee: Optional[str] = None,
    readers: Optional[List[str]] = None,
    reader_teams: Optional[List[str]] = None,
    recheck_mark: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Create a case and give it the default SLA for its priority.

    ``readers`` (and ``reader_teams``) create it restricted in the same insert (#4354). Returns the
    case even when no SLA could be assigned.
    """
    case = data.create_case(
        title=title,
        finding_ids=finding_ids,
        priority=priority,
        description=description,
        status=status,
        case_id=case_id,
        assignee=assignee,
        readers=readers,
        reader_teams=reader_teams,
        recheck_mark=recheck_mark,
    )
    if not case:
        return None
    attach_default_sla(case["case_id"])
    return case


def attach_default_sla(case_id: str) -> None:
    """Give a just-opened case the default SLA for its priority. Logs any failure; never raises."""
    try:
        assignment = CaseSLAService().assign_sla_to_case(
            case_id, wait=True, response_recorded=True
        )
    except Exception:
        logger.exception("Could not assign an SLA to case %s", case_id)
        return
    if not assignment:
        logger.warning(
            "Case %s opened with no SLA: %s", case_id, assignment.outcome.value
        )


def open_case_holding(finding_id: str) -> Optional[str]:
    """The newest not-closed Case already linked to this finding, or None. Raises on a failed read."""
    with get_db_manager().session_scope() as session:
        return session.execute(
            select(Case.case_id)
            .join(case_findings, case_findings.c.case_id == Case.case_id)
            .where(case_findings.c.finding_id == finding_id, Case.status != "closed")
            .order_by(Case.created_at.desc())
            .limit(1)
        ).scalar_one_or_none()


def case_title(title: str, limit: int = 200) -> str:
    """A title cut on a whole word, so a long one does not end mid-token."""
    title = " ".join(title.split())
    if len(title) <= limit:
        return title
    head = title[: limit + 1]
    # The character past the limit is a space when the limit lands on a word end.
    return (head.rsplit(" ", 1)[0] if " " in head else title[:limit]).rstrip(" ,;:.-")
