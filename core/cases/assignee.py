"""An assignee is one active person's username.

Every writer that sets a case's or a case task's assignee resolves what it
was given here. Username or email, ignoring case, and
stored as that account's username, so "Assigned to me" (an exact match on the
username) finds it.

A stored owner is judged exactly: current only when it is the username of one
active, non-service person whose account is not deleted. Open work may be saved
only with a current owner or none (#4263).
"""

from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any, Iterable, Literal, Optional

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from core.exceptions import SOCError
from core.storage.models import Case, Principal, TeamMembership, User

OwnerState = Literal["current", "not_current"]
CURRENT: OwnerState = "current"
NOT_CURRENT: OwnerState = "not_current"

# A task is open unless done; its status is free text, so open fails safe.
TASK_DONE = ("completed", "cancelled")  # status-gate: a case task's status


def task_is_open(status: Optional[str]) -> bool:
    return status not in TASK_DONE


class AssigneeRefused(SOCError):
    """One message for every refusal, so it says nothing about which accounts exist."""

    status_code = 400

    def __init__(self) -> None:
        super().__init__(
            "Assignee must be the username or email of an active person.",
            "ASSIGNEE_REFUSED",
        )


class OwnerNotReader(SOCError):
    """A save that newly gives a restricted case, or its task, to a non-reader."""

    status_code = 400

    def __init__(self, owner: str) -> None:
        super().__init__(
            f"{owner} can't read this restricted case: set Unassigned or add "
            "them as a reader first.",
            "OWNER_NOT_READER",
        )


class OwnerNotCurrent(SOCError):
    """An open save whose resulting owner is not current. One message for every caller."""

    status_code = 400

    def __init__(self, owner: str) -> None:
        super().__init__(
            f"The owner {owner!r} is not a current account: set a current person "
            "or Unassigned in the same update (changing a case owner needs "
            "cases.assign).",
            "OWNER_NOT_CURRENT",
        )


def owner_states(
    session: Optional[Session], owners: Iterable[Optional[str]]
) -> dict[str, OwnerState]:
    """Each non-blank stored owner in ``owners`` to its state, in one query.

    Look a row up with ``.get(owner or "")``: a blank owner (Unassigned) has no
    state. With no session (demo mode, no database) nothing is current.
    """
    names = {o for o in owners if o and o.strip()}
    current: set[str] = set()
    if names and session is not None:
        current = set(
            session.scalars(
                select(User.username)
                .join(Principal, Principal.principal_id == User.principal_id)
                .where(
                    User.username.in_(names),
                    User.is_active.is_(True),
                    User.service_account.is_not(True),
                    Principal.deleted_at.is_(None),
                )
            )
        )
    return {name: CURRENT if name in current else NOT_CURRENT for name in names}


def _team_id(row: dict) -> Optional[str]:
    team = row.get("team")
    if isinstance(team, dict) and isinstance(team.get("id"), str):
        return team["id"]
    team_id = row.get("team_id")
    return team_id if isinstance(team_id, str) else None


def _case_row(row: dict) -> bool:
    """Task rows carry ``task_id``. ``owner_on_team`` is a case fact."""
    return "task_id" not in row


def owners_on_team(
    session: Optional[Session], rows: list[dict], *, key: str = "assignee"
) -> set[tuple[str, str]]:
    """``(username, team_id)`` pairs that are a membership, from one query."""
    names = {
        owner
        for row in rows
        if _case_row(row) and (owner := (row.get(key) or "").strip())
    }
    if not names or session is None:
        return set()
    found = session.execute(
        select(User.username, TeamMembership.team_id)
        .join(TeamMembership, TeamMembership.principal_id == User.principal_id)
        .where(User.username.in_(names))
    ).all()
    return {(username, team_id) for username, team_id in found}


def _readers_of(case: Any) -> Any:
    """A ``Case`` row as is; a dumped case or queue row as the fields the rule reads."""
    if not isinstance(case, dict):
        return case
    return SimpleNamespace(
        reader_principal_ids=case.get("readers") or case.get("reader_principal_ids"),
        reader_team_ids=case.get("reader_teams") or case.get("reader_team_ids"),
    )


def principal_reads_case(
    case: Any, principal_id: Optional[str], session: Optional[Session] = None
) -> bool:
    """The one read rule (#4354), asked for ``principal_id`` rather than the caller.
    A case naming teams looks up the principal's on ``session`` when given."""
    from core.auth.permissions import CaseReader, case_reader_for, may_read_case

    row = _readers_of(case)
    if session is not None and getattr(row, "reader_team_ids", None):
        return may_read_case(row, case_reader_for(principal_id, session))
    return may_read_case(row, CaseReader(principal_id))


def owner_reads_case(session: Session, case: Any, username: Optional[str]) -> bool:
    """Whether the person stored as ``username`` may read ``case``. A username
    that does not resolve exactly to a live principal reads no restricted case."""
    from core.auth.permissions import case_restricted
    from core.cases.agent_closure import principal_for_username

    row = _readers_of(case)
    if not case_restricted(row):
        return True
    return principal_reads_case(
        row, principal_for_username(session, username or ""), session
    )


def require_owner_reads(session: Session, case: Any, username: Optional[str]) -> None:
    """Refuse newly giving a restricted case to someone who can't read it.

    Only for a newly set owner or assignee: an echo of a stranded one still saves,
    and Unassigned (None) always goes through.
    """
    name = (username or "").strip()
    if name and not owner_reads_case(session, case, name):
        raise OwnerNotReader(name)


def _owners_cannot_read(session: Optional[Session], rows: list[dict], key: str) -> set:
    """Owners of the restricted case rows in ``rows`` who aren't readers, in one query."""
    from core.auth.permissions import case_restricted

    names = {
        owner
        for row in rows
        if _case_row(row)
        and case_restricted(_readers_of(row))
        and (owner := (row.get(key) or "").strip())
    }
    if not names:
        return set()
    ids: dict = {}
    if session is not None:
        ids = dict(
            session.execute(
                select(User.username, User.principal_id)
                .join(Principal, Principal.principal_id == User.principal_id)
                .where(User.username.in_(names), Principal.deleted_at.is_(None))
            ).all()
        )
    return {
        (row.get("case_id"), owner)
        for row in rows
        if (owner := (row.get(key) or "").strip()) in names
        and not principal_reads_case(row, ids.get(owner), session)
    }


def with_owner_state(
    session: Optional[Session], rows: list[dict], *, key: str = "assignee"
) -> list[dict]:
    """Set ``owner_state`` on each row, and ``owner_on_team`` on case rows.

    ``owner_on_team`` is true or false when the case has an owner, and absent
    when it is unassigned. ``owner_cannot_read`` is the same on a restricted
    case: "owner can't see this case", worked out here at read and never stored
    (#4357). Task rows are left alone. One membership query.
    """
    from core.auth.permissions import case_restricted

    states = owner_states(session, (row.get(key) for row in rows))
    on_team = owners_on_team(session, rows, key=key)
    stranded = _owners_cannot_read(session, rows, key)
    for row in rows:
        row["owner_state"] = states.get(row.get(key) or "")
        if not _case_row(row):
            continue
        owner = (row.get(key) or "").strip()
        if not owner:
            row.pop("owner_on_team", None)
            row.pop("owner_cannot_read", None)
            continue
        row["owner_on_team"] = (owner, _team_id(row)) in on_team
        if case_restricted(_readers_of(row)):
            row["owner_cannot_read"] = (row.get("case_id"), owner) in stranded
        else:
            row.pop("owner_cannot_read", None)
    return rows


HANDOFF_PENDING, HANDOFF_OVERDUE = "pending", "overdue"


def live_handoff(
    handoff: Any, assignee: Optional[str], status: Optional[str]
) -> Optional[dict]:
    """The stored handoff while it still describes the case, else None (#6750).

    It counts only while its recipient is the owner and the case is not closed,
    so a later reassign, move, claim, agent or MCP write, or any close leaves a
    stale value dead without that writer clearing it.
    """
    # case_status.CLOSED; importing it here pulls core.federation into ingestion.
    if not isinstance(handoff, dict) or status == "closed":
        return None
    recipient = handoff.get("recipient")
    if not recipient or recipient != (assignee or "").strip():
        return None
    return handoff


def _when(value: Any) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None


def handoff_due(handoff: dict, minutes: int) -> Optional[datetime]:
    """When the handoff falls overdue, naive UTC: handed over plus the current
    unclaimed alarm timer (#7018), so a changed timer moves handovers already
    waiting. None when the timer is 0 (off)."""
    handed = _when(handoff.get("handed_at"))
    if handed is None or minutes <= 0:
        return None
    return handed + timedelta(minutes=minutes)


def handoff_view(
    handoff: Optional[dict], now: datetime, minutes: int
) -> Optional[dict]:
    """The read field for a live handoff: pending until its due time, then overdue."""
    if handoff is None:
        return None
    due = handoff_due(handoff, minutes)
    return {
        "recipient": handoff.get("recipient"),
        "hander": handoff.get("hander"),
        "handed_at": _when(handoff.get("handed_at")),
        "due_at": due,
        "state": HANDOFF_OVERDUE if due is not None and now >= due else HANDOFF_PENDING,
        "outcome": handoff.get("outcome"),
    }


def with_handoff(
    session: Optional[Session], rows: list[dict], now: datetime
) -> list[dict]:
    """Set ``handoff`` on each case row: the live one, or None. One query."""

    ids = [row["case_id"] for row in rows if row.get("case_id")]
    stored: dict = {}
    if ids and session is not None:
        stored = {
            case_id: live_handoff(handoff, assignee, status)
            for case_id, handoff, assignee, status in session.execute(
                select(Case.case_id, Case.handoff, Case.assignee, Case.status).where(
                    Case.case_id.in_(ids), Case.handoff.is_not(None)
                )
            )
        }
    minutes = 0
    if any(stored.values()):
        from core.orchestrator_settings import unclaimed_alarm_minutes

        minutes = unclaimed_alarm_minutes(session)
    for row in rows:
        row["handoff"] = handoff_view(stored.get(row.get("case_id")), now, minutes)
    return rows


def require_current_owner(
    session: Session, owner: Optional[str], *, is_open: bool
) -> None:
    """Refuse a save that leaves work open with a stale owner.

    Judges the resulting owner and status, whether or not the save sent an owner.
    """
    if is_open and owner_states(session, [owner]).get(owner or "") == NOT_CURRENT:
        raise OwnerNotCurrent(owner or "")


def resolve_assignee(
    session: Session, raw: Optional[str], *, current: Optional[str] = None
) -> Optional[str]:
    """The username ``raw`` names, or None for blank (unassign).

    ``current`` is the stored value: re-sending it unchanged keeps it, so an
    edit form that echoes an old assignee back still saves its other fields.
    Raises ``AssigneeRefused`` for no match, more than one match, an inactive
    account, or a service account.
    """
    text = (raw or "").strip()
    if not text:
        return None
    if current is not None and text == current.strip():
        return current
    folded = text.lower()
    # Both columns are unique only case-sensitively, and one person's username
    # can be another's email, so more than one row is a refusal.
    users = session.scalars(
        select(User)
        .where(
            or_(func.lower(User.username) == folded, func.lower(User.email) == folded)
        )
        .limit(2)
    ).all()
    if len(users) != 1:
        raise AssigneeRefused()
    user = users[0]
    if not user.is_active or user.service_account is True:
        raise AssigneeRefused()
    return user.username
