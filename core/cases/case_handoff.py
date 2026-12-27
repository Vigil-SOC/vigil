"""Move a case between teams, claim one that nobody current holds, and
acknowledge one a person handed you (#6750).

Hand back is a ``PATCH`` with an empty assignee. A ``PATCH``, an agent or MCP
``update_case``, or ``create_case`` that sets an owner also refuses a person
who is not a current member of the case's team.
"""

from __future__ import annotations

import logging
from typing import Optional
from urllib.parse import quote

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.audit import trail
from core.auth.deactivation import when_committed
from core.auth.permissions import (
    case_restricted,
    deny_unless,
    missing_permission,
    permission_refusal,
)
from core.cases import case_alarm, case_trail
from core.cases.agent_closure import (
    _is_chat,
    actor_identity,
    close_channel,
    current_credential_id,
    run_agent,
)
from core.cases.assignee import (
    CURRENT,
    handoff_due,
    live_handoff,
    owner_reads_case,
    owner_states,
    principal_reads_case,
    require_owner_reads,
    resolve_assignee,
)
from core.cases.case_sla_service import CaseSLAService
from core.cases.case_status import CLOSED
from core.exceptions import NotFoundError, SOCError, TeamRefused
from core.integrations.mcp.surface import current_caller
from core.orchestrator_settings import unclaimed_alarm_minutes
from core.platform.notices import notify, send_notices
from core.storage.models import Case, Principal, Team, TeamMembership, User
from core.storage.service import EDIT, OPEN, case_for_write
from core.teams import clean_name, default_team
from core.time import utcnow

logger = logging.getLogger(__name__)

ESCALATE_REPLACED = (
    "Escalation has been replaced by the beta move, "
    "POST /api/v1/cases/{case_id}/move, and the move_case tool."
)

# How long a new owner has to acknowledge a handoff is the orchestrator setting
# ``unclaimed_alarm_minutes`` (#7018), read at each use.
OUTCOME_NOTIFIED, OUTCOME_NO_RECIPIENT = "notified", "no_recipient"
# A handoff's chat message: owed when it starts, posting once a tick took it,
# then what the send did (services.daemon.orchestrator.send_chat).
CHAT_OWED, CHAT_POSTING = "owed", "posting"


class MoveRefused(SOCError):
    """A move, a claim or an acknowledge the caller can correct."""

    def __init__(
        self, message: str, status_code: int = 409, code: str = "MOVE_REFUSED"
    ):
        super().__init__(message, code)
        self.status_code = status_code


class OwnerOffTeam(SOCError):
    """The person named as owner is not on the team the case is going to."""

    status_code = 400

    def __init__(self, case_id: str, team_name: str) -> None:
        super().__init__(
            f"That person is not on {team_name}. Move the case with the beta "
            f"operation POST /api/v1/cases/{case_id}/move, or the move_case tool, "
            "which can carry the owner.",
            "OWNER_OFF_TEAM",
        )


class OwnerCannotWrite(SOCError):
    """A person was given a case they cannot edit."""

    status_code = 400

    def __init__(self, username: str) -> None:
        super().__init__(
            f"The owner {username} needs cases.write.",
            "OWNER_CANNOT_WRITE",
        )


def _blank(value: Optional[str]) -> Optional[str]:
    text = (value or "").strip()
    return text or None


def assignee_needs_assign(
    stored: Optional[str], new: Optional[str], caller: str
) -> bool:
    """Whether this owner change needs ``cases.assign``.

    An echo needs nothing extra. Clearing your own needs only ``cases.write``.
    Setting or clearing someone else needs ``cases.assign``.
    """
    before, after = _blank(stored), _blank(new)
    if after == before:
        return False
    return not (after is None and before == _blank(caller))


def newly_set_owner(stored: Optional[str], new: Optional[str]) -> Optional[str]:
    """The username a save newly gives the case, or None for an echo or a clear."""
    before, after = _blank(stored), _blank(new)
    if after and after != before:
        return after
    return None


def _tool_caller() -> Optional[str]:
    """The person a tool call acts for, or None when none does.

    A workflow run a person started is bound as that person, so the signed claims
    decide: only console chat's are a person's own act. Outside a run, /mcp's bound
    caller is.
    """
    from core.auth.tool_principal import current_claims

    claims = current_claims()
    if claims is not None:
        return claims.username if _is_chat(claims) else None
    return current_caller()


def record_response(
    session: Session,
    case_id: str,
    owner: Optional[str],
    *,
    caller: Optional[str] = None,
) -> bool:
    """Record the case's first response when ``owner``, newly set, is the person acting.

    ``caller`` is the signed-in person of an HTTP route; a tool call leaves it None
    and the call decides. Someone assigning another person, a service account, a
    workflow run and an echo of the owner already there are no response.
    """
    who = _blank(caller if caller is not None else _tool_caller())
    if not owner or owner != who:
        return False
    if owner_states(session, [owner]).get(owner) != CURRENT:
        return (
            False  # only a current person: not a service account or a deactivated one
        )
    return CaseSLAService().mark_response_complete(case_id, session)


def record_conclusion_response(run_id: str) -> bool:
    """Record the case's first response when this run's conclusion is one Vigil accepts.

    An investigate run of a case that ended ``completed`` and whose conclusion stands
    (upheld, or none to review): a held conclusion, a live or unreadable run, a hunt or
    any other kind records nothing. A held close stands too, it is no mark on the
    conclusion. The first response wins, so a second call is a quiet False.
    """
    from core.cases.case_access import run_case_id
    from core.response.approval_service import review_of_run
    from core.storage.connection import get_db_manager
    from core.workflows.workflow_run_service import WorkflowRunService

    row = WorkflowRunService().get_run(run_id)
    if row is None or (row.get("outcome") or row.get("status")) != "completed":
        return False
    if (row.get("trigger_context") or {}).get("run_kind") != "investigate":
        return False
    if review_of_run(row) not in ("upheld", "none"):
        return False
    with get_db_manager().session_scope() as session:
        case_id = run_case_id(session, run_id)
    return bool(case_id) and CaseSLAService().mark_response_complete(case_id)


def require_owner_can_write(session: Session, username: str) -> None:
    """The person being given the case holds ``cases.write`` right now."""
    user = session.scalar(select(User).where(User.username == username))
    if user is None or missing_permission(user.user_id, "cases.write", session):
        raise OwnerCannotWrite(username)


def owner_on_team(session: Session, username: str, team_id: str) -> bool:
    """Whether ``username`` is a current member of ``team_id``, without refusing."""
    return _current_member(session, username, team_id)


def require_owner_on_team(
    session: Session, username: str, team_id: str, case_id: str
) -> None:
    """The person being given the case is a current member of ``team_id``."""
    if _current_member(session, username, team_id):
        return
    team = session.get(Team, team_id)
    raise OwnerOffTeam(case_id, team.name if team is not None else team_id)


def case_team_id(case: dict) -> Optional[str]:
    """The owning team id on a dumped case, from ``team.id`` or ``team_id``."""
    team = case.get("team")
    if isinstance(team, dict) and isinstance(team.get("id"), str) and team["id"]:
        return team["id"]
    raw = case.get("team_id")
    return raw if isinstance(raw, str) and raw else None


def require_case_owner_on_team(
    session: Session, case: dict, username: str, case_id: str
) -> None:
    """A newly set owner is a current member of the case's team.

    The team is the one on the case. A row with no team id is read from the
    locked case, which always has one after the teams upgrade.
    """
    team_id = case_team_id(case)
    if team_id is None:
        row = session.get(Case, case_id)
        team_id = row.team_id if row is not None else None
    if team_id is None:
        return
    require_owner_on_team(session, username, team_id, case_id)


def _member(session: Session, username: Optional[str], team_id: str) -> bool:
    if not username:
        return False
    principal_id = session.scalar(
        select(User.principal_id).where(User.username == username)
    )
    if principal_id is None:
        return False
    return session.get(TeamMembership, (team_id, principal_id)) is not None


def _current_member(session: Session, username: Optional[str], team_id: str) -> bool:
    name = _blank(username)
    if name is None or owner_states(session, [name]).get(name) != CURRENT:
        return False
    return _member(session, name, team_id)


def _team_has_reader(session: Session, case: Case, team_id: str) -> bool:
    """A restricted case may go only to a team with an active member who reads it."""
    if not case_restricted(case):
        return True
    members = session.scalars(
        select(TeamMembership.principal_id)
        .join(Principal, Principal.principal_id == TeamMembership.principal_id)
        .join(User, User.principal_id == TeamMembership.principal_id)
        .where(
            TeamMembership.team_id == team_id,
            Principal.deleted_at.is_(None),
            User.is_active.is_(True),
        )
    )
    return any(principal_reads_case(case, member, session) for member in members)


def may_take_from(
    session: Session,
    username: Optional[str],
    team_id: str,
    *,
    user_id: Optional[str],
    http: bool = True,
) -> bool:
    """Moving a case off ``team_id``, or merging it across teams: a member of
    the team, or ``cases.move``. The move and merge routes and the case read ask this.
    """
    if _member(session, username, team_id):
        return True
    if http:
        return missing_permission(user_id or "", "cases.move", session) is None
    return permission_refusal("cases.move") is None


def may_move(session: Session, case: Case, username: str, user_id: str) -> bool:
    """The case read's answer to Move: as ``move_case`` checks before its destination."""
    return case.status != CLOSED and may_take_from(
        session, username, case.team_id, user_id=user_id
    )


def _may(
    session: Session, permission: str, *, user_id: Optional[str], http: bool
) -> None:
    """``deny_unless`` on a cookie or bearer call. A bound run uses the ceiling."""
    if http:
        deny_unless(user_id or "", permission, session)
        return
    refusal = permission_refusal(permission)
    if refusal is not None:
        raise MoveRefused(refusal["error"], 403, "PERMISSION_DENIED")


def _lock_team(session: Session, team_id: str) -> Team:
    # populate_existing: a team already loaded in this session (the case's
    # selectin) would otherwise keep a stale archived_at after the lock.
    team = session.get(Team, team_id, with_for_update=True, populate_existing=True)
    if team is None:
        raise TeamRefused("Team not found.", 404)
    return team


def _team_named(session: Session, raw: str) -> Team:
    name = clean_name(raw)
    team_id = session.scalar(
        select(Team.team_id).where(func.lower(Team.name) == name.casefold())
    )
    if team_id is None:
        raise TeamRefused("Team not found.", 404)
    team = _lock_team(session, team_id)
    if team.name.casefold() != name.casefold():
        raise TeamRefused("Team not found.", 404)
    return team


def _refuse_archived(team: Team) -> None:
    if team.archived_at is not None:
        raise TeamRefused(f"{team.name} is archived.", 409)


def _reason(reason: Optional[str]) -> Optional[str]:
    text = (reason or "").strip()
    if run_agent()[1]:
        return text or None
    if not text:
        raise MoveRefused("A move needs a reason.", 400, "MOVE_NEEDS_REASON")
    return text


def _append(
    session: Session,
    action: str,
    case_id: str,
    *,
    operator_text: Optional[str] = None,
    personal: Optional[dict] = None,
    previous: Optional[str] = None,
    new: Optional[str] = None,
    owner_changed: bool = False,
    **fields: object,
) -> None:
    run_id = run_agent()[1]
    credential_id = current_credential_id()
    if run_id:
        fields["run_id"] = run_id
    if credential_id:
        fields["credential_id"] = credential_id

    def holders() -> dict:
        return case_trail.holders(session, previous, new)

    case_trail.append_case(
        session,
        action,
        case_id,
        operator_text=operator_text,
        personal=personal,
        holders=holders if owner_changed else None,
        **fields,
    )


def _audit_escalation(
    session: Session, case_id: str, previous: Optional[str], new: Optional[str]
) -> None:
    """One ``case.escalation`` entry when a hidden-identity person hands the case
    to another person or hands their own ownership back (#7125). Principal ids
    only: no name, no text. A claim for yourself is not one."""
    from core.auth.hidden_author import author_hidden

    caller = _blank(actor_identity(session)[1])
    given = newly_set_owner(previous, new)
    handed_over = given is not None and given != caller
    handed_back = (
        caller is not None and _blank(new) is None and _blank(previous) == caller
    )
    if not (handed_over or handed_back) or not author_hidden(session):
        return
    _append(
        session,
        case_trail.ESCALATION,
        case_id,
        previous=_blank(previous),
        new=_blank(new),
        owner_changed=True,
    )


def note_owner(
    session: Session,
    *,
    case_id: str,
    previous: Optional[str],
    new: Optional[str],
    audit: bool = True,
) -> None:
    """After commit, tell a person whoever handed them this case (#7018).

    Any caller: the console, an API token, an MCP client or an agent; the hander
    is what ``actor_identity`` names. A failure is logged and the save stays
    committed. Skips a claim, a clear, an echo and an owner with no user row.

    A hidden-identity person's handover to someone else, or hand back of their own
    ownership, also appends one ``case.escalation`` entry here, in the owner
    change's transaction (#7125); ``audit=False`` for a write that is no handover
    (a merge carrying an owner over).
    """
    if audit:
        _audit_escalation(session, case_id, previous, new)
    owner = newly_set_owner(previous, new)
    if owner is None:
        return
    caller = actor_identity(session)[1]
    if owner == _blank(caller):
        return
    user = session.scalar(select(User).where(User.username == owner))
    if user is None:
        return
    _start_handoff(session, case_id, recipient=owner, hander=caller)
    _notice_after_commit(
        session, user.principal_id, case_id, f"{caller} handed you this case."
    )


def _link(case_id: str) -> str:
    return f"/cases?case={quote(case_id, safe='')}"


def _notice_after_commit(
    session: Session, principal_id: str, case_id: str, message: str
) -> None:
    """One bell notice about the case once the save commits; never its title."""

    def send() -> None:
        notify(
            principal_id,
            "case_handoff",
            f"Case {case_id}",
            message,
            link=_link(case_id),
            about_case=case_id,
        )

    when_committed(session, send)


def _start_handoff(
    session: Session, case_id: str, *, recipient: str, hander: str
) -> None:
    """Record, in the owner change's transaction, that ``recipient`` owes an acknowledgment."""
    session.flush()  # a case created on this session is found only once flushed
    case = session.get(Case, case_id)
    if case is None or case.status == CLOSED:
        return
    # Due at handed_at plus the current timer, so no due time is stored. The
    # chat message is owed here and posted by the daemon's handoff tick, where
    # the chat switches and MCP client live.
    case.handoff = {
        "recipient": recipient,
        "hander": hander,
        "handed_at": utcnow().isoformat(),
        "outcome": None,
        "chat": CHAT_OWED,
    }
    session.flush()


def handoff_handed_back(
    session: Session, case_id: str, new_owner: Optional[str], caller: str
) -> Optional[dict]:
    """Before a save: the live handoff its recipient is clearing themselves off."""
    if new_owner is not None:
        return None
    case = session.get(Case, case_id)
    live = live_handoff(case.handoff, case.assignee, case.status) if case else None
    return live if live and live.get("recipient") == _blank(caller) else None


def note_hand_back(session: Session, case_id: str, handoff: Optional[dict]) -> None:
    """After commit, tell the hander their recipient handed the case back."""
    if handoff is None:
        return
    principal_id = session.scalar(
        select(User.principal_id).where(User.username == handoff.get("hander"))
    )
    if principal_id is None:
        return
    _notice_after_commit(
        session, principal_id, case_id, f"{handoff['recipient']} handed back this case."
    )


def _taken(session: Session, case_id: str, write: str = EDIT) -> Case:
    """The case through the gate, sealed when closed (#6967); a restricted case
    the caller can't read is not there (#4354). Its findings load on use."""
    case = case_for_write(session, case_id, write=write)
    if not isinstance(case, Case):
        raise NotFoundError(f"Case {case_id} not found")
    session.expire(case, ["findings"])
    return case


def move_case(
    session: Session,
    case_id: str,
    *,
    source_team_id: str,
    destination_team_id: Optional[str] = None,
    destination_name: Optional[str] = None,
    reason: Optional[str] = None,
    owner: Optional[str] = None,
    username: str,
    user_id: Optional[str],
    http: bool,
):
    """Lock the case, move it, and record one ``case.move`` entry.

    The owner is kept only when they are a current member of the destination.
    Naming someone else needs ``cases.assign``, and that person is on the
    destination and holds ``cases.write``. A closed case is refused.
    """
    case = _taken(session, case_id)
    if case.team_id != source_team_id:
        current = case.team.name if case.team is not None else case.team_id
        raise MoveRefused(f"This case moved to {current}.", 409, "CASE_MOVED")
    if case.status == CLOSED:
        raise MoveRefused("A closed case cannot be moved.", 409, "CASE_CLOSED")
    if not may_take_from(session, username, case.team_id, user_id=user_id, http=http):
        _may(session, "cases.move", user_id=user_id, http=http)

    if destination_team_id:
        destination = _lock_team(session, destination_team_id)
    elif destination_name:
        destination = _team_named(session, destination_name)
    else:
        raise TeamRefused("Team not found.", 404)
    _refuse_archived(destination)
    if not _team_has_reader(session, case, destination.team_id):
        raise MoveRefused(
            f"No one on {destination.name} can read this restricted case: add a "
            "member of that team as a reader first.",
            409,
            "TEAM_NOT_READER",
        )

    stated = _reason(reason)
    stored = _blank(case.assignee)
    if owner is not None and owner.strip():
        named = _blank(resolve_assignee(session, owner, current=case.assignee))
        if not _current_member(session, named, destination.team_id):
            raise OwnerOffTeam(case_id, destination.name)
        if newly_set_owner(stored, named):
            # Naming yourself needs no cases.assign, unless it would displace an
            # owner who stays on the destination (that clears their ownership).
            if named != username or _current_member(
                session, stored, destination.team_id
            ):
                _may(session, "cases.assign", user_id=user_id, http=http)
            require_owner_can_write(session, named or "")
            require_owner_reads(session, case, named)
        new_owner = named
    elif _current_member(session, stored, destination.team_id):
        new_owner = stored
    else:
        new_owner = None

    previous = stored
    source = case.team
    case.team_id = destination.team_id
    case.assignee = new_owner
    case.team = destination
    case.updated_at = utcnow()
    session.flush()

    changed = previous != new_owner
    texts: list[str] = []
    if stated:
        texts.append(stated)
    if changed:
        texts.extend(case_trail.holder_text(previous, new_owner))
    _append(
        session,
        case_trail.MOVE,
        case_id,
        operator_text="\n".join(texts) or None,
        previous=previous,
        new=new_owner,
        owner_changed=changed,
        from_team=source.team_id if source is not None else source_team_id,
        to_team=destination.team_id,
        from_team_name=source.name if source is not None else None,
        to_team_name=destination.name,
    )
    note_owner(session, case_id=case_id, previous=previous, new=new_owner)
    record_response(
        session,
        case_id,
        newly_set_owner(previous, new_owner),
        caller=username if http else None,
    )
    case_alarm.on_move(session, case, previous, new_owner)
    logger.info("Moved case %s to team %s", case_id, destination.team_id)
    return case


def _off_team(session: Session, case_id: str, team_name: str, user: User):
    """A claim by someone not on the case's team, naming what they may do instead."""
    can = [
        text
        for permission, text in (
            ("cases.move", "move the case to your team and claim it"),
            ("cases.assign", f"assign someone on {team_name}"),
        )
        if missing_permission(user.user_id, permission, session) is None
    ]
    instead = (
        f"You can {' or '.join(can)}."
        if can
        else f"Ask someone on {team_name}, or someone who can move or assign cases."
    )
    return MoveRefused(
        f"You're not on {team_name}, so you can't claim case {case_id}. {instead}",
        400,
        "OWNER_OFF_TEAM",
    )


def _require_person(session: Session, user: User) -> None:
    if (
        user.service_account
        or owner_states(session, [user.username]).get(user.username) != CURRENT
    ):
        raise MoveRefused("Assign to me is for a current person.", 400, "NOT_A_PERSON")


def claim_check(session: Session, case: Case, user: User) -> Optional[str]:
    """Raise why ``user`` may not take ``case`` with Assign to me; else the
    current owner it displaces, if any. ``claim_case`` and the case read
    (``can_claim``) both ask this."""
    _require_person(session, user)
    team_name = case.team.name if case.team is not None else case.team_id
    if not _member(session, user.username, case.team_id):
        raise _off_team(session, case.case_id, team_name, user)
    stored = _blank(case.assignee)
    displaced = None
    if stored and owner_states(session, [stored]).get(stored) == CURRENT:
        if stored == user.username or not case_alarm.owed_by(session, case, stored):
            raise MoveRefused(f"Already claimed by {stored}.", 409, "ALREADY_CLAIMED")
        deny_unless(user.user_id, "cases.assign", session)
        displaced = stored
    require_owner_can_write(session, user.username)
    require_owner_reads(session, case, user.username)
    return displaced


def may_claim(session: Session, case: Case, user: User) -> bool:
    """The case read's answer to Assign to me: ``claim_check`` passes. A closed
    case still answers yes: its seal refusal offers "Reopen and save" (#6968)."""
    try:
        claim_check(session, case, user)
    except (SOCError, HTTPException):
        return False
    return True


def claim_case(session: Session, case_id: str, user: User):
    """Assign to me: a current member takes an unowned or stale case, or, with
    cases.assign, one whose owner has not acknowledged its confirmed attack."""
    _require_person(session, user)
    case = _taken(session, case_id)  # an owner change: sealed when closed
    displaced = claim_check(session, case, user)
    stored = _blank(case.assignee)
    case.assignee = user.username
    case.updated_at = utcnow()
    session.flush()
    _append(
        session,
        case_trail.CLAIM,
        case_id,
        operator_text="\n".join(case_trail.holder_text(stored, None)) or None,
        previous=stored,
        new=user.username,
        owner_changed=True,
    )
    record_response(session, case_id, user.username, caller=user.username)
    case_alarm.on_claim(session, case, user.username, displaced)
    if displaced:
        principal_id = session.scalar(
            select(User.principal_id).where(User.username == displaced)
        )
        if principal_id is not None:
            _notice_after_commit(
                session,
                principal_id,
                case_id,
                f"{user.username} claimed this case: its confirmed attack was "
                "waiting on your acknowledgment.",
            )
    logger.info("Claimed case %s", case_id)
    return case


def acknowledge_case(session: Session, case_id: str, username: str) -> Case:
    """The owner acknowledges whatever they owe on this case: the handoff that
    gave it to them, a confirmed attack, or new evidence of one (#7019).

    Locks the row, clears the live handoff, ends the alarm waiting on them, and
    records one ``case.acknowledge``. Someone other than the owner is refused;
    nothing pending is a 409.
    """
    # Nothing waits on a closed case's owner, which the check below answers.
    case = _taken(session, case_id, OPEN)
    owner = _blank(case.assignee)
    if owner != username:
        held = f"{owner} holds this case" if owner else "Nobody holds this case"
        raise MoveRefused(
            f"{held}: only its owner can acknowledge it.", 403, "NOT_CASE_OWNER"
        )
    handoff = live_handoff(case.handoff, case.assignee, case.status)
    attack = case_alarm.owed_by(session, case, username)
    if handoff is None and not attack:
        raise MoveRefused(
            "Nothing is waiting for your acknowledgment on this case.",
            409,
            "NOTHING_TO_ACKNOWLEDGE",
        )
    due = handoff_due(handoff, unclaimed_alarm_minutes(session)) if handoff else None
    case.handoff = None
    session.flush()
    record_response(session, case_id, owner, caller=username)
    _append(
        session,
        case_trail.ACKNOWLEDGE,
        case_id,
        operator_text=(
            f"handed over by {handoff.get('hander')}" if handoff else "confirmed attack"
        ),
        overdue=due is not None and utcnow() >= due,
    )
    if attack:
        case_alarm.on_acknowledge(session, case, username)
    logger.info("Acknowledged case %s", case_id)
    return case


def overdue_handoffs(session: Session) -> list[str]:
    """Open cases whose live handoff is past due and nobody yet told."""
    minutes = unclaimed_alarm_minutes(session)
    if minutes <= 0:
        return []  # the reminder is off
    rows = session.execute(
        select(Case.case_id, Case.handoff, Case.assignee, Case.status).where(
            Case.handoff.is_not(None), Case.status != CLOSED
        )
    )
    return [case_id for case_id, *rest in rows if _due_untold(*rest, minutes)]


def _due_untold(handoff, assignee, status, minutes: int) -> bool:
    live = live_handoff(handoff, assignee, status)
    if live is None or live.get("outcome"):
        return False
    due = handoff_due(live, minutes)
    return due is not None and utcnow() >= due


def team_claimants(
    session: Session, case: Case, exclude: Optional[str] = None
) -> list[User]:
    """The case team's people who could claim it, as ``claim_case`` judges them:
    current, a member of the team, holding ``cases.write``, and reading the case."""
    names = session.scalars(
        select(User.username)
        .join(TeamMembership, TeamMembership.principal_id == User.principal_id)
        .where(TeamMembership.team_id == case.team_id)
    ).all()
    states = owner_states(session, names)
    out = []
    for name in names:
        if name == exclude or states.get(name) != CURRENT:
            continue
        user = session.scalar(select(User).where(User.username == name))
        if missing_permission(user.user_id, "cases.write", session):
            continue
        if owner_reads_case(session, case, name):
            out.append(user)
    return out


def escalate_overdue_handoff(
    session: Session, case_id: str
) -> tuple[Optional[str], list[int]]:
    """Claim one overdue handoff and tell its hander, in this transaction.

    A hander who is not a current person (an agent, a token's service account,
    someone who left) is replaced by the team's people who could claim it. The
    outcome and the notice rows commit together, so a second tick or a
    restarted daemon finds it told. Returns the outcome written (None when
    another tick holds or settled it) and the notice ids to mail after commit.
    """
    case = session.get(
        Case, case_id, with_for_update={"skip_locked": True}, populate_existing=True
    )
    minutes = unclaimed_alarm_minutes(session)
    if case is None or not _due_untold(
        case.handoff, case.assignee, case.status, minutes
    ):
        return None, []
    handoff = dict(case.handoff)
    hander, recipient = handoff.get("hander"), handoff["recipient"]
    user = session.scalar(select(User).where(User.username == hander))
    if user is not None and owner_states(session, [hander]).get(hander) == CURRENT:
        told = [user]
        message = (
            f"{recipient} has not acknowledged this case within "
            f"{minutes} minutes of your handing it over."
        )
    else:
        told = team_claimants(session, case, exclude=recipient)
        message = (
            f"{recipient} has not acknowledged this case within "
            f"{minutes} minutes of {hander} handing it over."
        )
    notice_ids = [
        notice_id
        for person in told
        if (
            notice_id := notify(
                person.principal_id,
                "case_handoff",
                f"Case {case_id}",
                message,
                link=_link(case_id),
                session=session,
                about_case=case_id,
            )
        )
        is not None
    ]
    outcome = OUTCOME_NOTIFIED if notice_ids else OUTCOME_NO_RECIPIENT
    case.handoff = {**handoff, "outcome": outcome}
    session.flush()
    if trail.in_use(session):
        trail.append(
            session,
            {
                trail.ACTION: case_trail.HANDOFF_OVERDUE,
                trail.ACTOR: trail.SYSTEM,
                "case_id": case_id,
                "outcome": outcome,
            },
            operator_text=f"{hander} handed it to {recipient}",
        )
    return outcome, notice_ids


def escalate_overdue_handoffs() -> int:
    """One daemon tick: each overdue handoff in its own transaction. Returns how many."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        due = overdue_handoffs(session)
    told = 0
    for case_id in due:
        try:
            with unit_of_work() as session:
                outcome, notice_ids = escalate_overdue_handoff(session, case_id)
        except Exception:  # noqa: BLE001 - one case never stops the rest
            logger.exception("overdue handoff on case %s not recorded", case_id)
            continue
        told += outcome is not None
        if notice_ids:
            send_notices(notice_ids)
    return told


def claim_handoff_chats() -> list[tuple[str, str]]:
    """``(case_id, message)`` for each live handoff whose chat is owed, marked
    as posting in this transaction so no other tick posts it. Never the title."""
    from core.storage.unit_of_work import unit_of_work

    owed = []
    with unit_of_work() as session:
        rows = session.execute(
            select(Case.case_id).where(Case.handoff.is_not(None), Case.status != CLOSED)
        ).scalars()
        for case_id in list(rows):
            case = session.get(
                Case,
                case_id,
                with_for_update={"skip_locked": True},
                populate_existing=True,
            )
            live = (
                live_handoff(case.handoff, case.assignee, case.status) if case else None
            )
            if live is None or live.get("chat") != CHAT_OWED:
                continue
            case.handoff = {**live, "chat": CHAT_POSTING}
            owed.append(
                (
                    case_id,
                    f"{live['hander']} assigned this case to {live['recipient']}.",
                )
            )
    return owed


def record_handoff_chat(case_id: str, outcome: str) -> None:
    """Keep what the handoff's chat message did on the handoff, if still live."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        case = session.get(Case, case_id, with_for_update=True)
        live = live_handoff(case.handoff, case.assignee, case.status) if case else None
        if live is not None and live.get("chat") == CHAT_POSTING:
            case.handoff = {**live, "chat": outcome}


def record_reopen(
    session: Session,
    case_id: str,
    reason: Optional[str],
    *,
    kept: Optional[bool] = None,
    cleared: Optional[dict] = None,
    answers_containment: bool = False,
) -> None:
    """The reopen's one ``case.reopen`` entry, naming the reopener (#7003).

    The reason sits beside the hash; the payload says whether one was given,
    and the channel it came through. A case whose team is archived lands on the
    default team, owner kept, in this same entry (``team_archived``): the only
    team change nobody chose. ``kept`` is whether a person's conclusion that
    stood was kept through the reopen (#7004); None when none stood. ``cleared``
    is the text the reopen cleared, by field: the payload names the fields, the
    text sits beside the hash in ``personal``. ``answers_containment`` marks a
    reopen made to answer a containment item, which is not a disagreement with
    the close it reopens; set only when true.
    """
    from core.auth.hidden_author import hidden_flag

    reason = (reason or "").strip() or None
    moved: dict = {}
    # The reopen calling this holds the case already.
    case = case_for_write(session, case_id, wait=True, write=OPEN)
    if not isinstance(case, Case):
        return
    source = _lock_team(session, case.team_id) if case.team_id else None
    if source is not None and source.archived_at is not None:
        destination = _lock_team(session, default_team(session).team_id)
        if source.team_id != destination.team_id:
            case.team_id = destination.team_id
            case.team = destination
            case.updated_at = utcnow()
            session.flush()
            moved = {
                "from_team": source.team_id,
                "to_team": destination.team_id,
                "from_team_name": source.name,
                "to_team_name": destination.name,
                "team_archived": True,
            }
            logger.info("Reopened case %s onto %s", case_id, destination.team_id)
    _append(
        session,
        case_trail.REOPEN,
        case_id,
        operator_text=reason,
        personal={"replaced": cleared} if cleared else None,
        replaced_fields=list(cleared) if cleared else None,
        reason_given=reason is not None,
        channel=close_channel(),
        **hidden_flag(session),
        **({"conclusion_kept": kept} if kept is not None else {}),
        **({"answers_containment": True} if answers_containment else {}),
        **moved,
    )


def require_merge_source(session: Session, username: str, team_id: str) -> None:
    """A cross-team merge needs membership of the source team or ``cases.move``."""
    user = session.scalar(select(User).where(User.username == username))
    user_id = user.user_id if user is not None else ""
    if not may_take_from(session, username, team_id, user_id=user_id):
        deny_unless(user_id, "cases.move", session)
