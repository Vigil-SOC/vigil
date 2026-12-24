"""A confirmed attack's alarm on its case (#7019).

One JSONB on the case, ``cases.alarm``, written under the case's row lock in
the transaction that confirms, claims, acknowledges, reassigns or closes:

- ``opened_at``, ``runs`` (the runs it rests on), ``evidence`` (alerts and
  handoffs already told), ``conclusion``;
- ``holder``: who has the attack (claimed or acknowledged it), else None;
- ``owes``: the owner who must acknowledge it, else None;
- ``notices``: the bell notices sent since it last ended;
- ``ended``: ``{how, by, at}`` of the last ending. ``closed`` and ``cleared``
  are final: a later confirmation opens a fresh alarm.

The follow-up sibling adds its timer, follow-up and page beside these.

Only a current owner counts, judged at read (``alarm_state``): a holder who is
deactivated or leaves the team leaves the alarm unheld with no write.
"""

from __future__ import annotations

import logging
from typing import Callable, Iterable, Optional
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.audit import trail
from core.storage.models import Case, User, case_findings
from core.storage.service import case_for_write, case_held
from core.time import utcnow

logger = logging.getLogger(__name__)

ACTION = "case.alarm"
KIND = "case_alarm"
FINAL = ("closed", "cleared")
OWED, UNCLAIMED, HELD = "owed", "unclaimed", "held"
INVESTIGATED = "An investigation concluded malicious and the review upheld it"
HANDED_OFF = "A threat hunt handed an attack off to incident response"
_ENDED_LINE = {
    "claimed": "Ended: {by} claimed the case.",
    "acknowledged": "Ended: {by} acknowledged the attack.",
    "closed": "Ended: {by} closed the case.",
    "cleared": "Ended: a later investigation cleared the case.",
}


def _blank(value: Optional[str]) -> Optional[str]:
    text = (value or "").strip()
    return text or None


def live(alarm: object) -> Optional[dict]:
    """The stored alarm unless absent or final."""
    if not isinstance(alarm, dict):
        return None
    ended = alarm.get("ended") or {}
    return None if ended.get("how") in FINAL else alarm


def _current_member(session: Session, username: Optional[str], team_id) -> bool:
    """An active person on ``team_id`` (``case_handoff._current_member``, which
    this module may not import: it reaches federation through case_status)."""
    from core.cases.assignee import CURRENT, owner_states
    from core.storage.models import TeamMembership

    if not username or not team_id:
        return False
    if owner_states(session, [username]).get(username) != CURRENT:
        return False
    principal = session.scalar(
        select(User.principal_id).where(User.username == username)
    )
    return session.get(TeamMembership, (team_id, principal)) is not None


def alarm_state(
    session: Session, alarm: object, assignee: Optional[str], status, team_id
) -> Optional[str]:
    """``owed``, ``unclaimed``, ``held``, or None for no live alarm.

    Held only while its holder is the case's current owner on its team and
    owes nothing new; owed while that owner has yet to acknowledge it.
    """
    alarm = live(alarm)
    if alarm is None or status == "closed":
        return None
    owner = _blank(assignee)
    current = owner is not None and _current_member(session, owner, team_id)
    if current and alarm.get("owes") == owner:
        return OWED
    if current and alarm.get("holder") == owner:
        return HELD
    return UNCLAIMED


def listed(state: Optional[str]) -> bool:
    return state in (OWED, UNCLAIMED)


def _link(case_id: str) -> str:
    return f"/cases?case={quote(case_id, safe='')}"


def _append(session: Session, case_id: str, event: str, text=None, **fields) -> None:
    """One ``case.alarm`` entry with the system as actor. Names go beside the hash."""
    if not trail.in_use(session):
        return
    payload = {trail.ACTION: ACTION, trail.ACTOR: trail.SYSTEM, "case_id": case_id}
    payload.update(
        {"event": event, **{k: v for k, v in fields.items() if v is not None}}
    )
    trail.append(session, payload, operator_text=text)


def _recipients(
    session: Session, case: Case, owner: Optional[str]
) -> tuple[list[str], str]:
    """``(principal ids, who)``: the current owner; else the team's active members
    who could claim it; else every teams.manage holder who reads it."""
    from core.auth.permissions import holders, missing_permission
    from core.cases.assignee import CURRENT, owner_states, principal_reads_case
    from core.teams import members_of

    def reads(principal: Optional[str]) -> bool:
        return bool(principal) and principal_reads_case(case, principal, session)

    if owner and _current_member(session, owner, case.team_id):
        user = session.scalar(select(User).where(User.username == owner))
        if user is not None and reads(user.principal_id):
            return [user.principal_id], "owner"
    people = [u for u in members_of(session, case.team_id) if not u.service_account]
    states = owner_states(session, [u.username for u in people])
    team = [
        u.principal_id
        for u in people
        if states.get(u.username) == CURRENT
        and missing_permission(u.user_id, "cases.write", session) is None
        and reads(u.principal_id)
    ]
    if team:
        return team, "team"
    leads = [p for p in holders("teams.manage") if reads(p)]
    return (leads, "leads") if leads else ([], "nobody")


_NEED = {
    "owner": "You own this case: acknowledge the attack so others know you have it.",
    "team": "Nobody has it yet: claim the case.",
    "leads": "Nobody on its team can claim it: assign someone, or move it to a team.",
}


def _send(
    session: Session, case: Case, alarm: dict, owner: Optional[str], run_id, fresh
) -> list[int]:
    """Write one bell notice per recipient in this transaction. Never the title or
    alert text. Returns the ids to mail after commit."""
    from core.platform.notices import notify

    principals, who = _recipients(session, case, owner)
    if not principals:
        _append(session, case.case_id, "no_recipient")
        return []
    lead = "" if fresh else "New evidence. "
    message = (
        f"{lead}{alarm.get('conclusion') or INVESTIGATED}. "
        f"Severity: {(case.priority or 'unknown').lower()}. {_NEED[who]}"
    )
    sent: list[int] = []
    told: list[str] = []
    for principal in principals:
        try:
            with session.begin_nested():
                notice_id = notify(
                    principal,
                    KIND,
                    f"Confirmed attack on case {case.case_id}",
                    message,
                    link=_link(case.case_id),
                    priority="high",
                    # The case id lives in the metadata: a row with a case column
                    # is hidden from the bell.
                    metadata={"case_id": case.case_id, "run_id": run_id},
                    session=session,
                    about_case=case.case_id,
                )
        except Exception as exc:  # noqa: BLE001 - one failed send blocks nothing
            logger.exception("alarm notice on %s not written", case.case_id)
            _append(
                session,
                case.case_id,
                "send_failed",
                principal=principal,
                error=type(exc).__name__,
            )
            continue
        if notice_id is not None:
            sent.append(notice_id)
            told.append(principal)
    names = dict(
        session.execute(
            select(User.principal_id, User.username).where(User.principal_id.in_(told))
        ).all()
    )
    _append(
        session,
        case.case_id,
        "notified" if told else "no_recipient",
        ", ".join(names.get(p, p) for p in told) or None,
        who=who,
        principals=told,
        run_id=run_id,
    )
    alarm["notices"] = list(alarm.get("notices") or []) + sent
    return sent


def _findings(session: Session, case_id: str) -> set[str]:
    return set(
        session.scalars(
            select(case_findings.c.finding_id).where(case_findings.c.case_id == case_id)
        )
    )


def confirm(
    case_id: str,
    run_id: str,
    *,
    conclusion: str,
    evidence: Iterable[str] = (),
    key: Optional[str] = None,
) -> None:
    """Open or update the case's alarm for a confirmed attack, then mail its notices.

    ``key`` names the confirmation (the run, or a hunt's one handoff). The same
    key again, or no evidence the alarm has not already told, sends nothing and
    adds no entry. A closed case opens nothing.
    """
    from core.auth.permissions import builtin_reader
    from core.platform.notices import send_notices
    from core.storage.unit_of_work import unit_of_work

    with builtin_reader(), unit_of_work() as session:
        sent = _confirm(
            session, case_id, run_id, key or run_id, conclusion, set(evidence)
        )
    send_notices(sent)


def _confirm(session, case_id, run_id, key, conclusion, evidence) -> list[int]:
    # Vigil's own write: nothing retries it, so it waits for a busy case.
    case = case_for_write(session, case_id, wait=True)
    if not isinstance(case, Case) or case.status == "closed":
        return []
    evidence = sorted(evidence | _findings(session, case_id))
    owner = _blank(case.assignee)
    alarm = live(case.alarm)
    now = utcnow().isoformat()
    # Keys an earlier, closed or cleared alarm already told: a retried delivery
    # of one of them must not open a fresh alarm.
    told = (case.alarm or {}).get("keys") or [] if isinstance(case.alarm, dict) else []
    if alarm is None and key in told:
        return []
    if alarm is None:
        current = owner is not None and _current_member(session, owner, case.team_id)
        alarm = {
            "opened_at": now,
            "runs": [run_id],
            "keys": [*told, key],
            "evidence": evidence,
            "conclusion": conclusion,
            "holder": None,
            # An owner from before the attack has it only once they acknowledge.
            "owes": owner if current else None,
            "notices": [],
            "ended": None,
        }
        _append(session, case_id, "opened", run_id=run_id, conclusion=conclusion)
        sent = _send(session, case, alarm, owner, run_id, fresh=True)
    else:
        if key in (alarm.get("keys") or []):
            return []
        runs = alarm.get("runs") or []
        alarm = {
            **alarm,
            "runs": runs if run_id in runs else [*runs, run_id],
            "keys": [*(alarm.get("keys") or []), key],
        }
        new = [one for one in evidence if one not in (alarm.get("evidence") or [])]
        if not new:
            case.alarm = alarm  # joins quietly: nothing new to tell
            return []
        alarm["evidence"] = sorted({*(alarm.get("evidence") or []), *new})
        alarm["conclusion"] = conclusion
        state = alarm_state(session, alarm, owner, case.status, case.team_id)
        alarm["ended"] = None
        if state == HELD:
            # Whoever has it is told, and owes an acknowledgement of the new evidence.
            alarm["owes"], alarm["notices"] = owner, []
        _append(session, case_id, "evidence", run_id=run_id, new=len(new))
        sent = _send(session, case, alarm, owner, run_id, fresh=False)
    case.alarm = alarm
    session.flush()
    return sent


def _end(session: Session, case: Case, how: str, by: Optional[str], **fields) -> bool:
    """End the live alarm: who has it now, its notices read and saying how. True
    when there was one to end."""
    from core.platform.notices import end_notices

    alarm = live(case.alarm)
    if alarm is None:
        return False
    alarm = dict(alarm)
    if how in ("claimed", "acknowledged"):
        alarm["holder"], alarm["owes"] = by, None
    alarm["ended"] = {"how": how, "by": by, "at": utcnow().isoformat()}
    end_notices(session, alarm.get("notices") or [], _ENDED_LINE[how].format(by=by))
    alarm["notices"] = []
    case.alarm = alarm
    session.flush()
    _append(session, case.case_id, "ended", by, how=how, **fields)
    return True


def on_claim(
    session: Session, case: Case, username: str, displaced: Optional[str]
) -> None:
    """A claim ends a live alarm. Call with the case locked, after the owner is set."""
    case = case_held(session, case)
    if alarm_state(session, case.alarm, username, case.status, case.team_id):
        _end(session, case, "claimed", username, displaced=displaced)


def owed_by(session: Session, case: Case, username: str) -> bool:
    """Whether the live alarm waits on ``username``, the case's current owner."""
    state = alarm_state(session, case.alarm, case.assignee, case.status, case.team_id)
    owner = _blank(case.assignee)
    return (
        listed(state)
        and owner == username
        and _current_member(session, owner, case.team_id)
    )


def on_acknowledge(session: Session, case: Case, username: str) -> bool:
    """The owner's acknowledgement ends what the alarm owed them."""
    case = case_held(session, case)
    return owed_by(session, case, username) and _end(
        session, case, "acknowledged", username
    )


def on_close(session: Session, case_id: str, by: Optional[str]) -> None:
    """A close ends the alarm for good. In the close's transaction."""
    row = session.get(Case, case_id)
    if row is None:
        return
    case = case_held(session, row)
    _end(session, case, "closed", by or "someone")


def on_owner_change(
    session: Session, case_id: str, previous: Optional[str], new: Optional[str]
) -> None:
    """A save that changes the owner: anyone but the one who has the attack now
    owes it, and the new owner, or the team, is told after commit."""
    from core.auth.deactivation import when_committed
    from core.platform.notices import send_notices

    previous, new = _blank(previous), _blank(new)
    row = session.get(Case, case_id)  # the save already took it through the gate
    if row is None:
        return
    case = case_held(session, row)
    alarm = live(case.alarm)
    if alarm is None or previous == new or case.status == "closed":
        return
    holder = alarm.get("holder")
    if new is not None and new == holder:
        return
    if new is None and holder is None and alarm.get("owes") is None:
        return  # nobody had it: nothing changes for anyone
    alarm = {**alarm, "holder": None, "owes": new, "ended": None}
    _append(
        session,
        case_id,
        "reopened" if holder else "reassigned",
        ", ".join(n for n in (holder or previous, new) if n) or None,
    )
    sent = _send(session, case, alarm, new, None, fresh=True)
    case.alarm = alarm
    session.flush()
    when_committed(session, lambda: send_notices(sent))


def clear_if_cleared(case_id: str, run_id: str, clears: Callable[[dict], bool]) -> None:
    """A later investigation that clears the case ends its alarm. ``clears`` is
    Needs you's own test of ``run_id`` against the alarm (``cleared_by``)."""
    from core.auth.permissions import builtin_reader
    from core.storage.unit_of_work import unit_of_work

    with builtin_reader(), unit_of_work() as session:
        case = case_for_write(session, case_id, wait=True)
        alarm = live(case.alarm) if isinstance(case, Case) else None
        if alarm is None or not clears(alarm):
            return
        _end(session, case, "cleared", None, run_id=run_id)


def view(session: Optional[Session], row: dict) -> Optional[dict]:
    """The read field for a case: its live or last alarm and where it stands."""
    from core.cases.assignee import _when

    if session is None:
        return None
    case = session.get(Case, row.get("case_id"))
    alarm = case.alarm if case is not None else None
    if not isinstance(alarm, dict):
        return None
    state = alarm_state(session, alarm, case.assignee, case.status, case.team_id)
    ended = alarm.get("ended") if not listed(state) else None
    return {
        "state": state or "ended",
        "opened_at": _when(alarm.get("opened_at")),
        "conclusion": alarm.get("conclusion"),
        "owes": alarm.get("owes") if state == OWED else None,
        "holder": alarm.get("holder") if state == HELD else None,
        "ended_how": (ended or {}).get("how"),
        "ended_by": (ended or {}).get("by"),
    }


def _told_of_run(run_id: str):
    """A notice that told someone about this run: the alarm's by its ``run_id``, a
    lesser one by its ``runs``, which a join adds to."""
    from sqlalchemy import and_, or_

    from core.storage.models import CaseNotification

    meta = CaseNotification.notification_metadata
    return or_(
        and_(
            CaseNotification.notification_type == KIND,
            meta["run_id"].astext == run_id,
        ),
        and_(
            CaseNotification.notification_type == NEED_KIND,
            meta["runs"].contains([run_id]),
        ),
    )


def suppressed_for_run(session: Session, run_id: str) -> set[str]:
    """Principals who got this run's alarm or lesser notice: the run-completed notice
    skips them."""
    from core.storage.models import CaseNotification

    return set(
        session.scalars(select(CaseNotification.user_id).where(_told_of_run(run_id)))
    )


# A lesser alarm (#7022): an upheld suspicious call, a held malicious or suspicious
# one, a proven hypothesis. Told once, never followed up, and never on ``cases.alarm``.
NEED_ACTION = "case.need"
NEED_KIND = "case_need"
# What each lesser kind (approval_service._classify_run's) asks of whoever has the case.
_NEED_ASK = {
    "alarm_upheld": "decide whether the suspicious activity is an attack",
    "alarm_held_malicious": "review the malicious call the reviewer held",
    "alarm_held_suspicious": "review the suspicious call the reviewer held",
    "hypothesis_proven": "read the proven hypothesis and decide what follows",
}
_NEED_WHO = {
    "owner": "You own this case: {ask}.",
    "team": "Nobody owns it yet: claim the case, then {ask}.",
    "leads": "Nobody on its team can claim it: assign someone, or move it to a team.",
}


def _need_entry(session: Session, case_id: str, event: str, text=None, **fields):
    if not trail.in_use(session):
        return
    payload = {trail.ACTION: NEED_ACTION, trail.ACTOR: trail.SYSTEM, "case_id": case_id}
    payload.update(
        {"event": event, **{k: v for k, v in fields.items() if v is not None}}
    )
    trail.append(session, payload, operator_text=text)


def tell(case_id: str, run_id: str, kind: str, lead: str) -> None:
    """Tell the case's owner, else its team, else the leads, once about this run's
    lesser alarm, then mail what is new. ``lead`` is Needs you's own sentence."""
    from core.auth.permissions import builtin_reader
    from core.platform.notices import send_notices
    from core.storage.unit_of_work import unit_of_work

    with builtin_reader(), unit_of_work() as session:
        sent = _tell(session, case_id, run_id, kind, lead)
    send_notices(sent)


def _tell(session: Session, case_id: str, run_id: str, kind: str, lead: str):
    from core.platform.notices import join_unread, notify
    from core.storage.models import CaseNotification

    # Under the case's lock, so a second delivery of this run, or another run's,
    # waits for this one and then sees what it wrote.
    case = case_for_write(session, case_id, wait=True)
    if not isinstance(case, Case) or case.status == "closed" or live(case.alarm):
        return []  # a confirmed attack already told whoever has this case
    if session.scalar(
        select(CaseNotification.notification_id).where(_told_of_run(run_id)).limit(1)
    ):
        return []
    principals, who = _recipients(session, case, _blank(case.assignee))
    if not principals:
        _need_entry(session, case_id, "no_recipient", run_id=run_id, kind=kind)
        return []
    severity = (case.priority or "unknown").lower()
    message = f"{lead}. Severity: {severity}. " + _NEED_WHO[who].format(
        ask=_NEED_ASK.get(kind, "open it")
    )
    sent: list[int] = []
    told: list[str] = []
    joined: list[str] = []
    for principal in principals:
        try:
            with session.begin_nested():
                if join_unread(
                    session, principal, NEED_KIND, case_id, f"Also: {lead}.", run_id
                ):
                    joined.append(principal)
                    continue
                notice_id = notify(
                    principal,
                    NEED_KIND,
                    f"Case {case_id} needs you",
                    message,
                    link=_link(case_id),
                    priority="high",
                    metadata={"case_id": case_id, "run_id": run_id, "runs": [run_id]},
                    session=session,
                    about_case=case_id,
                )
        except Exception as exc:  # noqa: BLE001 - one failed send blocks nothing
            logger.exception("lesser notice on %s not written", case_id)
            _need_entry(
                session,
                case_id,
                "send_failed",
                principal=principal,
                error=type(exc).__name__,
            )
            continue
        if notice_id is not None:
            sent.append(notice_id)
            told.append(principal)
    names = dict(
        session.execute(
            select(User.principal_id, User.username).where(
                User.principal_id.in_(told + joined)
            )
        ).all()
    )
    _need_entry(
        session,
        case_id,
        "notified" if told or joined else "no_recipient",
        ", ".join(names.get(p, p) for p in told + joined) or None,
        who=who,
        kind=kind,
        principals=told or None,
        joined=joined or None,
        run_id=run_id,
    )
    return sent
