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

The follow-up, its page and chat (#7020), beside these:

- ``timer_at``: when the running timer started, else None. It falls due
  ``unclaimed_alarm_minutes`` later, read at each use. No timer while held;
  none after a follow-up until something calls for one (new evidence, a new
  owner who owes it, a lost holder), so nothing repeats while nothing changes;
- ``timer_off``: the setting was 0, so turning it back on starts a full timer;
- ``lost``: the holder whose loss (deactivated, off the team) already started one;
- ``followups``, ``followed_up_at``, ``late``: how many, the last, and whether
  the tick sent it over one tick past due;
- ``page``: ``{key, state, error}`` of the last follow-up's PagerDuty incident,
  ``state`` one of owed, sending, sent, failed, off;
- ``resolves``: the incidents owed a resolve, ``{key, state, error}``, sent and
  retried by the tick, never inside a claim's transaction;
- ``chat``: the open, follow-up and end messages owed a post, ``{event, state}``.

Only a current owner counts, judged at read (``alarm_state``): a holder who is
deactivated or leaves the team leaves the alarm unheld with no write.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta
from typing import Callable, Iterable, Optional
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.audit import trail
from core.storage.models import Case, User, case_findings
from core.storage.service import OPEN, case_for_write, case_held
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
    session: Session, case: Case, owner: Optional[str], everyone: bool = False
) -> tuple[list[str], str]:
    """``(principal ids, who)``: the current owner; else the team's active members
    who could claim it; else every teams.manage holder who reads it.

    ``everyone`` (the follow-up) is all three at once, each person once; ``who``
    is ``follow_up``, or ``follow_up_no_lead`` when no SOC lead reads it."""
    from core.auth.permissions import holders, missing_permission
    from core.cases.assignee import CURRENT, owner_states, principal_reads_case
    from core.teams import members_of

    def reads(principal: Optional[str]) -> bool:
        return bool(principal) and principal_reads_case(case, principal, session)

    mine: list[str] = []
    if owner and _current_member(session, owner, case.team_id):
        user = session.scalar(select(User).where(User.username == owner))
        if user is not None and reads(user.principal_id):
            if not everyone:
                return [user.principal_id], "owner"
            mine = [user.principal_id]
    people = [u for u in members_of(session, case.team_id) if not u.service_account]
    states = owner_states(session, [u.username for u in people])
    team = [
        u.principal_id
        for u in people
        if states.get(u.username) == CURRENT
        and missing_permission(u.user_id, "cases.write", session) is None
        and reads(u.principal_id)
    ]
    leads = [p for p in holders("teams.manage") if reads(p)]
    if everyone:
        people = list(dict.fromkeys([*mine, *team, *leads]))
        return people, "follow_up" if leads else "follow_up_no_lead"
    if team:
        return team, "team"
    return (leads, "leads") if leads else ([], "nobody")


_NEED = {
    "owner": "You own this case: acknowledge the attack so others know you have it.",
    "team": "Nobody has it yet: claim the case.",
    "leads": "Nobody on its team can claim it: assign someone, or move it to a team.",
}


def _send(
    session: Session,
    case: Case,
    alarm: dict,
    owner: Optional[str],
    run_id,
    fresh,
    follow_up: Optional[int] = None,
    **fields,
) -> list[int]:
    """Write one bell notice per recipient in this transaction. Never the title or
    alert text. Returns the ids to mail after commit. ``follow_up`` is the timer's
    minutes, for the follow-up to owner, team and SOC lead at once."""
    from core.platform.notices import notify

    principals, who = _recipients(session, case, owner, follow_up is not None)
    if follow_up is not None and who == "follow_up_no_lead":
        _append(session, case.case_id, "no_lead")
    if not principals:
        _append(session, case.case_id, "no_recipient", **fields)
        return []
    lead = "" if fresh else "New evidence. "
    need = (
        f"Nobody has taken it in {follow_up} minute{'' if follow_up == 1 else 's'}: "
        "claim it, or assign someone."
        if follow_up is not None
        else _NEED[who]
    )
    message = (
        f"{lead}{alarm.get('conclusion') or INVESTIGATED}. "
        f"Severity: {(case.priority or 'unknown').lower()}. {need}"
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
        (
            ("followed_up" if follow_up is not None else "notified")
            if told
            else "no_recipient"
        ),
        ", ".join(names.get(p, p) for p in told) or None,
        who=who,
        principals=told,
        run_id=run_id,
        **fields,
    )
    alarm["notices"] = list(alarm.get("notices") or []) + sent
    return sent


def _start(alarm: dict) -> None:
    """A full timer from now."""
    alarm.update(timer_at=utcnow().isoformat(), timer_off=False)


def _owe_resolve(alarm: dict) -> None:
    """The last follow-up's incident is owed a resolve, unless it never went."""
    page = alarm.get("page")
    refused = page and str(page.get("error") or "").startswith("HTTP 4")
    if page and page.get("state") not in ("owed", "off") and not refused:
        resolves = list(alarm.get("resolves") or [])
        resolves.append({"key": page["key"], "state": "owed"})
        alarm["resolves"] = resolves
    alarm["page"] = None


def _when_iso(value) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(value) if value else None
    except (TypeError, ValueError):
        return None


def due_at(alarm: dict, minutes: int) -> Optional[datetime]:
    """When the running timer falls due at ``minutes``; None with none, or at 0."""
    started = _when_iso(alarm.get("timer_at"))
    return started + timedelta(minutes=minutes) if started and minutes > 0 else None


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
        earlier = case.alarm if isinstance(case.alarm, dict) else {}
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
            "timer_at": now,
            "chat": [
                *(earlier.get("chat") or []),
                {"event": "opened", "state": "owed"},
            ],
        }
        # The earlier alarm's owed resolves and chat still go.
        carried = {"page": earlier.get("page"), "resolves": earlier.get("resolves")}
        _owe_resolve(carried)
        alarm["resolves"] = list(carried.get("resolves") or [])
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
        if not alarm.get("timer_at"):
            _start(alarm)  # a running timer carries on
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
    alarm.update(timer_at=None, timer_off=False, lost=None)
    _owe_resolve(alarm)  # the tick sends it: no outside call under the lock
    ending = {"event": how, "state": "owed", "by": by}
    alarm["chat"] = [*(alarm.get("chat") or []), ending]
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
    _start(alarm)  # a lost holder, or a new owner who owes it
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


def _live_cases(session: Session) -> list[str]:
    rows = session.execute(
        select(Case.case_id, Case.alarm).where(
            Case.alarm.is_not(None), Case.status != "closed"
        )
    )
    return [case_id for case_id, alarm in rows if live(alarm) is not None]


def _skip_locked(session: Session, case_id: str) -> bool:
    """Lock the case unless another tick or write holds it now. Once locked, the
    gate takes it at once."""
    got = session.scalar(
        select(Case.case_id)
        .where(Case.case_id == case_id)
        .with_for_update(skip_locked=True)
    )
    return got is not None


def _tick_case(session: Session, case_id: str, tick_seconds: int) -> list[int]:
    """Apply the timer rules to one case's alarm and follow it up when due.
    Returns notice ids to mail after commit."""
    from core.orchestrator_settings import unclaimed_alarm_minutes

    if not _skip_locked(session, case_id):
        return []
    case = case_for_write(session, case_id, wait=True, write=OPEN)
    alarm = live(case.alarm) if isinstance(case, Case) else None
    if alarm is None:
        return []
    state = alarm_state(session, alarm, case.assignee, case.status, case.team_id)
    if state is None:
        return []
    alarm, before = dict(alarm), dict(alarm)
    minutes = unclaimed_alarm_minutes(session)
    holder = alarm.get("holder")
    sent: list[int] = []
    if state == HELD:
        alarm.update(timer_at=None, lost=None)  # no timer while held
    elif minutes <= 0:
        if not alarm.get("timer_off"):
            if alarm.get("timer_at"):
                _append(session, case_id, "timer_cancelled")
            alarm.update(timer_at=None, timer_off=True, lost=holder)
    elif alarm.get("timer_off"):
        _start(alarm)
        _append(session, case_id, "timer_restarted", minutes=minutes)
    elif (
        holder
        and alarm.get("lost") != holder
        and not (
            holder == _blank(case.assignee)
            and _current_member(session, holder, case.team_id)
        )
    ):
        # The holder is no longer current: nothing wrote that, so start here.
        _start(alarm)
        alarm["lost"] = holder
        _append(session, case_id, "holder_lost", holder)
    elif "timer_at" not in alarm:
        _start(alarm)  # an alarm opened before its timer existed (#7019)
    elif (due := due_at(alarm, minutes)) is not None and utcnow() >= due:
        now = utcnow()
        late = (now - due).total_seconds() > tick_seconds
        owner = _blank(case.assignee)
        sent = _send(
            session,
            case,
            alarm,
            owner if state == OWED else None,
            None,
            fresh=True,
            follow_up=minutes,
            sent_late=late or None,
        )
        _owe_resolve(alarm)  # each follow-up opens a new incident
        alarm.update(
            timer_at=None,
            followups=int(alarm.get("followups") or 0) + 1,
            followed_up_at=now.isoformat(),
            late=late,
            page={"key": f"vigil-alarm-{uuid.uuid4().hex}", "state": "owed"},
            chat=[
                *(alarm.get("chat") or []),
                {"event": "followed_up", "state": "owed"},
            ],
        )
    if alarm != before:
        case.alarm = alarm
        session.flush()
    return sent


def follow_up_alarms(tick_seconds: int) -> int:
    """One daemon tick: each live alarm in its own transaction. Returns how many
    were followed up."""
    from core.auth.permissions import builtin_reader
    from core.platform.notices import send_notices
    from core.storage.unit_of_work import unit_of_work

    with builtin_reader():
        with unit_of_work() as session:
            cases = _live_cases(session)
        done = 0
        for case_id in cases:
            try:
                with unit_of_work() as session:
                    sent = _tick_case(session, case_id, tick_seconds)
            except Exception:  # noqa: BLE001 - one case never stops the rest
                logger.exception("alarm on case %s not followed up", case_id)
                continue
            done += bool(sent)
            send_notices(sent)
    return done


_CHAT = {
    "opened": "Confirmed attack on this case. Claim it in Vigil, or acknowledge it "
    "if it is yours.",
    "followed_up": "Nobody has taken this confirmed attack in time. "
    "Its owner, team and SOC leads have been told.",
    **_ENDED_LINE,
}


STALE_CLAIM = timedelta(minutes=5)  # a tick that died mid-send


def _claimable(one: Optional[dict], retry=("owed", "failed")) -> bool:
    """Owed, failed, or claimed by a tick that never recorded it."""
    if not one:
        return False
    if one.get("state") in retry:
        return True
    since = _when_iso(one.get("since"))
    return one.get("state") in ("sending", "posting") and (
        since is None or utcnow() - since > STALE_CLAIM
    )


def _owes_send(alarm) -> bool:
    if not isinstance(alarm, dict):
        return False
    return (
        _claimable(alarm.get("page"))
        or any(_claimable(r) for r in alarm.get("resolves") or [])
        or any(_claimable(c, ("owed",)) for c in alarm.get("chat") or [])
    )


def claim_alarm_sends() -> list[dict]:
    """Each owed page, resolve and chat post, marked as sending in this
    transaction so no other tick sends it. Failed pages and resolves are owed
    again. ``{case_id, kind, key|event, ...}``."""
    from core.auth.permissions import builtin_reader
    from core.storage.unit_of_work import unit_of_work

    out: list[dict] = []
    with builtin_reader(), unit_of_work() as session:
        rows = session.execute(
            select(Case.case_id, Case.alarm).where(Case.alarm.is_not(None))
        )
        owing = [case_id for case_id, alarm in rows if _owes_send(alarm)]
        for case_id in owing:
            if not _skip_locked(session, case_id):
                continue
            # OPEN: a closed case is still owed its resolve and its ending's chat.
            case = case_for_write(session, case_id, wait=True, write=OPEN)
            if not isinstance(case, Case) or not isinstance(case.alarm, dict):
                continue
            alarm = dict(case.alarm)
            since = utcnow().isoformat()
            page = alarm.get("page")
            if _claimable(page):
                was = page.get("was") if page["state"] == "sending" else page["state"]
                alarm["page"] = {**page, "state": "sending", "was": was, "since": since}
                out.append(
                    {
                        "case_id": case_id,
                        "kind": "page",
                        "key": page["key"],
                        "summary": alarm.get("conclusion") or INVESTIGATED,
                    }
                )
            resolves = []
            for one in alarm.get("resolves") or []:
                if _claimable(one):
                    out.append(
                        {"case_id": case_id, "kind": "resolve", "key": one["key"]}
                    )
                    was = one.get("was") if one["state"] == "sending" else one["state"]
                    one = {**one, "state": "sending", "was": was, "since": since}
                resolves.append(one)
            if resolves:
                alarm["resolves"] = resolves
            chats = []
            for one in alarm.get("chat") or []:
                if _claimable(one, ("owed",)):
                    out.append(
                        {
                            "case_id": case_id,
                            "kind": "chat",
                            "event": one["event"],
                            "message": _CHAT.get(one["event"], "").format(
                                by=one.get("by") or "someone"
                            ),
                        }
                    )
                    one = {**one, "state": "posting", "since": since}
                chats.append(one)
            if chats:
                alarm["chat"] = chats
            if alarm != case.alarm:
                case.alarm = alarm
                session.flush()
    return out


def record_alarm_send(item: dict, outcome: str, error: Optional[str] = None) -> None:
    """Keep what a page, resolve or chat post did, and say so on the trail. A
    repeat failure of a retry adds no second entry."""
    from core.auth.permissions import builtin_reader
    from core.storage.unit_of_work import unit_of_work

    case_id, kind = item["case_id"], item["kind"]
    with builtin_reader(), unit_of_work() as session:
        case = case_for_write(session, case_id, wait=True, write=OPEN)
        if not isinstance(case, Case) or not isinstance(case.alarm, dict):
            return
        alarm = dict(case.alarm)
        if kind == "chat":
            chats = list(alarm.get("chat") or [])
            for i, one in enumerate(chats):
                if one.get("event") == item["event"] and one.get("state") == "posting":
                    del chats[i]
                    break
            alarm["chat"] = chats
            _append(session, case_id, "chat", about=item["event"], outcome=outcome)
        else:
            failed = outcome == "failed"
            if kind == "page":
                page = alarm.get("page")
                if page and page.get("key") == item["key"]:
                    first = page.get("was") != "failed"
                    alarm["page"] = {
                        "key": page["key"],
                        "state": outcome,
                        "error": error,
                    }
                else:
                    first = (
                        True  # ended or followed up while it went: its resolve is owed
                    )
            else:
                resolves = []
                first = True
                for one in alarm.get("resolves") or []:
                    if one.get("key") == item["key"]:
                        first = one.get("was") != "failed"
                        if failed:
                            resolves.append(
                                {"key": one["key"], "state": "failed", "error": error}
                            )
                        continue  # sent, or paging off: nothing left to resolve
                    resolves.append(one)
                alarm["resolves"] = resolves
            if first or not failed:
                _append(
                    session,
                    case_id,
                    f"{kind}_{outcome}",
                    error,
                    key=item["key"],
                )
        case.alarm = alarm
        session.flush()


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
    """The read field for a case: its live or last alarm, where it stands, its
    follow-up and its page."""
    from core.cases.assignee import _when
    from core.integrations.pagerduty.page import paging_on
    from core.orchestrator_settings import unclaimed_alarm_minutes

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
        "follow_up_due_at": (
            due_at(alarm, unclaimed_alarm_minutes(session)) if listed(state) else None
        ),
        "followed_up_at": _when(alarm.get("followed_up_at")),
        "late": bool(alarm.get("late")),
        "page_state": (alarm.get("page") or {}).get("state"),
        "page_failed": any(
            r.get("state") == "failed" or r.get("was") == "failed"
            for r in [alarm.get("page") or {}, *(alarm.get("resolves") or [])]
        ),
        "paging": paging_on(),
    }


def suppressed_for_run(session: Session, run_id: str) -> set[str]:
    """Principals who got this run's alarm notice: the run-completed notice skips them."""
    from core.storage.models import CaseNotification

    return set(
        session.scalars(
            select(CaseNotification.user_id).where(
                CaseNotification.notification_type == KIND,
                CaseNotification.notification_metadata["run_id"].astext == run_id,
            )
        )
    )
