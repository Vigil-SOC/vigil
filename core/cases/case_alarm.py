"""A confirmed attack's alarm on its case (#7019).

One JSONB on the case, ``cases.alarm``, written under the case's row lock in
the transaction that confirms, claims, acknowledges, reassigns or closes:

- ``opened_at``, ``runs`` (the runs it rests on), ``evidence`` (alerts and
  handoffs already told), ``conclusion``;
- ``holder``: who has the attack (claimed or acknowledged it), else None;
- ``owes``: the owner who must acknowledge it, else None;
- ``notices``: the bell notices sent since it last ended;
- ``ended``: ``{how, by, at}`` of the last ending. ``closed`` and ``cleared``
  are final: a later confirmation opens a fresh alarm. ``merged`` is the same,
  for an alarm nobody had that moved to the case its case was merged into.

The follow-up (#7020), beside these:

- ``timer_at``: when the running timer started, else None. Due at it plus
  ``unclaimed_alarm_minutes``, read at each use; 0 cancels running timers.
  Starts when an alarm opens or someone new owes it, on new evidence when none
  runs, and on losing a holder (a reassign or move here, or found not current by
  the tick). None while held. Nobody having it is no loss: a new owner who only
  owes it, or a move, leaves a running timer alone (D6, D19).
- ``waiting``: followed up, waiting for a trigger: no second follow-up until
  new evidence, a lost holder or an ending. Distinct from "no timer yet".
- ``followups``; ``followed``: ``{at, late}`` of the last one.
- ``page``: the open PagerDuty incident, ``{key, state, error, tries, at}``;
  ``resolves``: the earlier incidents still owed a resolve.
- ``chat``: ``{open|followup|end: {state, text}}``, each posted once by the tick.

The daemon's handoff tick runs the follow-up (``tick``), then sends what is owed
(``claim_outbox``/``record_outbox``): no HTTP call is made under the case lock.

Only a current owner counts, judged at read (``alarm_state``): a holder who is
deactivated or leaves the team leaves the alarm unheld with no write.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Callable, Iterable, Optional
from urllib.parse import quote
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.audit import trail
from core.storage.models import Case, User, case_findings
from core.storage.service import OPEN, case_for_write, case_held
from core.time import utcnow

logger = logging.getLogger(__name__)

ACTION = "case.alarm"
KIND = "case_alarm"
# A challenge's follow-up (#7142) is entries of its own ``case.challenge`` action.
CHALLENGE_ACTION = "case.challenge"
CHALLENGE_KIND = "case_challenge"
FINAL = ("closed", "cleared", "merged")
OWED, UNCLAIMED, HELD = "owed", "unclaimed", "held"
INVESTIGATED = "An investigation concluded malicious and the review upheld it"
HANDED_OFF = "A threat hunt handed an attack off to incident response"
_ENDED_LINE = {
    "claimed": "Ended: {by} claimed the case.",
    "acknowledged": "Ended: {by} acknowledged the attack.",
    "closed": "Ended: {by} closed the case.",
    "cleared": "Ended: a later investigation cleared the case.",
    "merged": "Ended: the attack moved to case {into}, where this case was merged.",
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


def _append(
    session: Session, case_id: str, event: str, text=None, *, action=ACTION, **fields
) -> None:
    """One ``case.alarm`` entry (a challenge's, ``case.challenge``) with the system
    as actor. Names go beside the hash."""
    if not trail.in_use(session):
        return
    payload = {trail.ACTION: action, trail.ACTOR: trail.SYSTEM, "case_id": case_id}
    payload.update(
        {"event": event, **{k: v for k, v in fields.items() if v is not None}}
    )
    trail.append(session, payload, operator_text=text)


def _people(
    session: Session,
    case: Case,
    owner: Optional[str],
    also: Optional[Case] = None,
):
    """``(owner, team, leads)`` principal ids, each a reader of the case (and of
    ``also``, a merged challenge's source): the current owner, the team's active
    members who could claim it, and every teams.manage holder."""
    from core.auth.permissions import holders, missing_permission
    from core.cases.assignee import CURRENT, owner_states, principal_reads_case
    from core.teams import members_of

    def reads(principal: Optional[str]) -> bool:
        return bool(principal) and all(
            principal_reads_case(one, principal, session)
            for one in (case, also)
            if one is not None
        )

    mine: list[str] = []
    if owner and _current_member(session, owner, case.team_id):
        user = session.scalar(select(User).where(User.username == owner))
        if user is not None and reads(user.principal_id):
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
    return mine, team, lambda: [p for p in holders("teams.manage") if reads(p)]


def _recipients(
    session: Session, case: Case, owner: Optional[str]
) -> tuple[list[str], str]:
    """``(principal ids, who)``: the current owner; else the team's active members
    who could claim it; else every teams.manage holder who reads it."""
    mine, team, leads = _people(session, case, owner)
    if mine:
        return mine, "owner"
    if team:
        return team, "team"
    found = leads()
    return (found, "leads") if found else ([], "nobody")


def _followup_recipients(
    session: Session, case: Case, owner: Optional[str]
) -> tuple[list[str], bool]:
    """Owner, team and SOC lead together, once each; and whether any lead reads it."""
    mine, team, leads = _people(session, case, owner)
    found = leads()
    return list(dict.fromkeys([*mine, *team, *found])), bool(found)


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
    *,
    followup: Optional[dict] = None,
    moved: Optional[str] = None,
    opening: Optional[str] = None,
) -> list[int]:
    """Write one bell notice per recipient in this transaction. Never the title or
    alert text. Returns the ids to mail after commit. ``followup`` (its
    ``minutes`` and ``late``) tells owner, team and SOC lead at once instead.
    ``moved`` (the owner the case was taken from, or "") says the case moved and
    nobody has the attack, to the team's claimable members and that owner;
    ``opening`` starts the message in place of the default's."""
    severity = f"Severity: {(case.priority or 'unknown').lower()}."
    others: dict[str, str] = {}  # a recipient who gets their own words
    if followup is not None:
        principals, lead = _followup_recipients(session, case, owner)
        who = "followup"
        if not lead:
            _append(session, case.case_id, "no_lead")
        message = (
            f"Nobody has taken this confirmed attack within {followup['minutes']} "
            f"minutes. {alarm.get('conclusion') or INVESTIGATED}. {severity} "
            "Claim the case, or assign someone who will."
        )
    elif moved is not None:
        mine, team, _leads = _people(session, case, owner)
        principals, who = list(dict.fromkeys([*mine, *team])), "team"
        message = (
            "The case moved and nobody has the confirmed attack. "
            f"{alarm.get('conclusion') or INVESTIGATED}. {severity} Claim the case."
        )
        gone = _principal_of(session, moved)
        if gone and gone not in principals and _reads(case, gone, session):
            principals.append(gone)
            others[gone] = (
                "This case moved to another team and nobody has the confirmed "
                f"attack on it. {severity}"
            )
    else:
        principals, who = _recipients(session, case, owner)
        if opening is None:
            opening = "" if fresh else "New evidence. "
        message = f"{opening}{alarm.get('conclusion') or INVESTIGATED}. {severity} {_NEED.get(who, "")}"
    if not principals:
        _append(session, case.case_id, "no_recipient", **(followup or {}))
        return []
    sent, told = _deliver(
        session,
        case.case_id,
        principals,
        _append,
        kind=KIND,
        title=f"Confirmed attack on case {case.case_id}",
        message=message,
        link=_link(case.case_id),
        # The case id lives in the metadata: a row with a case column
        # is hidden from the bell.
        metadata={"case_id": case.case_id, "run_id": run_id},
        others=others,
    )
    event = (
        "followed_up"
        if followup is not None
        else "moved" if moved is not None else "notified"
    )
    _append(
        session,
        case.case_id,
        event if told else "no_recipient",
        _names(session, told),
        who=who,
        principals=told,
        run_id=run_id,
        **(followup or {}),
    )
    alarm["notices"] = list(alarm.get("notices") or []) + sent
    return sent


def _deliver(
    session: Session, case_id: str, principals: list[str], append, **notice
) -> tuple[list[int], list[str]]:
    """One bell notice per principal in this transaction: ``(notice ids to mail
    after commit, who got one)``. A failed send is an entry of its own and blocks
    nothing; a principal who may not read the case gets none."""
    from core.platform.notices import notify

    others = notice.pop("others", None) or {}
    default_message = notice.get("message")
    sent: list[int] = []
    told: list[str] = []
    for principal in principals:
        payload = notice
        if others:
            payload = {**notice, "message": others.get(principal, default_message)}
        try:
            with session.begin_nested():
                notice_id = notify(
                    principal,
                    priority="high",
                    session=session,
                    about_case=case_id,
                    **payload,
                )
        except Exception as exc:  # noqa: BLE001 - one failed send blocks nothing
            logger.exception("notice on %s not written", case_id)
            append(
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
    return sent, told


def _names(session: Session, principals: list[str]) -> Optional[str]:
    """The usernames of ``principals``, for beside the hash."""
    names = dict(
        session.execute(
            select(User.principal_id, User.username).where(
                User.principal_id.in_(principals)
            )
        ).all()
    )
    return ", ".join(names.get(p, p) for p in principals) or None


def _principal_of(session: Session, username: Optional[str]) -> Optional[str]:
    return session.scalar(
        select(User.principal_id).where(User.username == _blank(username))
    )


def _reads(case: Case, principal: str, session: Session) -> bool:
    from core.cases.assignee import principal_reads_case

    return principal_reads_case(case, principal, session)


def _start_timer(session: Session, alarm: dict) -> None:
    """A full timer from now; none while the setting is 0."""
    from core.orchestrator_settings import unclaimed_alarm_minutes

    on = unclaimed_alarm_minutes(session) > 0
    alarm["timer_at"], alarm["waiting"] = (utcnow().isoformat() if on else None), False


def _owe_chat(alarm: dict, slot: str, text: str) -> None:
    alarm["chat"] = {**(alarm.get("chat") or {}), slot: {"state": "owed", "text": text}}


def _retire_page(alarm: dict) -> None:
    """The open incident, if PagerDuty may have it, is owed a resolve."""
    page = alarm.get("page") or {}
    # A failed trigger may still have landed (a timeout): resolve it too.
    if page.get("key") and page.get("state") in ("sent", "sending", "failed"):
        alarm["resolves"] = [
            *(alarm.get("resolves") or []),
            {"key": page["key"], "state": "owed", "tries": 0},
        ]
    alarm["page"] = None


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
        # What the last alarm still owes outside Vigil goes on being sent.
        prior = case.alarm if isinstance(case.alarm, dict) else {}
        alarm["resolves"] = list(prior.get("resolves") or [])
        alarm["chat"] = dict(prior.get("chat") or {})
        _start_timer(session, alarm)
        _owe_chat(
            alarm,
            "open",
            f"Confirmed attack: {conclusion}. "
            f"Severity: {(case.priority or 'unknown').lower()}. "
            + (
                f"Waiting for {owner} to acknowledge it."
                if alarm["owes"]
                else "Nobody has it yet: claim the case in Vigil."
            ),
        )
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
            _start_timer(session, alarm)  # a running timer carries on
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
    # No timer while held. The resolve and the chat go from the tick, never here.
    alarm["timer_at"], alarm["waiting"] = None, False
    _retire_page(alarm)
    _owe_chat(alarm, "end", _ENDED_LINE[how].format(by=by or "someone"))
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
    owes it, and the new owner, or the team, is told after commit. The timer
    restarts only when the owner it was taken from had the attack (D6)."""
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
    if holder is not None and holder == previous:
        _start_timer(session, alarm)  # D6: only losing the holder restarts it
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


def on_move(
    session: Session, case: Case, previous: Optional[str], new: Optional[str]
) -> None:
    """A move to another team, in its transaction after the team and owner are set
    and the case is locked. A holder who stays keeps the attack and nobody is told.
    A holder the move dropped loses it: a fresh timer. Otherwise nobody had it and
    the timer, the wait and the page stand (D6, D19). When nobody has it, the new
    team's claimable members and the owner it was taken from are told once."""
    from core.auth.deactivation import when_committed
    from core.platform.notices import send_notices

    case = case_held(session, case)
    alarm = live(case.alarm)
    previous, new = _blank(previous), _blank(new)
    if alarm is None or case.status == "closed":
        return
    alarm = dict(alarm)  # _send adds the notice ids: a changed object is saved
    holder = alarm.get("holder")
    if holder is not None and holder == previous and holder == new:
        return
    if holder is not None and holder == previous:
        alarm = {**alarm, "holder": None, "owes": new, "ended": None}
        _start_timer(session, alarm)
        _append(
            session, case.case_id, "reopened", f"{holder}, {new}" if new else holder
        )
    elif new != previous:
        alarm = {**alarm, "owes": new}  # the new owner owes it, the timer runs on
    sent = _send(session, case, alarm, new, None, True, moved=previous or "")
    case.alarm = alarm
    session.flush()
    when_committed(session, lambda: send_notices(sent))


def on_merge(session: Session, source: Case, target: Case, merged_by: str) -> None:
    """A merge, with both cases locked and before the source closes: an attack
    nobody has goes on, with its timer and page, on the case it joins. One someone
    has, or on a closed case, ends as it did, through the close."""
    from core.auth.deactivation import when_committed
    from core.platform.notices import end_notices, send_notices

    source, target = case_held(session, source), case_held(session, target)
    stored = live(source.alarm)
    if stored is None or "closed" in (source.status, target.status):
        return
    state = alarm_state(session, stored, source.assignee, source.status, source.team_id)
    if not listed(state):
        return
    onto = live(target.alarm)
    prior = target.alarm if isinstance(target.alarm, dict) else {}
    moving, kept = dict(stored), onto or {}
    own, theirs = kept.get("page") or {}, (moving.get("page") or {}).get("key")
    if own.get("key"):
        _retire_page(moving)  # the target's page stays: one open attack page
    timers = [t for t in (moving.get("timer_at"), kept.get("timer_at")) if t]
    owner = _blank(target.assignee)
    merged = {
        **(kept or moving),
        "opened_at": kept.get("opened_at") or moving.get("opened_at"),
        "runs": list(
            dict.fromkeys([*(moving.get("runs") or []), *(kept.get("runs") or [])])
        ),
        "keys": list(
            dict.fromkeys([*(prior.get("keys") or []), *(moving.get("keys") or [])])
        ),
        "evidence": sorted(
            {*(moving.get("evidence") or []), *(kept.get("evidence") or [])}
        ),
        "conclusion": kept.get("conclusion") or moving.get("conclusion"),
        # Nobody has it on the target either, even if its owner had the target's.
        "holder": None,
        "owes": owner if _current_member(session, owner, target.team_id) else None,
        "ended": None,
        "notices": list(kept.get("notices") or []),
        # The earlier start of the running timers carries on.
        "timer_at": min(timers, key=_when) if timers else None,
        "waiting": not timers
        and bool(moving.get("waiting") and (not kept or kept.get("waiting"))),
        "followups": int(moving.get("followups") or 0)
        + int(kept.get("followups") or 0),
        "followed": kept.get("followed") or moving.get("followed"),
        "page": own if own.get("key") else (moving.get("page") or own or None),
        "resolves": [*(prior.get("resolves") or []), *(moving.get("resolves") or [])],
        "chat": {**(moving.get("chat") or {}), **(prior.get("chat") or {})},
    }
    # The source's alarm ends here, owing nothing: its page and resolves are the
    # target's now, so the close that follows finds nothing to end or resolve.
    line = _ENDED_LINE["merged"].format(into=target.case_id)
    end_notices(session, stored.get("notices") or [], line)
    source.alarm = {
        **stored,
        "ended": {
            "how": "merged",
            "by": merged_by,
            "into": target.case_id,
            "at": utcnow().isoformat(),
        },
        "timer_at": None,
        "waiting": False,
        "page": None,
        "resolves": [],
        "chat": {},
        "notices": [],
    }
    paged = ("resolved" if own.get("key") else "moved") if theirs else None
    _append(
        session, source.case_id, "ended", merged_by, how="merged", into=target.case_id
    )
    _append(
        session,
        target.case_id,
        "merged_in",
        source_case_id=source.case_id,
        joined=bool(onto),
        page=paged,
    )
    sent = _send(
        session,
        target,
        merged,
        owner,
        None,
        True,
        opening="An attack was merged into this case. ",
    )
    target.alarm = merged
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


# The follow-up (#7020) -------------------------------------------------------

PAGE_STUCK = timedelta(minutes=5)  # a send the daemon died in is tried again
_last_tick: Optional[datetime] = None  # this daemon's previous tick


def _when(value) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(value) if value else None
    except (TypeError, ValueError):
        return None


def due_at(alarm: dict, minutes: int) -> Optional[datetime]:
    """When the running timer falls due, at the current setting; None at 0."""
    start = _when(alarm.get("timer_at"))
    return start + timedelta(minutes=minutes) if start and minutes > 0 else None


def _was_late(
    due: datetime, now: datetime, interval: int, previous: Optional[datetime]
) -> bool:
    """Late: no tick of this daemon ran after it fell due (it was down), not a
    due time a lowered setting moved into the past."""
    return (now - due).total_seconds() > interval and (
        previous is None or previous < due
    )


def _followed_up(state: dict, now: datetime, late: bool, paging: bool, prefix: str):
    """A follow-up went out: the timer is spent, the wait begins, and the page
    before it is owed a resolve and a new one opened. Whether it pages."""
    state["timer_at"], state["waiting"] = None, True
    state["followups"] = int(state.get("followups") or 0) + 1
    state["followed"] = {"at": now.isoformat(), "late": late}
    _retire_page(state)
    state["page"] = (
        {"key": f"{prefix}{uuid4().hex}", "state": "owed"}
        if paging
        else {"state": "off"}
    )
    return paging


def _free(session: Session, case_id: str) -> bool:
    """Lock the case unless another write holds it: the tick skips it then."""
    return (
        session.scalar(
            select(Case.case_id)
            .where(Case.case_id == case_id)
            .with_for_update(skip_locked=True)
        )
        is not None
    )


def _tick_case(
    session: Session,
    case_id: str,
    interval: int,
    paging: bool,
    previous: Optional[datetime],
) -> Optional[list[int]]:
    """Keep one case's timer and, when due, follow up once: then the notice ids
    to mail, else None."""
    from core.orchestrator_settings import unclaimed_alarm_minutes

    if not _free(session, case_id):
        return None
    # Only alarm fields are written; OPEN as this is no edit of a closed case.
    case = case_for_write(session, case_id, wait=True, write=OPEN)
    if not isinstance(case, Case) or case.status == "closed":
        return None
    stored = live(case.alarm)
    if stored is None:
        return None
    alarm, minutes = dict(stored), unclaimed_alarm_minutes(session)
    state = alarm_state(session, alarm, case.assignee, case.status, case.team_id)
    if state == HELD and (alarm.get("waiting") or alarm.get("page")):
        # Its holder is current again: the follow-up's wait and page are over.
        alarm["timer_at"], alarm["waiting"] = None, False
        _retire_page(alarm)
        case.alarm = alarm
        return None
    if minutes <= 0 or not listed(state):
        # At 0 every timer is cancelled, a follow-up's wait too, so turning it
        # back on starts a full one. Held: no timer.
        if alarm.get("timer_at") or (minutes <= 0 and alarm.get("waiting")):
            if alarm.get("timer_at") and minutes <= 0:
                _append(session, case_id, "timer_cancelled")
            alarm["timer_at"], alarm["waiting"] = None, False
            case.alarm = alarm
        return None
    due = due_at(alarm, minutes)
    if due is None:
        if alarm.get("waiting"):
            return None  # followed up: nothing new has happened since
        # A holder who stopped being current, or the setting back from 0.
        _start_timer(session, alarm)
        _append(session, case_id, "timer_started")
        case.alarm = alarm
        return None
    now = utcnow()
    if now < due:
        return None
    late = _was_late(due, now, interval, previous)
    sent = _send(
        session,
        case,
        alarm,
        _blank(case.assignee),
        None,
        False,
        # "late" itself is a reserved trail key.
        followup={"minutes": minutes, "sent_late": late or None},
    )
    if not _followed_up(alarm, now, late, paging, "vigil-alarm-"):
        _append(session, case_id, "not_paged")
    _owe_chat(
        alarm,
        "followup",
        f"Nobody has taken this confirmed attack within {minutes} minutes. "
        "Vigil followed up with its owner, its team and the SOC lead"
        + (", and paged PagerDuty." if paging else "."),
    )
    case.alarm = alarm
    session.flush()
    return sent


def tick(interval: int) -> int:
    """One daemon tick: each open alarm's and each challenge's timer, in its own
    transaction. Returns how many were followed up."""
    from core.auth.permissions import builtin_reader
    from core.integrations.pagerduty.ready import paging_ready
    from core.platform.notices import send_notices
    from core.storage.unit_of_work import unit_of_work

    global _last_tick
    previous, _last_tick = _last_tick, utcnow()
    paging = paging_ready()  # outside any case lock: it may read a secret
    with builtin_reader(), unit_of_work() as session:
        ids = session.scalars(
            select(Case.case_id).where(Case.alarm.is_not(None), Case.status != "closed")
        ).all()
    followed = 0
    for case_id in ids:
        try:
            with builtin_reader(), unit_of_work() as session:
                sent = _tick_case(session, case_id, interval, paging, previous)
        except Exception:  # noqa: BLE001 - one case never stops the rest
            logger.exception("alarm timer on case %s not kept", case_id)
            continue
        if sent is not None:
            followed += 1
            send_notices(sent)
    return followed + _tick_challenges(interval, paging, previous)


def _sendable(item: Optional[dict], now: datetime) -> bool:
    """Owed, a failure whose wait is over, or a send the daemon died in."""
    if not isinstance(item, dict) or not item.get("key"):
        return False
    state = item.get("state")
    if state == "owed":
        return True
    if state == "failed":
        return (_when(item.get("next_at")) or now) <= now
    if state == "sending":
        return (_when(item.get("at")) or now) + PAGE_STUCK <= now
    return False


def _owing(alarm: object, now: datetime) -> bool:
    if not isinstance(alarm, dict):
        return False
    chats = (alarm.get("chat") or {}).values()
    return (
        any(c.get("state") == "owed" for c in chats if isinstance(c, dict))
        or _sendable(alarm.get("page"), now)
        or any(_sendable(r, now) for r in alarm.get("resolves") or [])
    )


ALARM, CHALLENGE = (
    "alarm",
    "challenge",
)  # whose follow-up state: the case's, or a closure row's


def _held(session: Session, case_id: str, subject: str):
    """Take the case and read ``subject``'s state: ``(case, state, store)``, or None
    when it has none. ``store`` writes a new state dict back."""
    from core.storage.models import CaseClosureInfo

    case = case_for_write(session, case_id, wait=True, write=OPEN)
    if not isinstance(case, Case):
        return None
    if subject == ALARM:
        state = case.alarm

        def store(new: dict) -> None:
            case.alarm = new

    else:
        closure = session.get(CaseClosureInfo, case_id, populate_existing=True)
        state = closure.challenge if closure is not None else None

        def store(new: dict) -> None:
            closure.challenge = new  # a new dict, so the change is seen

    return (case, state, store) if isinstance(state, dict) else None


def _claim(session: Session, case_id: str, subject: str) -> list[dict]:
    if not _free(session, case_id):
        return []
    held = _held(session, case_id, subject)
    if held is None:
        return []
    case, stored, store = held
    now = utcnow()
    alarm, jobs = dict(stored), []
    if subject == ALARM:
        chat = dict(alarm.get("chat") or {})
        for slot in ("open", "followup", "end"):
            if (chat.get(slot) or {}).get("state") == "owed":
                chat[slot] = {**chat[slot], "state": "posting"}
                jobs.append({"kind": "chat", "slot": slot, "text": chat[slot]["text"]})
        alarm["chat"] = chat
    page = alarm.get("page")
    if _sendable(page, now):
        alarm["page"] = {**page, "state": "sending", "at": now.isoformat()}
        jobs.append(
            {"kind": "page", "key": page["key"], "priority": case.priority or ""}
        )
    resolves = []
    for one in alarm.get("resolves") or []:
        if _sendable(one, now):
            one = {**one, "state": "sending", "at": now.isoformat()}
            jobs.append({"kind": "resolve", "key": one["key"]})
        resolves.append(one)
    alarm["resolves"] = resolves
    if jobs:
        store(alarm)
    return [{**job, "case_id": case_id, "subject": subject} for job in jobs]


def claim_outbox() -> list[dict]:
    """What the alarms and challenges owe outside Vigil (chat posts, pages,
    resolves), each marked as sending in its case's transaction so no other tick
    sends it."""
    from core.auth.permissions import builtin_reader
    from core.storage.models import CaseClosureInfo
    from core.storage.unit_of_work import unit_of_work

    now = utcnow()
    with builtin_reader(), unit_of_work() as session:
        rows = [
            (ALARM, case_id, state)
            for case_id, state in session.execute(
                select(Case.case_id, Case.alarm).where(Case.alarm.is_not(None))
            ).all()
        ] + [
            (CHALLENGE, case_id, state)
            for case_id, state in session.execute(
                select(CaseClosureInfo.case_id, CaseClosureInfo.challenge).where(
                    CaseClosureInfo.challenge.is_not(None)
                )
            ).all()
        ]
    jobs: list[dict] = []
    for subject, case_id, state in rows:
        if not _owing(state, now):
            continue
        try:
            with builtin_reader(), unit_of_work() as session:
                jobs += _claim(session, case_id, subject)
        except Exception:  # noqa: BLE001 - one case never stops the rest
            logger.exception("%s sends on case %s not claimed", subject, case_id)
    return jobs


def _failed(item: dict, error: str) -> dict:
    tries = int(item.get("tries") or 0) + 1
    wait = timedelta(minutes=min(2 ** (tries - 1), 60))
    return {
        **item,
        "state": "failed",
        "tries": tries,
        "error": error[:200],
        "next_at": (utcnow() + wait).isoformat(),
    }


def record_outbox(job: dict, error: Optional[str]) -> None:
    """Keep what one send did, on the alarm or challenge it was for: a chat's
    outcome (``error`` holds it), or a page or resolve's failure (None when
    PagerDuty took it). Retried failures go on the record once, then again when
    they finally land."""
    from core.auth.permissions import builtin_reader
    from core.storage.unit_of_work import unit_of_work

    case_id, kind, subject = job["case_id"], job["kind"], job["subject"]
    action = ACTION if subject == ALARM else CHALLENGE_ACTION
    with builtin_reader(), unit_of_work() as session:
        held = _held(session, case_id, subject)
        if held is None:
            return
        _case, stored, store = held
        alarm = dict(stored)
        if kind == "chat":
            chat = dict(alarm.get("chat") or {})
            slot = job["slot"]
            if (chat.get(slot) or {}).get("state") != "posting":
                return
            chat[slot] = {**chat[slot], "state": error}
            alarm["chat"] = chat
            _append(session, case_id, "chat", slot=slot, outcome=error, action=action)
        elif kind == "page":
            page = alarm.get("page") or {}
            if page.get("key") != job["key"] or page.get("state") != "sending":
                return  # retired while sending: its resolve is already owed
            tries = int(page.get("tries") or 0)
            if error is None:
                alarm["page"] = {**page, "state": "sent", "error": None}
                _append(
                    session,
                    case_id,
                    "paged",
                    tries=tries + 1 if tries else None,
                    action=action,
                )
            else:
                alarm["page"] = _failed(page, error)
                if not tries:
                    _append(
                        session,
                        case_id,
                        "page_failed",
                        error=error[:200],
                        action=action,
                    )
        else:
            resolves, kept = alarm.get("resolves") or [], []
            for one in resolves:
                if one.get("key") != job["key"] or one.get("state") != "sending":
                    kept.append(one)
                elif error is None:
                    tries = int(one.get("tries") or 0)
                    _append(
                        session,
                        case_id,
                        "resolved",
                        tries=tries + 1 if tries else None,
                        action=action,
                    )
                else:
                    if not one.get("tries"):
                        _append(
                            session,
                            case_id,
                            "resolve_failed",
                            error=error[:200],
                            action=action,
                        )
                    kept.append(_failed(one, error))
            alarm["resolves"] = kept
        store(alarm)


def view(session: Optional[Session], row: dict) -> Optional[dict]:
    """The read field for a case: its live or last alarm and where it stands."""
    from core.cases.assignee import _when

    if session is None:
        return None
    case = session.get(Case, row.get("case_id"))
    alarm = case.alarm if case is not None else None
    if not isinstance(alarm, dict):
        return None
    from core.integrations.pagerduty.ready import paging_ready
    from core.orchestrator_settings import unclaimed_alarm_minutes

    state = alarm_state(session, alarm, case.assignee, case.status, case.team_id)
    ended = alarm.get("ended") if not listed(state) else None
    followed = alarm.get("followed") or {}
    page = alarm.get("page") or {}
    stuck = [r for r in alarm.get("resolves") or [] if r.get("state") == "failed"]
    due = due_at(alarm, unclaimed_alarm_minutes(session)) if listed(state) else None
    return {
        "due_at": due,
        "followed_up_at": _when(followed.get("at")) if listed(state) else None,
        "followed_up_late": bool(followed.get("late")) if listed(state) else False,
        "page": {"sending": "owed"}.get(page.get("state"), page.get("state")),
        "page_error": page.get("error") if page.get("state") == "failed" else None,
        "resolve_error": stuck[-1].get("error") if stuck else None,
        "paging_on": paging_ready(),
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
    lesser one's or a challenge's by its ``runs``, which a join adds to."""
    from sqlalchemy import and_, or_

    from core.storage.models import CaseNotification

    meta = CaseNotification.notification_metadata
    return or_(
        and_(
            CaseNotification.notification_type == KIND,
            meta["run_id"].astext == run_id,
        ),
        and_(
            CaseNotification.notification_type.in_([NEED_KIND, CHALLENGE_KIND]),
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


# A challenge's follow-up (#7142) ------------------------------------------------
#
# The same timer, notices and page as an attack's, kept on the challenge record
# (``case_closure_info.challenge``) beside what #7005 stores there: ``timer_at``,
# ``waiting``, ``followups``, ``followed``, ``page``, ``resolves``, ``notices``,
# and ``told`` (who was told at once, as principals), ``told_at``, ``nobody``,
# ``no_lead``, ``send_failed``. Only an answer, or the challenge ending, stops it,
# and it goes on while the case is closed or merged away.

_ENDED_CHALLENGE = {
    False: "Ended: the challenge was withdrawn.",
    True: "Ended: a person answered the challenge.",
}


def _challenge_entry(session, case_id, event, text=None, **fields) -> None:
    _append(session, case_id, event, text, action=CHALLENGE_ACTION, **fields)


def _words(text) -> str:
    return str(text or "").replace("_", " ")


def _challenge_people(
    session: Session, case: Case, closure, home: Optional[Case]
) -> tuple[list[str], bool, str]:
    """``(principals, whether a lead reads it, the author's name)``: the person whose
    conclusion stands if active and a reader of ``case``, the team's active
    ``cases.write`` members and every ``teams.manage`` holder, each once. After a
    merge the team and leads are those of the surviving ``home``, and must read
    both cases."""
    from core.cases.assignee import CURRENT, owner_states, principal_reads_case
    from core.cases.closure import conclusion_author

    _owner, team, leads = _people(
        session, home or case, None, case if home is not None else None
    )
    found = leads()
    user = (
        session.scalar(select(User).where(User.principal_id == closure.closed_by))
        if closure.closed_by
        else None
    )
    author = []
    if (
        user is not None
        and owner_states(session, [user.username]).get(user.username) == CURRENT
        and principal_reads_case(case, user.principal_id, session)
    ):
        author = [user.principal_id]
    name = user.username if user is not None else conclusion_author(closure)
    return list(dict.fromkeys([*author, *team, *found])), bool(found), name


def _followup_owed(state: dict) -> bool:
    """A live run's own challenge (a piece with no ``from_case``) is on it: a
    question from another case alone is told once and never followed up."""
    return any(
        isinstance(p, dict) and not p.get("from_case")
        for p in state.get("evidence") or []
    )


def _send_challenge(
    session: Session,
    case: Case,
    closure,
    state: dict,
    home: Optional[Case],
    *,
    followup: Optional[dict] = None,
    run_id=None,
) -> list[int]:
    """Tell the author, team and SOC lead of an open challenge in this transaction
    (once more, as a follow-up, when ``followup`` says its minutes and lateness).
    Never the title or the evidence. Returns the notice ids to mail after commit."""
    principals, lead, author = _challenge_people(session, case, closure, home)
    was = _words((state.get("stood") or {}).get("category")) or "conclusion"
    would = _words(state.get("conclusion")) or "otherwise"
    where = f", merged into {home.case_id}" if home is not None else ""
    case_id = case.case_id
    state["no_lead"] = not lead
    if not lead:
        _challenge_entry(session, case_id, "no_lead")

    def append(session, case_id, event, text=None, **fields):
        if event == "send_failed":
            state["send_failed"] = int(state.get("send_failed") or 0) + 1
        _challenge_entry(session, case_id, event, text, **fields)

    if followup is not None:
        message = (
            f"Nobody has answered an agent's challenge to {author}'s {was} within "
            f"{followup['minutes']} minutes. It would conclude {would}. Open the "
            "case to read its evidence and keep or change the conclusion."
        )
    elif state.get("from_case") and not _followup_owed(state):
        # A question from another case: its id only, never a title or evidence.
        message = (
            f"An investigation of case {state['from_case']} found evidence that "
            f"{author}'s {was} on case {case_id}{where} was wrong: it would "
            f"conclude {would}. Open the case to read its evidence and keep or "
            "change the conclusion."
        )
    else:
        message = (
            f"An agent challenges {author}'s {was} on case {case_id}{where}: it would "
            f"conclude {would}. Open the case to read its evidence and keep or "
            "change the conclusion."
        )
    sent, told = _deliver(
        session,
        case_id,
        principals,
        append,
        kind=CHALLENGE_KIND,
        title=f"Challenge to a conclusion on case {case_id}",
        message=message,
        link=_link(case_id),
        metadata={
            "case_id": case_id,
            "run_id": run_id,
            "runs": [run_id] if run_id else [],
        },
    )
    state["nobody"] = not told
    if followup is None and told:
        state["told"], state["told_at"] = told, utcnow().isoformat()
    _challenge_entry(
        session,
        case_id,
        ("followed_up" if followup is not None else "told") if told else "no_recipient",
        _names(session, told),
        principals=told or None,
        run_id=run_id,
        **(followup or {}),
    )
    state["notices"] = list(state.get("notices") or []) + sent
    return sent


def _wind_down(session: Session, state: dict, line: str) -> dict:
    """A finished challenge's state: its notices read and saying why, no timer, its
    page owed a resolve."""
    from core.platform.notices import end_notices

    end_notices(session, state.get("notices") or [], line)
    state = {**state, "notices": [], "timer_at": None, "waiting": False}
    _retire_page(state)
    return state


def on_challenge(
    session: Session,
    case_id: str,
    closure,
    raised: dict,
    prior: object,
    *,
    new: bool,
    run_id: str,
) -> dict:
    """A challenge was raised (``new``) or given evidence, on the locked case, in
    its transaction: the author, team and SOC lead are told after commit, or the
    unread notice takes the evidence and no timer restarts. Returns the state to
    store on the closure row; a failed send blocks nothing."""
    from core.auth.deactivation import when_committed
    from core.platform.notices import join_unread, send_notices

    case = session.get(Case, case_id)
    if not isinstance(case, Case):
        return raised
    state = dict(raised)
    if not new:
        principals, _lead, _name = _challenge_people(session, case, closure, None)
        for principal in principals:
            try:
                with session.begin_nested():
                    join_unread(
                        session,
                        principal,
                        CHALLENGE_KIND,
                        case_id,
                        "Also: more evidence was added to the challenge.",
                        run_id,
                    )
            except Exception:  # noqa: BLE001 - the evidence is kept either way
                logger.exception("challenge notice on %s not joined", case_id)
        # A live run joining a question starts the follow-up, once.
        if (
            _followup_owed(state)
            and not state.get("timer_at")
            and not state.get("waiting")
        ):
            _start_timer(session, state)
            if state.get("timer_at"):
                _challenge_entry(session, case_id, "timer_started")
        return state
    if isinstance(prior, dict):
        # An answered or ended one's page is still owed its resolve.
        state["resolves"] = list(
            _wind_down(
                session, prior, _ENDED_CHALLENGE[bool(prior.get("answered"))]
            ).get("resolves")
            or []
        )
    if _followup_owed(state):
        _start_timer(session, state)
    sent = _send_challenge(session, case, closure, state, None, run_id=run_id)
    if sent:
        when_committed(session, lambda: send_notices(sent))
    return state


def _settle(session: Session, case_id: str, state: dict, store) -> None:
    """An answered or ended challenge: its follow-up is over, once."""
    if not (
        state.get("notices")
        or state.get("page")
        or state.get("timer_at")
        or state.get("waiting")
    ):
        return
    answered = bool(state.get("answered"))
    store(_wind_down(session, state, _ENDED_CHALLENGE[answered]))
    _challenge_entry(session, case_id, "silenced", answered=answered)


def _tick_challenge(
    session: Session,
    case_id: str,
    interval: int,
    paging: bool,
    previous: Optional[datetime],
    homes: dict,
) -> Optional[list[int]]:
    """Keep one challenge's timer and, when due, follow up once: then the notice ids
    to mail, else None. An answered or ended one is settled instead."""
    from core.cases.closure import open_challenge
    from core.orchestrator_settings import unclaimed_alarm_minutes
    from core.storage.models import CaseClosureInfo

    if not _free(session, case_id):
        return None
    # Only challenge fields are written; OPEN as this is no edit of a closed case.
    held = _held(session, case_id, CHALLENGE)
    if held is None:
        return None
    case, stored, store = held
    state = dict(stored)
    closure = session.get(CaseClosureInfo, case_id)
    if open_challenge(closure) is None:
        _settle(session, case_id, state, store)
        return None
    minutes = unclaimed_alarm_minutes(session)
    if minutes <= 0:
        # At 0 the timer is cancelled, a follow-up's wait too, so turning it back
        # on starts a full one.
        if state.get("timer_at") or state.get("waiting"):
            if state.get("timer_at"):
                _challenge_entry(session, case_id, "timer_cancelled")
            store({**state, "timer_at": None, "waiting": False})
        return None
    due = due_at(state, minutes)
    if due is None:
        if state.get("waiting"):
            return None  # followed up: nothing new until it is answered
        if not _followup_owed(state):
            return None  # a question from another case: told once, no timer
        _start_timer(session, state)  # the setting back from 0, or one from before
        _challenge_entry(session, case_id, "timer_started")
        store(state)
        return None
    now = utcnow()
    if now < due:
        return None
    late = _was_late(due, now, interval, previous)
    home = session.get(Case, homes[case_id]) if case_id in homes else None
    sent = _send_challenge(
        session,
        case,
        closure,
        state,
        home,
        followup={"minutes": minutes, "sent_late": late or None},
    )
    if not _followed_up(state, now, late, paging, "vigil-challenge-"):
        _challenge_entry(session, case_id, "not_paged")
    store(state)
    session.flush()
    return sent


def _tick_challenges(interval: int, paging: bool, previous: Optional[datetime]) -> int:
    """Each challenge's timer, in its own transaction: the open ones, and those
    answered or ended that still hold a notice, timer or page to settle."""
    from core.auth.permissions import builtin_reader
    from core.platform.notices import send_notices
    from core.storage import case_merges
    from core.storage.models import CaseClosureInfo
    from core.storage.unit_of_work import unit_of_work

    try:  # each merged case's surviving case, as Needs you reads it
        with unit_of_work() as session:
            homes = case_merges.homes(case_merges.edges(session))
    except Exception:  # noqa: BLE001 - who to tell is not known without it
        logger.exception("merges not read: challenge timers skipped this tick")
        return 0
    with builtin_reader(), unit_of_work() as session:
        rows = session.execute(
            select(CaseClosureInfo.case_id, CaseClosureInfo.challenge).where(
                CaseClosureInfo.challenge.is_not(None)
            )
        ).all()
    followed = 0
    for case_id, state in rows:
        done = (
            not isinstance(state, dict) or state.get("answered") or state.get("ended")
        )
        if done and not (
            isinstance(state, dict)
            and any(state.get(k) for k in ("notices", "page", "timer_at", "waiting"))
        ):
            continue
        try:
            with builtin_reader(), unit_of_work() as session:
                sent = _tick_challenge(
                    session, case_id, interval, paging, previous, homes
                )
        except Exception:  # noqa: BLE001 - one case never stops the rest
            logger.exception("challenge timer on case %s not kept", case_id)
            continue
        if sent is not None:
            followed += 1
            send_notices(sent)
    return followed


def challenge_followup(session: Optional[Session], challenge: dict) -> Optional[dict]:
    """The read field of a challenge's follow-up: who was told, when the follow-up
    is due or went out, the page, and any failure. None before it has any."""
    if session is None or not any(
        k in challenge for k in ("timer_at", "told", "nobody", "followed", "page")
    ):
        return None
    from core.integrations.pagerduty.ready import paging_ready
    from core.orchestrator_settings import unclaimed_alarm_minutes

    live_one = not challenge.get("answered") and not challenge.get("ended")
    # A question told once has no follow-up to be due or to page.
    owed = _followup_owed(challenge) or bool(
        challenge.get("timer_at") or challenge.get("waiting")
    )
    followed = challenge.get("followed") or {}
    page = challenge.get("page") or {}
    stuck = [r for r in challenge.get("resolves") or [] if r.get("state") == "failed"]
    told = list(challenge.get("told") or [])
    names = dict(
        session.execute(
            select(User.principal_id, User.username).where(User.principal_id.in_(told))
        ).all()
    )
    return {
        "told": [names.get(p, "someone") for p in told],
        "told_at": _when(challenge.get("told_at")),
        "nobody": bool(challenge.get("nobody")),
        "no_lead": bool(challenge.get("no_lead")),
        "send_failed": int(challenge.get("send_failed") or 0),
        "due_at": (
            due_at(challenge, unclaimed_alarm_minutes(session)) if live_one else None
        ),
        "followed_up_at": _when(followed.get("at")),
        "followed_up_late": bool(followed.get("late")),
        "page": {"sending": "owed"}.get(page.get("state"), page.get("state")),
        "page_error": page.get("error") if page.get("state") == "failed" else None,
        "resolve_error": stuck[-1].get("error") if stuck else None,
        # Asked only while a follow-up is yet to come: it may read a secret.
        "paging_on": paging_ready() if live_one and owed and not followed else None,
    }
