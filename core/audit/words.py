"""What a trail entry was, in one short sentence (#3308).

The only place an action key becomes words: the Audit list and the case
Record tab both read ``sentence``. The actor is not in it; each screen names
the actor its own way. An action this table does not know reads as its key.
"""

from __future__ import annotations

from typing import Any, Callable, Mapping

from core.audit import trail


def _word(value: Any) -> str:
    return str(value or "").replace("_", " ").strip()


def _fields(names: Any) -> str:
    if not isinstance(names, (list, tuple)) or not names:
        return ""
    return ": " + ", ".join(_word(n) for n in names)


def _count(ids: Any, noun: str) -> str:
    n = len(ids) if isinstance(ids, (list, tuple)) else 0
    return f"{n} {noun}{'' if n == 1 else 's'}" if n else ""


def _readers(ids: Any, teams: Any = None) -> str:
    parts = [p for p in (_count(ids, "reader"), _count(teams, "team")) if p]
    return f" ({', '.join(parts)})" if parts else ""


def _config(p: Mapping[str, Any]) -> str:
    if p.get("config_key") == "declared.export":  # a read: nothing changed (#5813)
        return "Exported the settings as a declared directory"
    verb = {"create": "Added", "delete": "Removed"}.get(str(p.get("verb")), "Changed")
    key = p.get("config_key") or p.get("config_type")
    return f"{verb} setting {key}" if key else f"{verb} a setting"


def _approve(p: Mapping[str, Any]) -> str:
    if p.get(trail.OUTCOME) == trail.OUTCOME_DENIED:
        reason = " (four-eyes)" if p.get("reason") == "four_eyes" else ""
        return f"Was refused approving an action{reason}"
    return "Approved an action"


def _run_start(p: Mapping[str, Any]) -> str:
    role = _word(p.get("role"))
    return f"Started a {role} run" if role else "Started a run"


def _tool(verb: str) -> Callable[[Mapping[str, Any]], str]:
    return lambda p: f"{verb} {p['tool']}" if p.get("tool") else f"{verb} a tool"


def _sign_in_ended(p: Mapping[str, Any]) -> str:
    if p.get("end_reason") == "too_many_confirmations":
        return "Had a sign-in ended by three failed confirmations"
    # Whose it was is the entry's principal; the actor is named by the screen.
    own = p.get(trail.ACTOR) == p.get("principal")
    return "Ended one of their own sign-ins" if own else "Ended someone's sign-in"


_KEY_PURPOSES = {
    "signin": "sign-in",
    "run": "run-token",
    "reset": "reset-link",
    "setup": "first-run code",
    "mfa": "authenticator-secret",
    "pepper": "password-hash",
    "webauthn": "security-key-challenge",
    "sso": "single sign-on state",
    "identifier": "erased-identifier hash",
    "pseudonym": "pseudonym",
}


def _key_purpose(p: Mapping[str, Any]) -> str:
    return _KEY_PURPOSES.get(str(p.get("purpose")), "signing")


def _checkpoint(p: Mapping[str, Any]) -> str:
    point = p.get("checkpoint")
    seq = point.get("seq") if isinstance(point, Mapping) else None
    return f"Checkpoint at seq {seq}" if seq is not None else "Checkpoint"


def _upgrade(p: Mapping[str, Any]) -> str:
    to = f" to {p['to']}" if p.get("to") else ""
    outcome = p.get(trail.OUTCOME)
    if outcome == "refused":
        return f"The upgrade{to} was refused"
    if outcome == "failed":
        return f"The upgrade{to} failed"
    if p.get("from") and p.get("to"):
        return f"Upgraded from {p['from']} to {p['to']}"
    return f"Upgraded to {p['to']}" if p.get("to") else "Ran an upgrade"


def _case_history(p: Mapping[str, Any]) -> str:
    """A copied case_audit_logs row (0018_legacy_audit_copy)."""
    entity = _word(p.get("entity_type")) or "case"
    verb, field = str(p.get("verb") or ""), _word(p.get("field_name"))
    if verb == "attach":
        return f"Attached a file to the {entity}"
    done = {"create": "Created", "update": "Changed", "delete": "Deleted"}.get(verb)
    if done is None:
        return f"Recorded {_word(verb) or 'a change'} on the {entity}"
    return f"{done} {field} on the {entity}" if field else f"{done} the {entity}"


def _to(field: str) -> Callable[[Mapping[str, Any]], str]:
    def said(p: Mapping[str, Any]) -> str:
        value = _word(p.get(field)).capitalize()
        return f"Changed {field} to {value}" if value else f"Changed {field}"

    return said


def _assign(p: Mapping[str, Any]) -> str:
    return "Handed the case back" if p.get("unassigned") else "Assigned the case"


def _jira_intent(p: Mapping[str, Any]) -> str:
    project = p.get("project_key")
    if project:
        return f"Asked to push the case to Jira project {project}"
    return "Asked to push the case to Jira"


def _jira_status(p: Mapping[str, Any]) -> str:
    return (
        f"Moved {p.get('issue_key') or 'the issue'} in Jira from "
        f"{p.get('from_status') or 'no status'} to {p.get('to_status') or 'no status'}"
    )


def _jira_resolution(p: Mapping[str, Any]) -> str:
    text = (
        f"Resolved {p.get('issue_key') or 'the issue'} in Jira as "
        f"{p.get('resolution')}"
    )
    if p.get("outcome") == "disagrees":
        return (
            f"{text}, which maps to {p.get('category')}; the case stands as "
            f"{p.get('standing_category')}"
        )
    if p.get("outcome") == "unmapped":
        return f"{text}, which the resolution map does not name"
    return text


def _jira_outcome(p: Mapping[str, Any]) -> str:
    outcome = p.get(trail.OUTCOME)
    if outcome == trail.OUTCOME_DONE and p.get("issue_key"):
        text = f"Pushed the case to Jira as {p['issue_key']}"
        created, failed = p.get("subtasks_created"), p.get("subtasks_failed")
        extra = []
        if isinstance(created, int):
            extra.append(f"{created} subtask{'' if created == 1 else 's'} created")
        if isinstance(failed, int) and failed:
            extra.append(f"{failed} failed")
        return text + (f" ({', '.join(extra)})" if extra else "")
    if outcome == "refused remotely":
        return "Jira refused the push"
    if outcome == trail.OUTCOME_FAILED:
        return "The Jira push failed"
    return "Pushed the case to Jira"


def _opencti_intent(p: Mapping[str, Any]) -> str:
    report = p.get("report")
    return "Asked to send the case to OpenCTI" + (
        f" as report {report}" if report else ""
    )


def _opencti_outcome(p: Mapping[str, Any]) -> str:
    if p.get(trail.OUTCOME) == trail.OUTCOME_DONE:
        return f"Sent the case to OpenCTI as report {p.get('report') or ''}".rstrip()
    # Starts with a verb: the Record puts the actor in front and lowers the first letter.
    return "Could not send the case to OpenCTI" + (
        f": {p['error']}" if p.get("error") else ""
    )


def _ioc_export(p: Mapping[str, Any]) -> str:
    fmt = str(p.get("format") or "").upper()
    return (
        f"Exported the case's indicators as {fmt}, with real values"
        if fmt
        else ("Exported the case's indicators, with real values")
    )


def _finding_export(p: Mapping[str, Any]) -> str:
    n = p.get("rows")
    rows = f"{n} finding{'' if n == 1 else 's'}" if isinstance(n, int) else "findings"
    return f"Exported {rows} as CSV, with real values"


def _opencti_send(p: Mapping[str, Any]) -> str:
    n = p.get("indicators")
    count = f" with {n} indicator{'' if n == 1 else 's'}" if isinstance(n, int) else ""
    marking = f", marked {p['marking']}" if p.get("marking") else ""
    return f"Sent the case to OpenCTI{count}{marking}"


_SIGHTING_OP = {
    "create": ("create", "Created"),
    "patch": ("update", "Updated"),
    "delete": ("remove", "Removed"),
}


def _sighting(p: Mapping[str, Any], done: bool) -> str:
    verb, past = _SIGHTING_OP.get(str(p.get("op")), ("write", "Wrote"))
    of = f" of {p['stix_id']}" if p.get("stix_id") else ""
    n = p.get("count")
    count = f" (count {n})" if isinstance(n, int) and p.get("op") != "delete" else ""
    if not done:
        return f"Asked to {verb} the OpenCTI sighting{of}{count}"
    outcome = p.get(trail.OUTCOME)
    if outcome == trail.OUTCOME_DONE:
        return f"{past} the OpenCTI sighting{of}{count}"
    # Starts with a verb: the Record puts the actor in front.
    why = ": OpenCTI refused it" if outcome == "refused remotely" else ""
    return f"Could not {verb} the OpenCTI sighting{of}{why}"


def _elastic_intent(p: Mapping[str, Any]) -> str:
    status = _word(p.get("status"))
    if status:
        return f"Asked to set an Elastic alert to {status}"
    return "Asked to set an Elastic alert's status"


def _elastic_outcome(p: Mapping[str, Any]) -> str:
    outcome = p.get(trail.OUTCOME)
    status = _word(p.get("status"))
    if outcome == trail.OUTCOME_DONE:
        return (
            f"Set an Elastic alert to {status}"
            if status
            else "Set an Elastic alert's status"
        )
    if outcome == "refused remotely":
        return "Elastic refused the alert status"
    if outcome == trail.OUTCOME_FAILED:
        return "The Elastic alert status sync failed"
    return "Set an Elastic alert's status"


def _move(p: Mapping[str, Any]) -> str:
    source = str(p.get("from_team_name") or "").strip()
    dest = str(p.get("to_team_name") or "").strip()
    if source and dest:
        return f"Moved the case from {source} to {dest}"
    if dest:
        return f"Moved the case to {dest}"
    return "Moved the case"


def _reopen_team(p: Mapping[str, Any]) -> str:
    """A reopen, and the move onto the default team when its team was archived.

    Before #7003 the move was an entry of its own beside the reopen's status
    change (``automatic``), so it reads as the move, not a second reopen.
    """
    dest = str(p.get("to_team_name") or "").strip() or "the default team"
    if p.get("automatic"):
        return f"Moved the reopened case onto {dest}, team archived, automatic"
    if p.get("team_archived"):
        return f"Reopened the case onto {dest}, its team archived"
    return "Reopened the case"


def _authority_words(said: Any) -> str:
    """What let a model close (#7003), as a clause."""
    if not isinstance(said, Mapping):
        return "an authority not recorded"
    if said.get("setting") == "workflow":
        tier = str(said.get("tier") or "").capitalize()
        return f"workflow {said.get('workflow_id')}'s {tier} tier"
    return "the fleet's setting to act on reversible steps"


def _close(p: Mapping[str, Any]) -> str:
    """A close, with what it concluded and the open work it went over (#7151);
    a case created closed concluded nothing."""
    if p.get("from_case"):
        # An agent's conclusion corrected from another case (#7170).
        run = p.get("run_id") or "its run"
        return (
            f"Corrected from {p['from_case']} by {run}, on "
            f"{_authority_words(p.get('authority'))}: now {_word(p.get('category'))}"
        )
    if p.get("no_conclusion"):
        return "Closed the case with no conclusion"
    category = p.get("category")
    line = (
        f"Closed the case as {_word(category)}"
        if category and category != "unspecified"
        else "Closed the case"
    )
    over = held_words(p.get("closed_over") or [], CLOSED_OVER)
    if over:
        line += f", over {over}"
    if p.get("bulk_close"):
        line += ", closed together with other cases"
    return line + (" (local account)" if p.get("local_account") else "")


_ALARM_TOLD = {
    "owner": "its owner",
    "team": "its team",
    "leads": "the people who manage teams",
}
_ALARM_CHAT = {
    "open": "the alarm's opening",
    "followup": "the follow-up",
    "end": "the alarm's ending",
}
_ALARM_CHAT_OUTCOME = {
    "delivered": "Posted to chat",
    "not_delivered": "Could not post to chat",
    "off": "Posted nothing, as chat is off",
    "restricted": "Posted nothing to chat, as the case is restricted",
}
_ALARM_ENDED = {
    "claimed": "the case was claimed",
    "acknowledged": "its owner acknowledged it",
    "closed": "the case was closed",
    "cleared": "a later investigation cleared the case",
    "merged": "its case was merged into another case",
}


def _alarm(p: Mapping[str, Any]) -> str:
    """A confirmed attack's alarm (#7019). Who, by name, is beside the hash."""
    event = p.get("event")
    if event == "opened":
        return "Opened an alarm for a confirmed attack"
    if event == "evidence":
        return "Confirmed the attack again on new evidence"
    if event == "notified":
        told = _ALARM_TOLD.get(str(p.get("who")), "people")
        return f"Told {told} about the alarm"
    if event == "no_recipient":
        return "Could tell nobody about the alarm"
    if event in ("send_failed", "email_failed"):
        how = "by email " if event == "email_failed" else ""
        return f"Could not tell a person {how}about the alarm"
    if event == "moved":
        return (
            "Told the new team and the owner the case was taken from that "
            "the case moved and nobody has the attack"
        )
    if event == "merged_in":
        page = {
            "moved": ", and moved its PagerDuty page here",
            "resolved": ", and resolved its PagerDuty page, as this case has its own",
        }.get(str(p.get("page")), "")
        joined = "joined" if p.get("joined") else "became"
        return (
            f"An attack nobody had, on a case merged into this one, {joined} "
            f"this case's alarm{page}"
        )
    if event == "ended" and p.get("how") == "merged":
        return (
            f"Ended the alarm: its case was merged into {p.get('into')}, "
            "and the attack went on there"
        )
    if event == "ended":
        how = _ALARM_ENDED.get(str(p.get("how")), "")
        took = ", taking it from an owner who had not acknowledged it"
        return f"Ended the alarm{': ' + how if how else ''}" + (
            took if p.get("displaced") else ""
        )
    if event == "reopened":
        return "Reopened the alarm: whoever had the attack no longer does"
    if event == "reassigned":
        return "Gave the alarm to the case's new owner, or its team"
    # The follow-up (#7020).
    if event == "followed_up":
        late = (
            " late, as Vigil was not running when it fell due"
            if p.get("sent_late")
            else ""
        )
        return (
            f"Followed up{late}: nobody took the attack within "
            f"{p.get('minutes')} minutes, so its owner, team and SOC lead were told"
        )
    if event == "no_lead":
        return "Found no SOC lead to tell: nobody who manages teams reads the case"
    if event == "timer_started":
        return "Started the alarm's timer again: nobody current has the attack"
    if event == "timer_cancelled":
        return "Cancelled the alarm's timer: the timer was set to 0"
    if event == "not_paged":
        return "Paged nobody: PagerDuty paging is off"
    if event == "paged":
        again = f" after {p.get('tries')} tries" if p.get("tries") else ""
        return f"Paged PagerDuty about the attack{again}"
    if event == "page_failed":
        return "Could not page PagerDuty; Vigil keeps trying"
    if event == "resolved":
        again = f" after {p.get('tries')} tries" if p.get("tries") else ""
        return f"Resolved the earlier PagerDuty page{again}"
    if event == "resolve_failed":
        return "Could not resolve a PagerDuty page; Vigil keeps trying"
    if event == "chat":
        what = _ALARM_CHAT.get(str(p.get("slot")), "a message")
        said = _ALARM_CHAT_OUTCOME.get(str(p.get("outcome")), "Could not post to chat")
        return f"{said}: {what}"
    return "Updated the alarm"


def _need(p: Mapping[str, Any]) -> str:
    """A lesser alarm's notice (#7022). Who, by name, is beside the hash."""
    event = p.get("event")
    if event == "notified":
        told = _ALARM_TOLD.get(str(p.get("who")), "people")
        return f"Told {told} the case needs them"
    if event == "no_recipient":
        return "Could tell nobody the case needs them"
    if event in ("send_failed", "email_failed"):
        how = "by email " if event == "email_failed" else ""
        return f"Could not tell a person {how}the case needs them"
    return "Noted the case needs someone"


# Whose conclusion, by the stored close channel (closure.trust_word).
_CLOSER_OF = {"cookie": "a person's", "jira": "Jira's"}


_HELD_BY = {
    "run": "other runs",
    "step": "open steps",
    "failed_step": "failed steps",
    "containment": "containment in force",
    "alerts": "unread alerts",
    "keep_open": "a person's Keep open",
    "alarm": "an unclaimed confirmed attack",
    "unchecked": "what couldn't be checked",
}


# Public, for the counts on the Cases screen (core/cases/close_counts.py).
HELD_BY = _HELD_BY

# What a person's or outside caller's close went over: no run of its own (#7151).
CLOSED_OVER = {**_HELD_BY, "run": "live runs"}


def held_words(items: Any, words: Mapping[str, str] = _HELD_BY) -> str:
    """Kinds, or items carrying a ``kind``, as "other runs, open steps and unread alerts"."""
    kinds = sorted(
        {i.get("kind") if isinstance(i, Mapping) else i for i in items} - {None}
    )
    held = [words.get(k, _word(str(k))) for k in kinds]
    return ", ".join(held[:-1]) + f" and {held[-1]}" if len(held) > 1 else "".join(held)


def _close_held(p: Mapping[str, Any]) -> str:
    """An agent's close held as waiting (#7149); what held it is beside the hash."""
    said = held_words(p.get("held_by") or [])
    return "Waiting to close" + (f": held by {said}" if said else "")


def _close_refused(p: Mapping[str, Any]) -> str:
    """A run's close refused by a person's conclusion (#7115)."""
    stood = p.get("stood") if isinstance(p.get("stood"), Mapping) else {}
    was = _word(stood.get("category")) or "conclusion"
    over = (
        f"a challenge to a person's {was} is open"
        if p.get("challenge")
        else f"a person's {was} stood"
    )
    return f"Wanted to close as {_word(p.get('wanted')) or 'another'}, but {over}"


# The follow-up events of a challenge (#7142), all by the system: who, by name, is
# beside the hash. ``ended`` and ``answered`` are #7005's and #7006's, a person's.
CHALLENGE_FOLLOWUP_EVENTS = frozenset(
    {
        "told",
        "no_recipient",
        "send_failed",
        "email_failed",
        "followed_up",
        "no_lead",
        "timer_started",
        "timer_cancelled",
        "not_paged",
        "paged",
        "page_failed",
        "resolved",
        "resolve_failed",
        "silenced",
    }
)


def _challenge_followup(p: Mapping[str, Any]) -> str:
    event = p.get("event")
    if event == "told":
        return "Told the author, team and SOC lead about the challenge"
    if event == "no_recipient":
        return (
            "Could tell nobody the challenge has not been answered"
            if p.get("minutes")
            else "Could tell nobody about the challenge"
        )
    if event in ("send_failed", "email_failed"):
        how = "by email " if event == "email_failed" else ""
        return f"Could not tell a person {how}about the challenge"
    if event == "followed_up":
        late = (
            " late, as Vigil was not running when it fell due"
            if p.get("sent_late")
            else ""
        )
        return (
            f"Followed up{late}: nobody answered the challenge within "
            f"{p.get('minutes')} minutes, so its author, team and SOC lead were told"
        )
    if event == "no_lead":
        return "Found no SOC lead to tell: nobody who manages teams reads the case"
    if event == "timer_started":
        return "Started the challenge's timer"
    if event == "timer_cancelled":
        return "Cancelled the challenge's timer: the timer was set to 0"
    if event == "not_paged":
        return "Paged nobody: PagerDuty paging is off"
    if event in ("paged", "resolved"):
        again = f" after {p.get('tries')} tries" if p.get("tries") else ""
        return (
            f"Paged PagerDuty about the unanswered challenge{again}"
            if event == "paged"
            else f"Resolved the PagerDuty page for the challenge{again}"
        )
    if event == "page_failed":
        return "Could not page PagerDuty; Vigil keeps trying"
    if event == "resolve_failed":
        return "Could not resolve a PagerDuty page; Vigil keeps trying"
    # The challenge was answered or withdrawn: its notices are read, its page resolved.
    return "Stopped following up the challenge: " + (
        "a person answered it" if p.get("answered") else "it ended unanswered"
    )


def _challenge(p: Mapping[str, Any]) -> str:
    """An agent's challenge to a person's conclusion (#7005); its evidence is beside the hash."""
    if p.get("event") in CHALLENGE_FOLLOWUP_EVENTS:
        return _challenge_followup(p)
    would = _word(str(p.get("conclusion") or "")) or "otherwise"
    raised_from = p.get("from_case")
    if p.get("event") == "ended":
        # Ended with no answer (#7172).
        if p.get("reason") == "attack_gone":
            return (
                f"Ended the question: the attack it rested on no longer stands"
                f"{f', {raised_from} closed as no attack' if raised_from else ''}"
            )
        return "Ended the question, withdrawn: the conclusion was reopened"
    if p.get("event") == "answered" and raised_from:
        # Answered by a correction from another case (#7170).
        return (
            f"Answered the challenge: corrected from {raised_from}, "
            f"{_word(p.get('replaced')) or 'the conclusion'} to "
            f"{_word(p.get('category')) or 'another'}"
        )
    if raised_from:
        # Raised from another case: the case stays closed (#7170).
        if p.get("event") == "evidence":
            return (
                f"Added evidence from {raised_from} to the challenge: "
                f"it would conclude {would}"
            )
        stood = p.get("stood") if isinstance(p.get("stood"), Mapping) else {}
        whose = _CLOSER_OF.get(stood.get("channel"), "an agent's")
        was = _word(str(stood.get("category") or "")) or "conclusion"
        return f"Put {whose} {was} in question from {raised_from}: it would conclude {would}"
    if p.get("event") == "answered":
        # A person's answer (#7006): keep, change, or no longer holds.
        then = (
            ", and closed the case"
            if p.get("closed")
            else ", and reopened the case" if p.get("reopened") else ""
        )
        if p.get("answer") == "keep":
            return f"Answered an agent's challenge: kept the conclusion{then}"
        if p.get("answer") == "no_longer_holds":
            was = _word(p.get("replaced")) or "the conclusion"
            return f"Answered an agent's challenge: {was} no longer holds{then}"
        return (
            "Answered an agent's challenge: changed "
            f"{_word(p.get('replaced')) or 'the conclusion'} to "
            f"{_word(p.get('category')) or 'another'}{then}"
        )
    if p.get("event") == "evidence":
        return f"Added evidence to the challenge: it would conclude {would}" + (
            ", and reopened the case" if p.get("reopened") else ""
        )
    stood = p.get("stood")
    was = (
        f" {_word(str(stood.get('category')))}"
        if isinstance(stood, Mapping) and stood.get("category")
        else ""
    )
    return f"Challenged a person's{was or ' conclusion'}: it would conclude {would}" + (
        ", and reopened the case" if p.get("reopened") else ""
    )


def _findings(verb: str, key: str) -> Callable[[Mapping[str, Any]], str]:
    def said(p: Mapping[str, Any]) -> str:
        ids = p.get(key)
        n = len(ids) if isinstance(ids, list) else 0
        return f"{verb} {n} findings" if n > 1 else f"{verb} a finding"

    return said


def _investigation_log(p: Mapping[str, Any]) -> str:
    event = _word(p.get("event_type")) or "an event"
    inv = p.get("investigation_id")
    return f"Logged {event} on investigation {inv}" if inv else f"Logged {event}"


def _task_update(p: Mapping[str, Any]) -> str:
    status = _word(p.get("status"))
    said = f"Updated a task, now {status}" if status else "Updated a task"
    if p.get("unassigned"):
        return f"{said}, unassigned"
    if p.get("assignee") or p.get("assignee_unresolved"):
        moved = p.get("previous_assignee") or p.get("previous_assignee_unresolved")
        return f"{said}, {'reassigned' if moved else 'assigned'}"
    return said


def _link(p: Mapping[str, Any]) -> str:
    related, kind = p.get("related_case_id"), _word(p.get("relationship_type"))
    if not related:
        return "Linked the case to another"
    return f"Linked the case to {related}" + (f" ({kind})" if kind else "")


def _link_remove(p: Mapping[str, Any]) -> str:
    related, kind = p.get("related_case_id"), _word(p.get("relationship_type"))
    if not related:
        return "Removed a link to another case"
    return f"Removed the link to {related}" + (f" ({kind})" if kind else "")


def _merge(p: Mapping[str, Any]) -> str:
    moved = p.get("findings_moved")
    count = f", moving {moved} finding{'' if moved == 1 else 's'}"
    return (
        f"Merged {p.get('source_case_id') or 'a case'} into "
        f"{p.get('case_id') or 'this case'}" + (count if moved is not None else "")
    )


def _conclusion_chosen(p: Mapping[str, Any]) -> str:
    """A merging person's choice of what stands on the surviving case (#7168)."""
    source = p.get("source_case_id") or "the merged case"
    said = {
        "source": f"{source}'s, {_word(p.get('category')) or 'its conclusion'}",
        "target": "this case's own"
        + (f", {_word(p.get('category'))}" if p.get("category") else ""),
        "neither": "neither: this case's conclusion is cleared",
    }.get(p.get("choice"), "a conclusion")
    return f"Chose which conclusion stands after merging {source}: {said}"


def _sla_assign(p: Mapping[str, Any]) -> str:
    policy = p.get("sla_policy_id")
    return f"Assigned SLA policy {policy}" if policy else "Assigned an SLA policy"


def _settle(p: Mapping[str, Any]) -> str:
    kind = (
        p.get("kind") if p.get("kind") in ("recommendation", "approval") else "action"
    )
    # An ask that found its case already closed (#6965), not one the close settled.
    if p.get("arrived_after_close"):
        article = "an" if kind[0] in "aeiou" else "a"
        return f"Marked {article} {kind} not taken: it arrived after " + (
            f"{p['case_id']} closed" if p.get("case_id") else "the case closed"
        )
    return f"Marked an unanswered {kind} not taken when the case closed"


def _noise_mark(p: Mapping[str, Any]) -> str:
    return f"Marked {p.get('finding_id') or 'an alert'} as noise"


def _dismissal_undone(p: Mapping[str, Any]) -> str:
    """Whose dismissal an undo or a rescue ended (#7061)."""
    if p.get("undone_by_kind") == "agent":
        return f", an agent's dismissal (run {p.get('undone_run') or 'not recorded'})"
    if p.get("undone_by_kind"):
        return ", a person's dismissal"
    return ""


def _noise_clear(p: Mapping[str, Any]) -> str:
    return (
        f"Cleared the noise mark on {p.get('finding_id') or 'an alert'}"
        + _dismissal_undone(p)
    )


def _rescue(p: Mapping[str, Any]) -> str:
    return (
        f"Marked {p.get('finding_id') or 'an alert'} as real and queued it for investigation"
        + _dismissal_undone(p)
    )


def _dismiss(p: Mapping[str, Any]) -> str:
    permit = p.get("permitted")
    return (
        f"Dismissed {p.get('finding_id') or 'an alert'} as noise"
        f" (run {p.get('run_id') or 'not recorded'};"
        f" permitted by {permit.get('text') if isinstance(permit, Mapping) else 'not recorded'})"
    )


def _import(verb: str) -> Callable[[Mapping[str, Any]], str]:
    return lambda p: (
        f"{verb} history {p['import_id']}" if p.get("import_id") else f"{verb} history"
    )


def _note(verb: str) -> Callable[[Mapping[str, Any]], str]:
    return lambda p: (
        f"{verb} a note on {p['entity_key']}"
        if p.get("entity_key")
        else f"{verb} a note"
    )


def _exclusion_keys(p: Mapping[str, Any]) -> str:
    keys = p.get("entity_keys")
    if isinstance(keys, (list, tuple)) and keys:
        return ", ".join(str(k) for k in keys)
    return str(p.get("exclusion_id") or "an exclusion")


def _exclusion_created(p: Mapping[str, Any]) -> str:
    line = f"Created exclusion for {_exclusion_keys(p)}"
    if p.get("expires_at"):
        line += f" (until {p['expires_at']})"
    return line


def _exclusion_removed(p: Mapping[str, Any]) -> str:
    return f"Removed exclusion for {_exclusion_keys(p)}"


def _role(verb: str) -> Callable[[Mapping[str, Any]], str]:
    return lambda p: (
        f"{verb} role {p['role_id']}" if p.get("role_id") else f"{verb} a role"
    )


def _emulation(p: Mapping[str, Any]) -> str:
    parts = [
        f"{verb} {', '.join(p[key])}"
        for key, verb in (
            # Entries before #5315 also marked tools here.
            ("tools_added", "marked emulator"),
            ("tools_removed", "unmarked emulator"),
            ("hosts_added", "listed host"),
            ("hosts_removed", "removed host"),
            # The targets a weakness_test tool may test (#7380).
            ("targets_added", "listed test target"),
            ("targets_removed", "removed test target"),
        )
        if p.get(key)
    ]
    # Addresses findings may name a host by (#5369): {host: [address, ...]}.
    for key, verb, to in (
        ("addresses_added", "added address", "to"),
        ("addresses_removed", "removed address", "from"),
    ):
        if isinstance(p.get(key), dict):
            parts += [f"{verb} {', '.join(a)} {to} {h}" for h, a in p[key].items()]
    # The schedule (#6771): {field: [before, after]}.
    if isinstance(p.get("schedule"), dict):
        parts += [
            f"schedule {name} {before} → {after}"
            for name, (before, after) in p["schedule"].items()
        ]
    return "Emulators: " + "; ".join(parts) if parts else "Changed the emulators"


def _tool_bound(p: Mapping[str, Any]) -> str:
    tool = p.get("tool") or "a tool"
    after = p.get("binding_after")
    if not isinstance(after, dict):  # "shipped"
        return f"Put {tool} back on its shipped binding"
    if after.get("emulation") is True:
        return f"Bound {tool} as an emulator"
    if not after.get("capability"):
        return f"Bound {tool} to no capability"
    return f"Bound {tool} to {after['capability']}"


def _proof_export(p: Mapping[str, Any]) -> str:
    n = p.get("rule_count")
    if not p.get("kind"):
        return "Exported a proof card"
    return f"Exported a proof card ({p['kind']}, {n} {'rule' if n == 1 else 'rules'})"


def _skill(verb: str):
    def words(p: Mapping[str, Any]) -> str:
        name = f" {p['name']!r}" if p.get("name") else ""
        where = f" from {p['exported_from']}" if p.get("exported_from") else ""
        return f"{verb} the Detection Skill{name}{where}"

    return words


# Who needed the key is the entry's on_behalf_of, which the trail names when it is
# read; the sentence says what needed it and never prints an id.
def _proof_key(p: Mapping[str, Any]) -> str:
    made = {
        "export": " on a first export",
        "key_read": " when its public key was first read",
    }
    return "Made the proof card signing key" + made.get(p.get("made_by"), "")


def _staged(p: Mapping[str, Any]) -> str:
    rule = f"rule {p['rule_id']}" if p.get("rule_id") is not None else "a rule"
    version = f" v{p['version']}" if p.get("version") is not None else ""
    to = _word(p.get("to_stage")) or "a new stage"
    # A person's Revert sets a hold, a release lifts it; Vigil's moves leave it.
    held = p.get("hold")
    hold = " and held it there" if held is True else ""
    hold = " and released its hold" if held is False else hold
    if p.get("hold") is False and p.get("from_stage") == p.get("to_stage"):
        return f"Released the hold on {rule}{version} in {to}"
    if p.get("from_stage"):
        return f"Moved {rule}{version} from {_word(p['from_stage'])} to {to}{hold}"
    return f"Put {rule}{version} in {to}{hold}"


def _saved(p: Mapping[str, Any]) -> str:
    rule = f"rule {p['rule_id']}" if p.get("rule_id") is not None else "a rule"
    version = f" v{p['version']}" if p.get("version") is not None else ""
    language = f" ({_word(p['language'])} copy)" if p.get("language") else ""
    return f"Saved {rule}{version}{language}"


def _signed_in(p: Mapping[str, Any]) -> str:
    method = p.get("method")
    if method == "sso":
        return "Signed in through single sign-on"
    how = {
        "password": " with a password",
        "mfa": " with two-step sign-in",
        "mfa_step_down": " with an authenticator code while keys were unavailable",
        "recovery_step_down": " with a recovery code while keys were unavailable",
        "break_glass": " as a break-glass account",
    }.get(method, "")
    return "Signed in" + how


def _confirmed(p: Mapping[str, Any]) -> str:
    if p.get("strong"):
        return "Confirmed it's them with a password and a second step"
    how = {
        "password": " with their password",
        "code": " with a code",
        "key": " with a security key",
        "provider": " at their SSO provider",
    }.get(p.get("factor"), "")
    return "Confirmed it's them" + how


def _ingested(p: Mapping[str, Any]) -> str:
    collapsed = p.get("collapsed")
    total = collapsed.get("count") if isinstance(collapsed, Mapping) else None
    n = total if total is not None else p.get("count")
    found = f"{n} finding{'' if n == 1 else 's'}" if isinstance(n, int) else "findings"
    source = f" from {p['data_source']}" if p.get("data_source") else ""
    return f"Ingested {found}{source}" + (" within a minute" if total else "")


# Actions whose sentence already says the window's count.
_COUNTED = frozenset({"findings.ingested"})

_SAID: dict[str, str | Callable[[Mapping[str, Any]], str]] = {
    # Sign-in, account and credential (core/auth/trail_events.py and its callers)
    "auth.sign_in": _signed_in,
    "auth.sign_out": "Signed out",
    "auth.sign_in_ended": _sign_in_ended,
    "auth.confirmed": _confirmed,
    "auth.confirmation_failed": "Failed to confirm it's them",
    "auth.everyone_signed_out": "Signed everyone out",
    "auth.sign_in_failed": lambda p: "Failed to sign in"
    + (f": {_word(p['reason'])}" if p.get("reason") else ""),
    "auth.denied": lambda p: "Was refused"
    + (f" {p['attempted']}" if p.get("attempted") else ""),
    "sso.required_on": "Turned on Require single sign-on",
    "sso.required_off": lambda p: "Turned off Require single sign-on"
    + (f" from the host: {p['reason']}" if p.get("reason") else ""),
    "auth.password_changed": "Changed their password",
    "auth.password_reset": "Reset their password",
    "auth.mfa_enabled": "Turned on two-step sign-in",
    "auth.mfa_disabled": "Turned off two-step sign-in",
    "auth.recovery_codes_regenerated": "Made new recovery codes",
    "auth.authenticator_app_removed": "Removed their authenticator app",
    "auth.security_key_added": "Registered a security key",
    "auth.security_key_removed": "Removed a security key",
    "auth.mfa_recovered": "Signed in with a recovery code, which removed their methods",
    "auth.keys_adopted": "Adopted the signing and encryption key ring",
    "auth.key_rotated": lambda p: f"Rotated the {_key_purpose(p)} key",
    "auth.key_retired": lambda p: f"Retired the {_key_purpose(p)} key",
    "auth.key_ring_reset": "Replaced the key ring: a restore could not open it",
    "auth.key_ring_rewrapped": "Wrapped the key ring under this install's secret",
    "auth.wrapping_key_rotated": "Rotated the secret that wraps the key ring",
    "auth.wrapping_key_due": "The secret that wraps the key ring is due for rotation",
    "auth.wrapping_key_overdue": "The secret that wraps the key ring is overdue",
    "auth.key_rotation_failed": lambda p: f"Could not rotate the {_key_purpose(p)} key",
    "auth.key_rotation_recovered": lambda p: f"Rotated the late {_key_purpose(p)} key",
    "auth.mfa_reset_all": "Cleared every authenticator app",
    "auth.mfa_reset": lambda p: "Reset someone's two-step sign-in"
    + (" from the host" if p.get(trail.ACTOR) == trail.SYSTEM else ""),
    "user.unlocked": "Unlocked an account",
    "auth.locked": lambda p: "Locked an account"
    + (f" after {p['failures']} failed sign-ins" if p.get("failures") else "")
    + (f", until {p['until']}" if p.get("until") else ", until unlocked"),
    "auth.password_change_failed": "Failed to change their password: wrong current password",
    "reset.refused": lambda p: "Refused a password reset link"
    + (f": {_word(p['reason'])}" if p.get("reason") else ""),
    "notice.email_failed": lambda p: "A notice's email was not sent"
    + (f" ({_word(p['kind'])})" if p.get("kind") else "")
    + (f": {p['error']}" if p.get("error") else ""),
    "reset.sent": lambda p: {
        "self": "Asked for a password reset link",
        "signin": "Was sent to change a password at sign-in",
        "email": "Emailed someone a password reset link",
        "copy": "Copied a password reset link for someone",
        "host": "Issued a password reset link from the host",
    }.get(p.get("channel"), "Issued a password reset link"),
    "reset.revoked": lambda p: "Revoked a password reset link"
    + (
        {
            "replaced": " (replaced by a new link)",
            "password_changed": " (the password changed)",
            "email_changed": " (the email address changed)",
            "deactivated": " (the account was deactivated)",
        }.get(p.get("reason"), "")
    ),
    "reset.expired": "A password reset link expired unused",
    "email.sent": "Sent an email confirmation link",
    "email.confirmed": "Confirmed their email address",
    "email.revoked": lambda p: "Revoked an email confirmation link"
    + (
        {
            "replaced": " (replaced by a new link)",
            "email_changed": " (the email address changed)",
            "sso": " (the identity provider set the address)",
        }.get(p.get("reason"), "")
    ),
    "email.expired": "An email confirmation link expired unused",
    "auth.emergency_rotation": "Rotated keys with no overlap, in an emergency",
    "credential.minted": "Issued an API token",
    "oauth.client_registered": lambda p: "Registered an OAuth client"
    + (f" ({p['client_name']})" if p.get("client_name") else ""),
    "oauth.client_registration_refused": lambda p: "Refused an OAuth client's "
    + f"redirect URI {p.get('redirect_uri')}; allow it in {p.get('allow_in')}",
    "oauth.client_metadata_fetched": lambda p: "Fetched an OAuth client's "
    + "metadata document"
    + (f" ({p['client_name']})" if p.get("client_name") else ""),
    "oauth.client_metadata_refused": lambda p: "Refused an OAuth client's "
    + "metadata document"
    + (f": {p['reason']}" if p.get("reason") else ""),
    "oauth.consent_granted": "Approved an app's request to connect",
    "oauth.consent_denied": "Denied an app's request to connect",
    "oauth.grant_issued": "Connected an app",
    "oauth.refresh_reuse": "Ended an app's connection: an old refresh token "
    "was presented again",
    "credential.rotated": lambda p: "Rotated an API token"
    + (" (suspected compromise)" if p.get("compromised") else ""),
    "credential.revoked": lambda p: "Revoked an API token"
    + (f" ({p['reason']})" if p.get("reason") else ""),
    "credential.expired": "Refused an expired API token",
    "credential.refused": "Refused a token of an inactive account",
    "credential.expiry_set": "Set an API token to expire in 90 days",
    "auth.password_ended": "Ended Medic's password on its token's first use",
    "user.created": lambda p: "Created "
    + ("a service account" if p.get("service_account") else "an account")
    + {"sso": " through single sign-on", "invite": " from an invite"}.get(
        p.get("via"), ""
    ),
    "user.accountable_changed": "Reassigned a service account's accountable person",
    "user.updated": lambda p: "Updated an account" + _fields(p.get("changed")),
    "user.deleted": "Deleted an account",
    "user.disabled": "Disabled an account",
    "user.enabled": lambda p: "Enabled an account"
    + (" deactivated by directory sync in a window" if p.get("window_since") else ""),
    "user.removed_unused": "Removed a directory account nobody used and freed its names",
    "user.restored": "Restored a deleted account",
    "invite.sent": lambda p: "Invited someone"
    + (" by email" if p.get("channel") == "email" else " with a copied link"),
    "invite.accepted": "Accepted an invite and set up an account",
    "invite.revoked": lambda p: "Revoked an invite"
    + (
        {
            "replaced": " (replaced by a new link)",
            "sso": " (they signed in through SSO)",
            "erased": " (the account was erased)",
        }.get(p.get("reason"), "")
    ),
    "invite.expired": "An invite expired unused",
    "invite.failed": lambda p: "Failed to accept an invite"
    + (f": {_word(p['reason'])}" if p.get("reason") else ""),
    "user.role_changed": lambda p: "Changed an account's role"
    + (f" to {p['role_id']}" if p.get("role_id") else ""),
    "role.created": _role("Created"),
    "role.updated": _role("Changed"),
    "role.deleted": _role("Deleted"),
    "roles.revised": "Revised the built-in roles",
    "detections.proof_card_exported": _proof_export,
    "detections.proof_key_created": _proof_key,
    "detections.skill_exported": _skill("Exported"),
    "detections.skill_imported": _skill("Imported"),
    "skills.approved": lambda p: "Approved the skill"
    + (f" {p['name']!r}" if p.get("name") else "")
    + " for agents"
    + (f" despite a {_word(p['state'])} scan" if p.get("state") else ""),
    "detections.skill_import_refused": lambda p: "Refused a Detection Skill import"
    + (f": {p['reason']}" if p.get("reason") else ""),
    "autonomy.tool_classified": lambda p: f"Classed {p.get('tool') or 'a tool'} as "
    f"{_word(p.get('class_after')) or 'unclassified'}",
    "autonomy.tool_pinned": lambda p: f"Pinned {p.get('tool') or 'a tool'} to the "
    "definition its server lists now",
    "autonomy.tool_bound": _tool_bound,
    "autonomy.notice_failed": lambda p: "The notice that Vigil lowered "
    f"{p.get('workflow_id') or 'a workflow'} to Assist was not sent to every SOC lead",
    "autonomy.tool_withdrawn": lambda p: f"Withdrew {p.get('tool') or 'a tool'}: its "
    "definition no longer matches the one classified",
    "tools.classified": "Classed outside tools on upgrade",
    "source.credential_deleted": lambda p: f"Deleted {p.get('key') or 'a credential'} "
    f"of declared source {p.get('source') or 'unknown'}"
    + (f" ({p['reason']})" if p.get("reason") else ""),
    # Signing in to a remote MCP server (core/integrations/mcp/oauth_client.py)
    "mcp.oauth_connected": lambda p: f"Connected {p.get('server') or 'an MCP server'} "
    "by signing in with OAuth"
    + (f" (scopes: {p['scopes']})" if p.get("scopes") else ""),
    "mcp.oauth_renewal_failed": lambda p: "Could not renew the OAuth grant of "
    f"{p.get('server') or 'an MCP server'}"
    + (f" (HTTP {p['status']})" if p.get("status") else "")
    + "; the next read tries again",
    "mcp.oauth_refused": lambda p: f"{p.get('server') or 'An MCP server'} refused "
    "its OAuth grant; reads are held until an admin signs in again"
    + (f" ({p['reason']})" if p.get("reason") else ""),
    "mcp.oauth_disconnected": lambda p: "Disconnected the OAuth grant of "
    f"{p.get('server') or 'an MCP server'}"
    + (" and revoked it at the server" if p.get("revoked") else ""),
    "autonomy.emulation_changed": _emulation,
    "emulation.unlisted_host": lambda p: f"{p.get('tool') or 'An emulator'} reported steps "
    f"on hosts not listed for emulation: {', '.join(p.get('hosts') or []) or 'unknown'}",
    "weakness.unlisted_target": lambda p: f"{p.get('tool') or 'A weakness test'} "
    "reported weaknesses on targets not listed for weakness tests: "
    f"{', '.join(p.get('targets') or []) or 'unknown'}"
    + (f" (run {p['run_id']})" if p.get("run_id") else ""),
    "weakness.recorded": lambda p: f"Stored {p.get('proven') or 0} proven "
    f"weakness{'' if p.get('proven') == 1 else 'es'} of {p.get('target') or 'a target'} "
    f"from {p.get('tool') or 'a weakness test'}"
    + (f" (run {p['run_id']})" if p.get("run_id") else ""),
    # A weakness tested again, and a weakness's fix merged or resolved (#7383).
    "weakness.retested": lambda p: f"Retested weakness {p.get('weakness_id') or ''} "
    f"of {p.get('target') or 'a target'} with {p.get('tool') or 'a weakness test'}: "
    + (
        "the test could not be read, so it reads unknown"
        if p.get("state") == "unknown" and not p.get("outcome")
        else f"{'proven again' if p.get('outcome') == 'failed' else 'not proven'}, "
        f"it reads {p.get('state') or 'unchanged'}"
    )
    + (
        f" (was {p['before']})"
        if p.get("before") and p.get("before") != p.get("state")
        else ""
    )
    + (f" (run {p['run_id']})" if p.get("run_id") else ""),
    # A carried-out contain_workload tested with one emulated step (#7677).
    "containment.tested": lambda p: f"Tested the containment of "
    f"{p.get('workload') or 'a workload'} under {p.get('policy') or 'its policy'}: "
    f"{p.get('outcome') or 'unknown'}"
    + (f" ({p['reason']})" if p.get("reason") else "")
    + (f" (run {p['run_id']})" if p.get("run_id") else ""),
    "weakness.fixed": lambda p: f"Weakness {p.get('weakness_id') or ''} of "
    f"{p.get('target') or 'a target'} reads fixed: its fix "
    f"{p.get('where') or p.get('action_id') or ''} merged or resolved",
    "detections.rule_staged": _staged,
    # Engagements (core/detections/engagements.py)
    "engagement.recorded": lambda p: f"Recorded engagement {p.get('name') or ''}".strip(),
    "engagement.changed": lambda p: "Changed engagement"
    + _fields(list(p.get("changed") or {})),
    "engagement.ended": "Ended an engagement",
    "engagement.steps_imported": lambda p: f"Imported {p.get('taken') or 0} engagement "
    f"step{'' if p.get('taken') == 1 else 's'} ({p.get('set_aside') or 0} set aside, "
    f"{p.get('refused') or 0} refused)",
    "detections.proposal_rejected": lambda p: "Dismissed detection proposal"
    + (f" {p['proposal_id']}" if p.get("proposal_id") else "")
    + (f" for {p['technique']}" if p.get("technique") else ""),
    "detections.rule_saved": _saved,
    "detections.rule_approved": lambda p: "Approved"
    + (f" rule {p['rule_id']}" if p.get("rule_id") is not None else " a rule")
    + (f" v{p['version']}" if p.get("version") is not None else "")
    + " as coverage"
    + (f" ({_word(p['was'])} by the import check)" if p.get("was") else ""),
    "findings.ingested": _ingested,
    "findings.technique_confidence_cleared": lambda p: "Cleared technique confidence"
    + (f" on {p['rows_cleared']} findings" if p.get("rows_cleared") else ""),
    "threat_indicators.normalized": lambda p: "Normalised threat-feed indicators"
    + (f" ({p['rows_merged']} merged)" if p.get("rows_merged") else ""),
    # Config (core/storage/config_service.py)
    "config.change": _config,
    # Cases and approvals (core/cases/case_trail.py, agent_closure.py)
    "case.comment": "Commented on the case",
    "case.comment.update": "Edited a comment",
    "case.comment.delete": "Deleted a comment",
    "case.evidence": lambda p: (
        "Attached a file to the case"
        if p.get("file_hash_sha256")
        else "Added evidence to the case"
    ),
    "case.evidence.custody": "Added to an evidence item's chain of custody",
    "case.ioc": lambda p: "Added an indicator to the case"
    + (f" ({_word(p['ioc_type'])})" if p.get("ioc_type") else ""),
    "case.ioc.bulk": lambda p: (
        f"Added {p['count']} indicator{'' if p['count'] == 1 else 's'} to the case"
        if isinstance(p.get("count"), int)
        else "Added indicators to the case"
    ),
    "case.ioc.false_positive": lambda p: "Marked an indicator on the case a false positive"
    + (f" ({_word(p['ioc_type'])})" if p.get("ioc_type") else ""),
    "case.ioc.false_positive.clear": lambda p: "Cleared the false-positive mark on an indicator"
    + (f" ({_word(p['ioc_type'])})" if p.get("ioc_type") else ""),
    "case.indicator.confirm": "Confirmed a feed indicator was really seen on the case",
    "case.indicator.withdraw": "Withdrew the confirmation that a feed indicator was seen",
    "case.watcher.add": "Added a watcher to the case",
    "case.watcher.remove": "Removed a watcher from the case",
    "case.escalate": "Escalated the case",
    "case.close": _close,
    "case.create": "Opened the case",
    "team.created": "Created a team",
    "team.renamed": "Renamed a team",
    "team.archived": "Archived a team",
    "team.unarchived": "Brought a team back",
    "team.member_added": "Added a person to a team",
    "team.member_removed": "Removed a person from a team",
    "team.join_skipped": lambda p: (
        "Skipped a team join: the person who saved the mapping can't "
        "read every restricted case that names the team"
        if p.get("via") == "directory"
        else "Skipped a team join an invite named: its issuer can't "
        "read every restricted case naming the team"
    ),
    "team.join_defaulted": lambda p: (
        "Put a person on the default team: every mapped team join was skipped"
        if p.get("via") == "directory"
        else "Put a person on the default team: every team their invite named was skipped"
    ),
    "directory.mapping_saved": "Saved the directory group mapping",
    "directory.role_skipped": lambda p: "Left a role unchanged"
    + (
        ": it would leave no one who can manage roles"
        if p.get("reason") == "last_manager"
        else (
            ": the mapping's author can't grant it"
            if p.get("reason") == "cannot_assign"
            else ""
        )
    ),
    "directory.group_refused": "Refused a group push with no externalId",
    "directory.group_unknown": "Skipped a group a user push named, because that group has not been pushed",
    "directory.member_skipped": "Skipped a group member who is not an account here",
    "directory.collision": "Refused a pushed person whose username or email is in use or reserved",
    "directory.linked": "Linked a waiting pushed person to an existing account",
    "teams.placed": lambda p: (
        "Created the default team, joined "
        f"{p.get('people_joined', 0)} people and placed "
        f"{p.get('cases_placed', 0)} cases"
    ),
    "case.status": _to("status"),
    "case.priority": _to("priority"),
    "case.assign": _assign,
    "case.move": _move,
    "case.claim": "Claimed the case",
    "case.escalation": lambda p: (
        "Handed the case back, as a person with identities hidden"
        if p.get("unassigned")
        else "Handed the case to another person, as a person with identities hidden"
    ),
    "case.acknowledge": lambda p: "Acknowledged the case"
    + (", after it was overdue" if p.get("overdue") else ""),
    "case.handoff.overdue": lambda p: "Noted a handoff not acknowledged in time"
    + (
        ", and told the person who handed it over"
        if p.get("outcome") == "notified"
        else ": the person who handed it over could not be told"
    ),
    "case.alarm": _alarm,
    "case.need": _need,
    "case.reopen": _reopen_team,
    "case.challenge": _challenge,
    "case.close.held": _close_held,
    "case.close.refused": _close_refused,
    # A person's answer to a waiting close (#7152).
    "case.close.keep_open": "Kept the case open: an agent's close now waits for a "
    "person until a new alert arrives",
    "case.edit": lambda p: "Edited the case" + _fields(p.get("changed")),
    "case.findings.link": _findings("Linked", "linked"),
    "case.findings.unlink": _findings("Unlinked", "unlinked"),
    "case.journal": "Added to the journal",
    "case.resolution_step": "Added a resolution step",
    "case.jira.intent": _jira_intent,
    "case.jira.outcome": _jira_outcome,
    "case.jira.status": _jira_status,
    "case.jira.resolution": _jira_resolution,
    "case.opencti.intent": _opencti_intent,
    "case.opencti.outcome": _opencti_outcome,
    "case.opencti.send": _opencti_send,
    "case.ioc.export": _ioc_export,
    "opencti.sighting.intent": lambda p: _sighting(p, False),
    "opencti.sighting.outcome": lambda p: _sighting(p, True),
    "elastic.alert.intent": _elastic_intent,
    "elastic.alert.outcome": _elastic_outcome,
    "case.delete": "Deleted the case",
    "case.purge": lambda p: "Deleted every case"
    + (f" ({p['count']})" if p.get("count") else "")
    + (
        f"; {p['kept']} restricted case{'' if p['kept'] == 1 else 's'} kept"
        if isinstance(p.get("kept"), int) and p["kept"]
        else ""
    ),
    "case.restrict": lambda p: "Restricted the case"
    + _readers(p.get("readers"), p.get("teams")),
    "case.readers.add": lambda p: "Added readers"
    + _readers(p.get("added"), p.get("added_teams")),
    "case.readers.remove": lambda p: "Removed readers"
    + _readers(p.get("removed"), p.get("removed_teams")),
    "case.unrestrict": lambda p: "Lifted the case's restriction"
    + _readers(p.get("readers"), p.get("teams")),
    "case.task": "Added a task",
    "case.task.update": _task_update,
    "case.link": _link,
    "case.link.remove": _link_remove,
    "case.merge": _merge,
    "case.conclusion.chosen": _conclusion_chosen,
    "case.sla.assign": _sla_assign,
    "case.sla.pause": "Paused the SLA",
    "case.sla.resume": "Resumed the SLA",
    "approval.approve": _approve,
    "approval.accept": "Accepted an action; Vigil did not carry it out",
    "approval.reject": lambda p: "Rejected an action"
    + (" through chat" if p.get("via") == "chat" else ""),
    "approval.release": "Released an action the stop was holding",
    "approval.interrupted": "Found an action had no recorded answer; ran it again",
    "approval.settle": _settle,
    "approval.not_taken": "Marked an unanswered action not taken",
    "approval.asked_again": "Asked an action again on a reopen",
    "approval.request": lambda p: "Asked for approval"
    + (f" of {_word(p['action_type'])}" if p.get("action_type") else ""),
    trail.ACTION_FINDING_NOISE_MARK: _noise_mark,
    trail.ACTION_FINDING_NOISE_CLEAR: _noise_clear,
    trail.ACTION_FINDING_RESCUE: _rescue,
    trail.ACTION_FINDING_DISMISS: _dismiss,
    trail.ACTION_FINDING_EXPORT: _finding_export,
    trail.ACTION_FINDING_EXCLUSION_CREATED: _exclusion_created,
    trail.ACTION_FINDING_EXCLUSION_REMOVED: _exclusion_removed,
    # The site proposal (core/site_proposal.py)
    "site.proposal.save": "Saved a site proposal",
    "site.proposal.discard": "Discarded a site proposal",
    "site.proposal.refresh": "Started a site refresh",
    # Analyst notes on an entity (core/memory/notes.py)
    "memory.note.written": _note("Wrote"),
    "memory.note.withdrawn": _note("Withdrew"),
    # Imported history (core/memory/imported_history.py)
    "memory.import.written": _import("Imported"),
    "memory.import.deleted": _import("Deleted"),
    "memory.ledgers.erased": lambda p: "Erased re-decision ledgers"
    + (f" of {p['import_id']}" if p.get("import_id") else ""),
    # Old audit stores copied on upgrade (0018_legacy_audit_copy)
    "case.history": _case_history,
    "investigation.log": _investigation_log,
    "audit.legacy_dropped": "Dropped the old audit stores on upgrade",
    # Agents (core/agents/attribution.py)
    "agent.run.start": _run_start,
    "agent.tool.intent": _tool("Asked to call"),
    "agent.tool.outcome": _tool("Called"),
    "agent.run.resume": "Resumed a run after a decision",
    "agent.conclusion": "Concluded a run",
    "agent.outcome": lambda p: "Ended a run"
    + (f": {_word(p['outcome'])}" if p.get("outcome") else ""),
    "agent.directive": lambda p: "Gave a run a directive"
    + (f" ({_word(p['kind'])})" if p.get("kind") else ""),
    # A run's held challenge to another case, dropped at its end (#7170).
    "agent.challenge_dropped": lambda p: "Dropped a held challenge"
    + (f" to {p['challenged_case']}" if p.get("challenged_case") else "")
    + (f": {p['reason']}" if p.get("reason") else ""),
    "agent.close_sweep": lambda p: f"Stopped {p.get('stopped', 0)} runs left"
    " going on cases closed before the upgrade",
    # The trail itself (core/audit/)
    trail.ACTION_CHECKPOINT: _checkpoint,
    trail.ACTION_EXPORT: "Exported the trail",
    trail.ACTION_RESTORE: "Restored from a backup",
    trail.ACTION_RETENTION: lambda p: (
        f"Set retention to {p['days']} days"
        if p.get("days")
        else "Set the retention period"
    ),
    trail.ACTION_ERASURE: "Erased a principal's details",
    "auth.identifier_reservations_dropped": lambda p: (
        f"Dropped {p.get('count')} reserved sign-in names"
        f" ({_word(p['reason']) if p.get('reason') else 'expired'})"
    ),
    "audit.feed.failed": lambda p: (
        "The audit webhook failed"
        if p.get("destination") == "webhook"
        else "The audit feed failed"
    ),
    "audit.feed.recovered": lambda p: (
        "The audit webhook recovered"
        if p.get("destination") == "webhook"
        else "The audit feed recovered"
    ),
    "upgrade.run": _upgrade,
}


def sentence(payload: Any) -> str:
    """One entry's payload as a sentence; an unknown action is its key."""
    p = payload if isinstance(payload, Mapping) else {}
    action = str(p.get(trail.ACTION) or "")
    said = _SAID.get(action)
    try:
        text = said(p) if callable(said) else said
    except Exception:  # noqa: BLE001 - an odd payload still reads as its key
        text = None
    text = text or action or "—"
    collapsed = p.get("collapsed")
    if (
        isinstance(collapsed, Mapping)
        and collapsed.get("count")
        and action not in _COUNTED
    ):
        text += f" ({collapsed['count']} times)"
    return text
