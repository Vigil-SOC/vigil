"""Case Workflow Service - closes, reopens and merges cases."""

import logging
import secrets
from contextlib import contextmanager
from typing import List, Optional

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, object_session
from sqlalchemy.orm.attributes import flag_modified

from core.cases import case_readers, case_trail, elastic_alert_sync, merge_refusal
from core.cases.agent_closure import (
    activity_actor,
    actor_identity,
    close_channel,
    closer_is_person,
    closing_person,
    closing_run,
    current_credential_id,
    own_agent,
    record_close,
)
from core.cases.assignee import OwnerNotCurrent, owner_reads_case, require_current_owner
from core.cases.case_collaboration_service import remove_watchers_who_cannot_read
from core.cases.case_handoff import (
    note_owner,
    owner_on_team,
    record_reopen,
    require_merge_source,
)
from core.cases.case_notification_service import may_receive, principal_of
from core.cases.case_status import CLOSED, StatusChange, record_status_change
from core.cases.closure import (
    ANSWER_CHANGE,
    ANSWER_KEEP,
    ANSWER_NO_LONGER_HOLDS,
    CAUSE_CATEGORIES,
    CHANNEL_AGENT,
    CHANNEL_COOKIE,
    CHANNEL_JIRA,
    ENDED_ATTACK_GONE,
    ENDED_REOPENED,
    KIND_RUN,
    REASON_GIVEN,
    REASON_NONE,
    ChallengeOpen,
    ChallengeRefused,
    ClosureCategory,
    ConclusionStands,
    MergedConclusionStands,
    MergeHeld,
    api_category,
    closed_by_person,
    closer_kind,
    closure_says_real,
    conclusion_author,
    exact_outcome,
    false_positive_cause_value,
    open_challenge,
    person_concluded,
    same_conclusion,
    says_false,
    trust_word,
)
from core.cases.closure_block import append_closure_block
from core.exceptions import (
    ChallengeAnswerRefused,
    ConclusionChoiceNeeded,
    NotFoundError,
    SOCError,
)
from core.findings import dismissal_samples
from core.storage.models import Case, CaseTask, User, case_findings
from core.storage.service import (
    DECISION,
    EDIT,
    OPEN,
    append_to_case,
    case_for_write,
    closed_refusal,
    merged_home,
    readable_home,
)
from core.storage.shared_ioc_repository import reconcile_case_safely
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

# A close that did not mention the cause. Distinct from an explicit null,
# which clears one a false-positive close had stored.
_CAUSE_OMITTED = object()

logger = logging.getLogger(__name__)

# unknown sits below low: a rated Case keeps its rating when merged with an
# unrated one, and two unrated Cases stay unknown. Names the ranker would
# also call unknown rank the same, so list.index cannot throw.
_MERGE_PRIORITY_RANK = {
    "unknown": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def preferred_merge_priority(target: str, source: str) -> str:
    """The higher-rated of two Case priorities. Unrecognized names rank as unknown."""
    if _MERGE_PRIORITY_RANK.get(source, 0) > _MERGE_PRIORITY_RANK.get(target, 0):
        return source
    return target


def _review_after_merge(session: Session, target: Case, activity: dict) -> None:
    """Queue one look at the whole target after every merge, however few alerts
    moved, and say so on ``activity``: a run from before the merge cannot close
    or rename the case (#7078), so the look re-reads it. The volume rule does not
    apply to a merge. Never raises: in a savepoint, so a failure leaves the merge
    to commit."""
    from core.storage.intake_queue import intake_severity_band, queue_case_review

    case_id = target.case_id
    try:
        with session.begin_nested():
            inserted, _ = queue_case_review(
                session,
                case_id,
                activity["details"]["finding_ids"],
                intake_severity_band(None, priority=target.priority),
            )
    except Exception:
        logger.exception(
            "Case %s was merged but its review could not be queued", case_id
        )
        return
    why = "a merge always queues one look at the whole case"
    activity["description"] += (
        f"; queued a review ({why})"
        if inserted
        else f"; added to the queued review ({why})"
    )
    activity["details"]["review_queued"] = why
    activity["details"]["review_queued_at"] = utcnow().isoformat() + "Z"
    flag_modified(target, "activities")


class MergePartFailed(SOCError):
    """A part of a merge could not move, so none of it did.

    A 409, so the message reaches the caller: it names the part."""

    status_code = 409

    def __init__(self, part: str):
        super().__init__(
            f"The merge could not move the case's {part}, so nothing was merged.",
            "MERGE_PART_FAILED",
        )


@contextmanager
def _moving(part: str):
    """Whatever fails inside names ``part`` and fails the whole merge."""
    try:
        yield
    except SOCError:
        raise
    except Exception as exc:
        raise MergePartFailed(part) from exc


def _labelled(entries: Optional[list], case_id: str) -> list:
    """Copies of ``entries`` naming ``case_id`` as where each came from. One that
    already names a case keeps it (the first case named stays), and the
    originals are untouched: the merged-away case keeps its own history."""
    return [
        (
            {**e, "from_case_id": e.get("from_case_id") or case_id}
            if isinstance(e, dict)
            else e
        )
        for e in entries or []
    ]


def _conclusion(session: Session, closure) -> Optional[dict]:
    """A case's standing conclusion as the merge records it, or None."""
    if closure is None:
        return None
    return {
        "category": closure.closure_category,
        "closed_by": conclusion_author(closure),
        "closed_at": closure.closed_at.isoformat() + "Z" if closure.closed_at else None,
        "reason": closure.standing_reason,
        "person_concluded": person_concluded(session, closure),
    }


def _concluded_category(closure) -> Optional[str]:
    """The conclusion standing on a closure row; unspecified is none."""
    if closure is None or closure.closure_category == ClosureCategory.UNSPECIFIED.value:
        return None
    return closure.closure_category


def _open_challenge_view(challenge: Optional[dict]) -> Optional[dict]:
    """An open challenge as a merge's refusal shows it (#7168)."""
    if not challenge:
        return None
    return {
        "conclusion": challenge.get("conclusion"),
        "raised_at": challenge.get("raised_at"),
        "stood_category": (challenge.get("stood") or {}).get("category"),
        "evidence": [
            piece.get("text")
            for piece in challenge.get("evidence") or []
            if isinstance(piece, dict) and piece.get("text")
        ][:3],
    }


def _carried_owner(session: Session, source: Case, target: Case) -> dict:
    """Whether the source's owner takes the target, and why not when they can't.

    Only an open source's owner, and only for an open, unowned target. Judged
    without refusing: a miss leaves the target unowned and the merge goes on.
    """
    owner = (source.assignee or "").strip()
    if not owner:
        return {"carried": None}
    held = (target.assignee or "").strip()
    if source.status == "closed" or target.status == "closed" or held:
        return {"carried": None, "from": owner, **({"kept": held} if held else {})}
    try:
        require_current_owner(session, owner, is_open=True)
    except OwnerNotCurrent:
        why = "is no longer an active account"
    else:
        if not owner_on_team(session, owner, target.team_id):
            why = "is not a member of this case's team"
        elif not owner_reads_case(session, target, owner):
            why = "cannot read this case"
        else:
            return {"carried": owner, "from": owner}
    return {"carried": None, "from": owner, "reason": f"{owner} {why}"}


def _carry_leftovers(
    session: Session, source: Case, target: Case, owner: dict, activity: dict
) -> None:
    """What the merge used to leave on the source, onto the target (the source
    keeps its own copies): finding removals, related-case links, watchers and
    the owner. The ids go in ``activity``'s details. A ``merged_into`` link is
    never moved: the evidence directories of earlier merges follow those rows."""
    from core.cases import case_alarm
    from core.storage.models import CaseFindingRemoval, CaseRelationship, CaseWatcher

    details = activity["details"]
    source_id, target_id = source.case_id, target.case_id

    with _moving("finding removals"):
        # The target can't hold an alert and record it as removed.
        held = {f.finding_id for f in target.findings}
        held.update(
            session.scalars(
                select(CaseFindingRemoval.finding_id).where(
                    CaseFindingRemoval.case_id == target_id
                )
            )
        )
        removed = []
        for row in session.scalars(
            select(CaseFindingRemoval).where(CaseFindingRemoval.case_id == source_id)
        ).all():
            if row.finding_id not in held:
                session.add(
                    CaseFindingRemoval(
                        case_id=target_id,
                        finding_id=row.finding_id,
                        removed_at=row.removed_at,
                    )
                )
                removed.append(row.finding_id)
        details["removed_finding_ids"] = removed
        session.flush()  # a failed write names its own part

    with _moving("related-case links"):
        pair = {source_id, target_id}
        links = session.scalars(
            select(CaseRelationship).where(
                CaseRelationship.relationship_type != "merged_into",
                or_(
                    CaseRelationship.case_id.in_(pair),
                    CaseRelationship.related_case_id.in_(pair),
                ),
            )
        ).all()
        # A two-way link is stored as a row each way, so each is judged as stored.
        seen = {
            (r.case_id, r.related_case_id, r.relationship_type)
            for r in links
            if source_id not in (r.case_id, r.related_case_id)
        }
        moved = []
        for r in links:
            # A removed link stays on the merged-away case with its reason; one
            # on the target holds there, as seen above (#7594).
            if source_id not in (r.case_id, r.related_case_id) or r.removed_at:
                continue
            ends = [
                target_id if c == source_id else c
                for c in (r.case_id, r.related_case_id)
            ]
            key = (*ends, r.relationship_type)
            if ends[0] == ends[1] or key in seen:
                continue  # it would link the target to itself, or repeat a link
            seen.add(key)
            r.case_id, r.related_case_id = ends
            moved.append(r.relationship_id)
        details["relationship_ids"] = moved
        session.flush()

    with _moving("watchers"):
        # A watcher is a username or an account id: one person is one watcher.
        def person(name: str) -> str:
            return principal_of(session, name) or name

        have = {
            person(n)
            for n in session.scalars(
                select(CaseWatcher.user_id).where(CaseWatcher.case_id == target_id)
            )
        }
        wanted = {
            w.user_id: w.notification_preferences or {}
            for w in session.scalars(
                select(CaseWatcher).where(CaseWatcher.case_id == source_id)
            )
        }
        name = (source.assignee or "").strip()
        # An owner who doesn't take the case watches it, when it has an owner
        # or one of the two cases is done.
        if (
            name
            and not owner.get("carried")
            and (owner.get("kept") or "closed" in (source.status, target.status))
        ):
            wanted.setdefault(name, {})
        # Only those who can read the target are added to it.
        added = []
        for n in wanted:
            if person(n) not in have and may_receive(session, target, n):
                have.add(person(n))
                added.append(n)
        for n in added:
            session.add(
                CaseWatcher(
                    case_id=target_id, user_id=n, notification_preferences=wanted[n]
                )
            )
        session.flush()
        # Whoever the move left unable to read the target goes again.
        gone = remove_watchers_who_cannot_read(session, target)
        details["watchers_added"] = [n for n in added if n not in gone]

    with _moving("owner"):
        details["owner"] = owner
        if owner.get("carried"):
            new = owner["carried"]
            target.assignee = new
            # Told as for any assignment, after the commit. No case.assign or
            # assignee update entry: the carried owner took no alarm.
            note_owner(session, case_id=target_id, previous=None, new=new, audit=False)
            case_alarm.on_owner_change(session, target_id, None, new)
            activity["description"] += f"; {new} took the case from {source_id}"
        elif owner.get("reason"):
            activity["description"] += f"; left unowned: {owner['reason']}"


def _tell_moved_runs(source_case_id: str, target_case_id: str, actor: str) -> None:
    """One ``note`` to each live run the merge moved: it carries on, on the
    target (#7105). Never raises: a note not sent leaves the merge made."""
    from core.agents.directives import enqueue_directive
    from core.cases.case_access import live_run_homes

    try:
        with unit_of_work() as session:
            moved = [
                run_id
                for run_id, home in live_run_homes(session).items()
                if home.home == target_case_id and source_case_id in home.moved_from
            ]
    except Exception:
        logger.exception("could not find the runs merging %s moved", source_case_id)
        return
    body = (
        f"Case {source_case_id} was merged into {target_case_id}. Carry on: this "
        f"run now works {target_case_id}, and a call naming {source_case_id} "
        f"goes to {target_case_id}."
    )
    for run_id in moved:
        try:
            with unit_of_work() as session:
                enqueue_directive(session, run_id, "note", body, actor)
        except Exception:
            logger.exception("run %s was not told of the merge", run_id)


def close_authority_now(run_id: Optional[str] = None) -> Optional[dict]:
    """What let this model close: the run's workflow tier, or the fleet's (#7003)."""
    from core.cases.agent_closure import run_agent
    from core.response.ceiling import close_authority

    return close_authority(run_id or run_agent()[1])


def _stored_close(session: Session, closure) -> dict:
    """A stored close for a trail entry: category, channel, the run that closed it
    (so a reader can tell a run from an unrecorded closer, #7154), time, and the closer
    only as a principal id. A stored closer that is text may be a name, which
    the hash must never hold, so it is marked unresolved instead."""
    from core.storage.models import Principal

    resolved = bool(closure.closed_by) and (
        session.get(Principal, closure.closed_by) is not None
    )
    return {
        "category": closure.closure_category,
        "channel": closure.close_channel,
        "closed_by_run_id": closure.closed_by_run_id,
        "closed_at": closure.closed_at.isoformat() if closure.closed_at else None,
        **(
            {"closed_by": closure.closed_by}
            if resolved
            else {"closed_by_unresolved": True}
        ),
    }


def _merged_stood(session: Session, came: dict) -> dict:
    """A merged-in person's conclusion an outside caller's close contradicted, for
    its entry (#7168): the closer as a principal only, as ``_stored_close``."""
    principal = principal_of(session, came.get("closed_by") or "")
    return {
        "category": came.get("category"),
        "closed_at": came.get("closed_at"),
        "from_case": came["case_id"],
        **({"closed_by": principal} if principal else {"closed_by_unresolved": True}),
    }


def standing_conclusion(session: Session, case_id: str) -> Optional[dict]:
    """A person's conclusion standing on the case, as callers report it (#7004)."""
    from core.storage.models import CaseClosureInfo

    closure = session.get(CaseClosureInfo, case_id)
    if not person_concluded(session, closure):
        return None
    # The old word callers read, beside the exact outcome (#7007).
    return {
        "closure_category": api_category(closure.closure_category),
        "outcome": exact_outcome(closure.closure_category),
        "closed_by": conclusion_author(closure),
    }


def merged_into(session: Session, case_id: str) -> Optional[str]:
    """The case this one was merged into, if any."""
    from core.storage.models import CaseRelationship

    return session.scalars(
        select(CaseRelationship.related_case_id).where(
            CaseRelationship.case_id == case_id,
            CaseRelationship.relationship_type == "merged_into",
        )
    ).first()


def _said(*texts: Optional[str]) -> Optional[str]:
    return next((t.strip() for t in texts if t and t.strip()), None)


def _challenge_to_answer(closure, raised_at: Optional[str]) -> dict:
    """The open challenge an answer names (#7006). Raises a 409 carrying the
    answer that stands when it was answered already, or is not the one named."""
    challenge = getattr(closure, "challenge", None)
    if not isinstance(challenge, dict):
        raise ChallengeAnswerRefused(
            "There is no challenge on this case to answer. Nothing was changed.",
            "no_challenge",
            409,
        )
    answered = challenge.get("answered")
    if answered:
        from core.cases.case_state import answer_view

        raise ChallengeAnswerRefused(
            "Someone already answered this challenge; their answer is below. "
            "Nothing was changed.",
            "challenge_answered",
            409,
            answer=answer_view(object_session(closure), answered),
        )
    if challenge.get("ended"):
        raise ChallengeAnswerRefused(
            "This challenge has ended, so there is nothing to answer: reload the "
            "case to see how it ended. Nothing was changed.",
            "challenge_ended",
            409,
        )
    if raised_at is not None and raised_at != challenge.get("raised_at"):
        raise ChallengeAnswerRefused(
            "The challenge on this case is not the one you answered: reload the "
            "case to see it. Nothing was changed.",
            "challenge_changed",
            409,
        )
    return challenge


def _seen_evidence(
    current: Optional[dict],
    closure,
    finding_ids: List[str],
    from_case: Optional[str] = None,
) -> set:
    """What answered challenges cited, raising ``no_new_evidence`` when this one
    cites nothing else (D19, #7006). The case that raised an answered one counts
    as cited, and so does this one's raising case (#7170, decision 8)."""
    prior = (
        closure.challenge
        if current is None and isinstance(closure.challenge, dict)
        else None
    )
    answered = prior if prior and prior.get("answered") else None
    # One that ended unanswered keeps what answered ones before it cited (#7172).
    if not answered and prior and prior.get("seen_ids"):
        answered = {"seen_ids": prior["seen_ids"]}
    if not answered:
        return set()
    seen = {
        *(answered.get("finding_ids") or []),
        *(answered.get("seen_ids") or []),
        # Every case that raised it or added evidence to it.
        *([answered["from_case"]] if answered.get("from_case") else []),
        *(
            piece["from_case"]
            for piece in answered.get("evidence") or []
            if isinstance(piece, dict) and piece.get("from_case")
        ),
    }
    if not {*finding_ids, *([from_case] if from_case else [])} - seen:
        raise ChallengeRefused(
            "A person already answered a challenge to the conclusion on this "
            "case. A new challenge must cite at least one alert or finding the "
            "answered one did not, and none given here is new. Nothing was "
            "changed.",
            "no_new_evidence",
        )
    return seen


def _raise(
    session: Session,
    case_id: str,
    closure,
    current: Optional[dict],
    seen: set,
    stood: dict,
    *,
    conclusion: ClosureCategory,
    evidence: str,
    finding_ids: List[str],
    run_id: str,
    reopened: bool,
    from_case: Optional[str] = None,
) -> dict:
    """Raise a challenge on the locked closure row, or add this evidence to the
    open one, with its ``case.challenge`` entry (#7005)."""
    now = utcnow().isoformat() + "Z"
    raised_from = {"from_case": from_case} if from_case else {}
    prior = closure.challenge  # an answered or ended one, still owed its resolve
    piece = {
        "text": evidence,
        "finding_ids": finding_ids,
        "run_id": run_id,
        "conclusion": conclusion.value,
        "at": now,
        **raised_from,
    }
    if current is None:
        raised = {
            "conclusion": conclusion.value,
            "run_id": run_id,
            "raised_at": now,
            # The conclusion as it stood; the closer as a principal only, so an
            # erasure reaches the name through the closure row.
            "stood": stood,
            "reopened": reopened,
            "evidence": [piece],
            "finding_ids": finding_ids,
            "runs": [run_id],
            # The case that raised it, when not its own run (#7170).
            **raised_from,
            # What answered challenges cited, for the next one's new evidence.
            **({"seen_ids": sorted(seen)} if seen else {}),
        }
    else:
        raised = {
            **current,
            "evidence": [*(current.get("evidence") or []), piece],
            "finding_ids": list(
                dict.fromkeys([*(current.get("finding_ids") or []), *finding_ids])
            ),
            "runs": list(dict.fromkeys([*(current.get("runs") or []), run_id])),
        }
    closure.challenge = raised
    # The evidence text beside the hash; the cited ids in it, for the next
    # challenge to compare against.
    case_trail.append_case(
        session,
        case_trail.CHALLENGE,
        case_id,
        operator_text=evidence,
        event="raised" if current is None else "evidence",
        conclusion=conclusion.value,
        finding_ids=finding_ids,
        run_id=run_id,
        reopened=reopened,
        **raised_from,
        **({"stood": stood} if current is None else {}),
    )
    # Told in this transaction, mailed once it commits; a raise starts clean.
    from core.cases import case_alarm

    closure.challenge = raised = case_alarm.on_challenge(
        session, case_id, closure, raised, prior, new=current is None, run_id=run_id
    )
    return raised


def _end(
    session: Session, case_id: str, closure, current: dict, reason: str, **said
) -> None:
    """End ``current`` unanswered on the locked closure row, with its one
    ``case.challenge`` entry (#7172): ``open_challenge`` no longer reads it."""
    ended = {"reason": reason, "at": utcnow().isoformat() + "Z", **said}
    closure.challenge = {**current, "ended": ended}
    case_trail.append_case(
        session,
        case_trail.CHALLENGE,
        case_id,
        event="ended",
        reason=reason,
        raised_at=current.get("raised_at"),
        conclusion=current.get("conclusion"),
        **said,
    )


def _end_rested_on(session: Session, case_id: str) -> None:
    """``case_id`` closed saying no attack: every open question it raised on
    another case ends, the attack it rested on no longer standing (#7172)."""
    from sqlalchemy import text

    from core.storage.models import CaseClosureInfo

    ids = session.scalars(
        select(CaseClosureInfo.case_id)
        .where(
            CaseClosureInfo.challenge["from_case"].astext == case_id,
            CaseClosureInfo.case_id != case_id,
        )
        .order_by(CaseClosureInfo.case_id)
    ).all()
    if not ids:
        return
    # Each questioned case's lock, as every challenge writer takes it, in id
    # order; whoever closes this case need not read those cases.
    session.execute(
        text(
            "SELECT 1 FROM cases WHERE case_id = ANY(:ids) ORDER BY case_id FOR UPDATE"
        ),
        {"ids": list(ids)},
    )
    for cid in ids:
        row = session.get(CaseClosureInfo, cid, populate_existing=True)
        if (current := open_challenge(row)) is not None and (
            current.get("from_case") == case_id
        ):
            _end(
                session, row.case_id, row, current, ENDED_ATTACK_GONE, from_case=case_id
            )


class CaseWorkflowService:
    """Service for case lifecycle workflows."""

    def __init__(self):
        """Initialize the workflow service."""

    def close_case(
        self,
        session: Session,
        case_id: str,
        *,
        closure_category: ClosureCategory,
        closed_by: str,
        root_cause: Optional[str] = None,
        lessons_learned: Optional[str] = None,
        recommendations: Optional[str] = None,
        executive_summary: Optional[str] = None,
        false_positive_reason: Optional[str] = None,
        closure_notes: Optional[str] = None,
        evidence_opened: Optional[bool] = None,
        false_positive_cause: object = _CAUSE_OMITTED,
        on_trail: bool = True,
        by_model: bool = False,
        take_ownership: bool = True,
        step_score: Optional[dict] = None,
        moved: Optional[bool] = None,
        write: Optional[str] = None,
        reason: Optional[str] = None,
        run_id: Optional[str] = None,
        no_conclusion: bool = False,
        authority: Optional[dict] = None,
        answers: Optional[str] = None,
        reopens: bool = False,
        closed_over: Optional[list] = None,
        from_case: Optional[str] = None,
        bulk_close: bool = False,
    ):
        """Mark a case closed and record its closure metadata.

        Returns the ``CaseClosureInfo`` row, or None if the case is unknown or
        the caller may not read it. Raises ``CaseBusy`` when another write holds
        the case past the gate's wait, and ``CaseClosed`` when the seal refuses
        ``write`` (``DECISION`` unless said) on a closed case (#6967): closing one again is a person's in
        the console, and Vigil's agents reopen first. A merge and Jira pass
        ``OPEN``: each closes a closed case as it always has.

        The one place a Case's closure is written. Every path that closes a Case
        comes through here -- the two API endpoints, both MCP tools and a merge
        -- because a second writer that set some of these is a second definition
        of what a closure is, and because closing also stops the SLA resolution
        clock and indexes the Case's IOCs. Episodic memory reads these rows as
        Verdicts (#733), so a path that skipped either would produce a Case that
        is closed differently from every other closed Case.

        Who closed it is ``closed_by``. A live username is stored as that
        user's principal id, and the username stays in ``closed_by_text``. A
        run id, ``system``, or any other non-username stays text. An unset
        caller stores no principal; the text is ``agent``.

        The channel is not an argument, and the client cannot send it.
        ``analyst`` is only a person whose access cookie ``get_current_user``
        accepted -- the cookie wins when a bearer is also present. Any other
        door has a channel of its own (``close_channel``): chat, an API token,
        an outside MCP client, the dev-mode account; a run, and an unset caller,
        are ``agent``. A run is the agent channel with ``closed_by_run_id`` set
        (``closing_run``), written on every close a Vigil run makes (#7056).

        Once this commits, the case's Elastic alerts are closed too (#6895), when
        the case moved from open to closed. ``moved`` is for a caller that wrote
        the status before this call (a status edit): True says it did move.

        **An unstated close never overwrites a standing determination.** A
        status edit closes with ``unspecified``, which is not a determination,
        so where one is standing it leaves the category, the closer and the
        write-up alone: otherwise a console status edit after a considered close
        would erase the analyst's determination, and an agent's would silently
        downgrade its Trust from ``analyst`` to ``agent``.

        Where none is standing -- a Case closing for the first time, or one
        whose reopen retracted what it had determined -- this close owns the
        row, closer included. Holding the closer back there records the
        *previous* closer: an agent's status edit after an analyst's reopened
        close would inherit Trust ``analyst``, and memory would carry a
        determination no person made.

        A Vigil run's close that says not real (false alarm, expected activity,
        ``false_positive``) with no ``sampled_at`` is drawn one
        in twenty (``secrets.randbelow(20) == 0``). A hit sets ``sampled_at``.
        A later close does not draw again. ``evidence_opened`` is stored only
        on a person's close that writes the determination; an agent close and
        an absent field store null. A status edit that leaves a standing
        determination draws nothing and changes neither column.

        ``false_positive_cause`` is touched only on the determining branch.
        Any category other than ``false_alarm`` or ``false_positive`` clears it. A false-positive
        close that states the field, including null, stores that. One that
        omits the field leaves a standing cause. A value outside the set raises
        ``ValueError`` before anything is written.

        **The reason that stands** is what the standing close itself stated,
        kept on the row with who gave it. One rule picks it, from this call's
        text only: false-positive reason (a false-positive close only), root
        cause, executive summary, note; blank is not given. The recommendations
        block never counts. A close with the standing close's category, no
        reopen between and no text agrees with it and keeps the reason and its
        giver. A close that leaves a standing determination (above) changes
        nothing. A reopen clears the reason. The row is read under the case's
        lock, so two closes never leave one's category beside the other's reason.

        **A person's determining close takes the case** (#4983), unless the
        same save named an owner (``take_ownership=False``). A closer who does
        not resolve, cannot read the case, or is off its team leaves the owner
        alone and the close still lands.

        **The trail entry** (#7003) keeps ``reason`` beside the hash, else the
        text that picks the standing reason. A determining close over a standing
        determination records what it ``replaces``, read here from the locked
        row before it is overwritten. ``run_id`` is a run's own close, for the
        entry's authority; ``no_conclusion`` marks a case created closed.
        ``authority`` is what let a model close, read by a caller before it
        locked anything; else it is read here, before the case's lock.

        **A person's conclusion stands** (#7004, ``person_concluded``) until a
        person closes over it: another close leaves its category, closer,
        channel and standing reason as they are. One that names a different
        conclusion raises ``ConclusionStands`` before anything is written when
        it is Vigil's own agent (``own_agent``); an outside caller's closes the
        case, writes none of its write-up, and its category goes on its trail
        entry beside the conclusion that ``stood``.

        **A person's close answers an open challenge** (#7006): keep when it
        states the standing conclusion or none, change when another. It needs a
        reason. ``answers`` is the ``raised_at`` of the challenge the person saw;
        another, or one already answered, is a 409. ``reopens`` is an answer that
        keeps working: the case is reopened in this transaction, so only the
        conclusion and its entry are written. Runs, asks, timed acts, the SLA,
        the owner and the alerts are left as an open case has them.

        ``closed_over`` is the ``close_check.unsettled`` list a person's or an
        outside caller's close went over, read under the lock by the caller; it
        goes on the close's trail entry (#7151).

        **A correction from another case** (#7170, ``from_case``) rewrites an
        agent's conclusion on a case that stays closed: ``closed_at`` stays and
        no run is stopped. It answers a challenge open over that conclusion; a
        person's conclusion still refuses it.
        """
        if false_positive_cause is _CAUSE_OMITTED:
            stated_cause: object = _CAUSE_OMITTED
        elif false_positive_cause is None or isinstance(false_positive_cause, str):
            stated_cause = false_positive_cause_value(false_positive_cause)
        else:
            raise ValueError(f"{false_positive_cause!r} is not a false-positive cause")

        from core.cases.case_sla_service import CaseSLAService
        from core.storage.models import CaseClosureInfo

        # Through the gate, so every closer, Jira's included, holds the row: a
        # simultaneous close waits and then reads this one's closure.
        # Read before the lock: the ceiling reads take connections of their own.
        if by_model and authority is None:
            authority = close_authority_now(run_id)
        case = case_for_write(session, case_id, write=write or DECISION)
        if not isinstance(case, Case):
            return None

        category = ClosureCategory(closure_category)
        principal, actor_text = actor_identity(session, closed_by)
        stored_by = principal or actor_text
        channel = close_channel()
        # The Vigil run behind this close, on the agent channel only (#7056).
        closer_run = closing_run(run_id) if channel == CHANNEL_AGENT else None

        # Updated in place rather than merged over: merging a fresh row nulls
        # every field this call did not state, so a re-close would erase the
        # root cause and lessons learned of the close before it.
        closure = session.get(CaseClosureInfo, case_id, populate_existing=True)
        # A person's conclusion stands until a person changes it (#7004). Read
        # under the case's lock. Jira's closes are left as they were (#6941).
        kept = (
            channel != CHANNEL_JIRA
            and person_concluded(session, closure)
            and not closer_is_person()
        )
        # A different conclusion from anyone else: refused to Vigil's own agent,
        # before anything is written; an outside caller's closes the case and is
        # kept on its trail entry only.
        overridden = (
            kept
            and category is not ClosureCategory.UNSPECIFIED
            and not same_conclusion(category.value, closure.closure_category)
        )
        if overridden and own_agent(run_id):
            raise ConclusionStands(closure.closure_category, conclusion_author(closure))
        # A person's conclusion that came with a merge, while no person has chosen
        # what stands here (#7168): held from Vigil's own agent; an outside
        # caller's lands and its entry notes what it contradicted.
        came = (
            merge_refusal.merged_conclusion(session, case_id, closure, category.value)
            if on_trail
            and channel != CHANNEL_JIRA
            and not closer_is_person()
            and not person_concluded(session, closure)
            else None
        )
        if came and own_agent(run_id):
            raise MergedConclusionStands(
                came.get("category"),
                came.get("closed_by") or "a person",
                came["case_id"],
                category.value,
            )
        # No agent closes while a challenge waits on a person (#7005), whatever it
        # concludes. A merge's close (off the trail) and outside callers are not
        # refused. An authorized correction of an agent's conclusion answers it (#7170).
        if on_trail and own_agent(run_id) and (current := open_challenge(closure)):
            if from_case is None or person_concluded(session, closure):
                raise ChallengeOpen(
                    closure.closure_category, conclusion_author(closure)
                )
            self._answer(
                session,
                case_id,
                closure,
                current,
                answer=ANSWER_CHANGE,
                reason=_said(reason, closure_notes)
                or f"Corrected from {from_case} by {run_id}",
                category=category.value,
                from_case=from_case,
            )
        # A run from before a merge, or while one that came with it works, can't
        # close the survivor (#7078); a correction from another case is no close.
        if (
            on_trail
            and closer_run
            and from_case is None
            and (why := merge_refusal.refusal(session, case_id, closer_run))
        ):
            raise MergeHeld(why)
        answers_challenge = (
            on_trail
            and closer_is_person()
            and (answers is not None or open_challenge(closure))
        )
        if answers_challenge:
            current = _challenge_to_answer(closure, answers)
            said = _said(
                reason,
                false_positive_reason,
                root_cause,
                executive_summary,
                closure_notes,
            )
            if said is None:
                raise ChallengeAnswerRefused(
                    "An agent's challenge to the conclusion on this case is open, and "
                    "closing the case answers it: say why in the reason. Nothing was "
                    "changed.",
                    "reason_required",
                )
            # An outcome under an older conclusion's word keeps it (#7007).
            same = category.value in (
                ClosureCategory.UNSPECIFIED.value,
                closure.closure_category,
            ) or (
                exact_outcome(closure.closure_category) is None
                and api_category(category.value) == closure.closure_category
            )
            self._answer(
                session,
                case_id,
                closure,
                current,
                answer=ANSWER_KEEP if same else ANSWER_CHANGE,
                reason=said,
                category=None if same else category.value,
                closed=case.status != "closed" if moved is None else moved,
            )
        if closed_by_person(channel) and not reopens:
            from core.response.ceiling import drop_after_commit

            # A person's closure can take a workflow under its floor (#3624).
            drop_after_commit(session)

        moved = case.status != "closed" if moved is None else moved
        case.status = "closed"

        # The branch that writes the category and the channel. An unspecified
        # status edit over a standing determination is not it, and nor is any
        # close that leaves a person's conclusion standing.
        determining = not kept and (
            closure is None
            or (
                category is not ClosureCategory.UNSPECIFIED
                or closure.closure_category == ClosureCategory.UNSPECIFIED.value
            )
        )
        # The person's conclusion that stood over this close's, for its entry.
        stood = (
            _stored_close(session, closure)
            if overridden
            else _merged_stood(session, came) if came else None
        )
        # The determination this close overwrites, as stored. The closer only as
        # a principal id: a stored closer that is text may be a name, which the
        # hash must never hold, so it is marked unresolved instead.
        replaces = (
            _stored_close(session, closure)
            if determining
            and closure is not None
            and closure.closure_category != ClosureCategory.UNSPECIFIED.value
            else None
        )
        # The closure text this close overwrites or clears, for its entry.
        stated_text = {
            "root_cause": root_cause,
            "lessons_learned": lessons_learned,
            "recommendations": recommendations,
            "executive_summary": executive_summary,
            "false_positive_reason": false_positive_reason,
        }
        if determining:
            if category not in CAUSE_CATEGORIES:
                stated_text["false_positive_cause"] = None
            elif stated_cause is not _CAUSE_OMITTED:
                stated_text["false_positive_cause"] = stated_cause
        replaced_text = {
            field: old
            for field, value in stated_text.items()
            if closure is not None
            and (value is not None or field == "false_positive_cause")
            and not (overridden and field != "false_positive_cause")
            and (old := getattr(closure, field)) is not None
            and old.strip()
            and old != value
        }
        # Whether this close agrees with the one that stands: the same category
        # and no reopen between (a reopen clears the state).
        agrees = (
            closure is not None
            and closure.standing_reason_state is not None
            and closure.closure_category == category.value
        )
        if closure is None:
            closure = CaseClosureInfo(
                case_id=case_id,
                closure_category=category.value,
                closed_by=stored_by,
                closed_by_text=actor_text,
                close_channel=channel,
                closed_by_run_id=closer_run,
            )
            session.add(closure)
        elif determining:
            if (
                trust_word(closure.close_channel) == "analyst"
                and trust_word(channel) == "agent"
            ):
                logger.info(
                    "Case %s was closed by an analyst and is being re-closed by "
                    "an agent as %s; its Verdict's Trust drops to agent",
                    case_id,
                    category.value,
                )
            closure.closure_category = category.value
            closure.closed_by = stored_by
            closure.closed_by_text = actor_text
            closure.close_channel = channel
            closure.closed_by_run_id = closer_run

        stated = None
        if determining or overridden:
            stated = next(
                (
                    text.strip()
                    for text in (
                        (false_positive_reason if says_false(category.value) else None),
                        root_cause,
                        executive_summary,
                        closure_notes,
                    )
                    if text and text.strip()
                ),
                None,
            )
        if determining:
            if stated is not None:
                closure.standing_reason = stated
                closure.standing_reason_by = stored_by
                closure.standing_reason_state = REASON_GIVEN
            elif not agrees:
                closure.standing_reason = None
                closure.standing_reason_by = None
                closure.standing_reason_state = REASON_NONE
            # Only a run's dismissal is drawn: chat, token and /mcp closes are not.
            if (
                closer_kind(channel, closer_run) == KIND_RUN
                and says_false(category.value)
                and closure.sampled_at is None
            ):
                if secrets.randbelow(20) == 0:
                    closure.sampled_at = utcnow()
            closure.evidence_opened = (
                evidence_opened if closed_by_person(channel) else None
            )
            # A console person's attack or no-attack conclusion answers the case's
            # draw, once. A duplicate, an undecided close, Jira's, and the close
            # that answers a challenge do not (#7057).
            if (
                closure.sampled_at is not None
                and closure.sample_answer is None
                and channel == CHANNEL_COOKIE
                and not answers_challenge
                and closure_says_real(category.value) is not None
            ):
                closure.sample_answer = category.value
                closure.sample_answered_by = stored_by
                closure.sample_answered_at = utcnow()
            # A console person's attack or no-attack conclusion answers the
            # case's drawn dismissals; a close that takes neither side, none.
            if channel == CHANNEL_COOKIE and (
                (real := closure_says_real(category.value)) is not None
            ):
                dismissal_samples.answer(
                    session,
                    [
                        row[0]
                        for row in session.query(case_findings.c.finding_id).filter(
                            case_findings.c.case_id == case_id
                        )
                    ],
                    dismissal_samples.REAL if real else dismissal_samples.NOISE,
                )
            # Only a false alarm (or the old word) takes a cause; expected
            # activity is its own outcome and stores none (#7007).
            if category not in CAUSE_CATEGORIES:
                closure.false_positive_cause = None
            elif stated_cause is not _CAUSE_OMITTED:
                closure.false_positive_cause = stated_cause

        # The close time moves only when the case goes from open to closed; the
        # conclusion's own time moves on every close that determines, an Agree
        # included (#7079). A correction leaves the case closed when it was (#7170), and
        # still concludes.
        now = utcnow()
        if moved and from_case is None:
            closure.closed_at = now
        if determining:
            closure.concluded_at = now
        # Stated fields only. None means this call had nothing to say about the
        # field, which is not the same as saying it is empty. A conclusion that
        # did not stand writes none of its own: its reason is on its entry.
        for field, value in (
            ("root_cause", root_cause),
            ("lessons_learned", lessons_learned),
            ("recommendations", recommendations),
            ("executive_summary", executive_summary),
            ("false_positive_reason", false_positive_reason),
        ):
            if value is not None and not overridden:
                setattr(closure, field, value)
        # Notes accumulate. A stated note is added after what is already there:
        # replacing the field would drop an earlier disposition block and any
        # text a person had written (#6483).
        if not overridden and closure_notes is not None and closure_notes.strip():
            existing = closure.closure_notes or ""
            added = closure_notes.strip()
            closure.closure_notes = (
                existing.rstrip("\n") + "\n\n" + added if existing.strip() else added
            )

        # A correction keeps the case's resolution time with its close time (#7170).
        if not reopens and from_case is None:
            # A close with no earlier response is the response too.
            CaseSLAService().mark_response_complete(case_id, session)
            CaseSLAService().mark_resolution_complete(case_id, session)
        session.flush()
        reconcile_case_safely(session, case_id)
        # A merge's close is part of the merge's one entry.
        if on_trail:
            record_close(
                session,
                principal_id=principal,
                case_id=case_id,
                actor_text=actor_text,
                category=category.value,
                by_model=by_model,
                credential_id=current_credential_id(),
                sampled=closure.sampled_at is not None,
                evidence_opened=closure.evidence_opened,
                step_score=step_score,
                channel=channel,
                reason=(reason or "").strip() or stated,
                replaces=replaces,
                stood=stood,
                run_id=run_id,
                no_conclusion=no_conclusion,
                authority=authority if by_model else None,
                closed_over=closed_over,
                from_case=from_case,
                replaced_text=replaced_text,
                bulk_close=bulk_close,
            )
            if determining and take_ownership and not reopens:
                self._take_on_close(session, case)
        # The questions this case raised end when it says no attack (#7172).
        if not reopens and closure_says_real(closure.closure_category) is False:
            _end_rested_on(session, case_id)
        # Every close stops the runs working the case once this commits (#7150),
        # but the one that closed it, which finishes its report. Not a merge's.
        if reopens:
            return closure
        if on_trail and from_case is None:
            from core.cases import close_stop
            from core.cases.agent_closure import run_agent, stop_actor

            close_stop.queue(
                session,
                case_id,
                stop_actor(run_id),
                principal,
                closing_run=run_id or run_agent()[1],
            )
        from core.response.approval_service import settle_for_close

        # Its unanswered asks end with it, not taken, in this transaction (#5107).
        # The disposition block is appended after that, in this same transaction,
        # including a close that leaves a standing determination (#6483).
        settle_for_close(session, case_id, closing_person() or actor_text, principal)
        # Containment the close went over goes in front of a person (#7194).
        if closed_over:
            from core.cases.close_check import put_before_person

            put_before_person(
                session, closed_over, category.value, actor_text, principal
            )
        append_closure_block(session, case_id)
        # A merge's close holds no alerts: its findings moved before it.
        if moved:
            elastic_alert_sync.queue(session, case_id, closed_by)
        return closure

    @staticmethod
    def _take_on_close(session: Session, case: Case) -> None:
        """Give the case to the person who closed it, appended after the close.

        Every skip is silent: the close stands. A trail failure is not a skip.
        """
        from core.cases.assignee import (
            AssigneeRefused,
            owner_reads_case,
            resolve_assignee,
        )

        closer = closing_person()
        if not closer:
            return
        try:
            new = resolve_assignee(session, closer, current=case.assignee)
        except AssigneeRefused:
            logger.info(
                "Case %s closed by %r, who resolves to no account; owner left",
                case.case_id,
                closer,
            )
            return
        previous = (case.assignee or "").strip() or None
        new = (new or "").strip() or None
        if new is None or new == previous:
            return
        if not owner_reads_case(session, case, new):
            return
        if case.team_id and not owner_on_team(session, new, case.team_id):
            return
        case.assignee = new
        case.updated_at = utcnow()
        case_trail.append_update(
            session, case.case_id, {"assignee": previous}, {"assignee": new}
        )

    def reopen_case(
        self,
        session: Session,
        case_id: str,
        reason: Optional[str] = None,
        *,
        no_longer_holds: bool = False,
        challenge: bool = False,
        reopened_by: Optional[str] = None,
        answers_containment: bool = False,
    ) -> None:
        """Retract what closing the Case determined, keeping what it wrote.

        A Case is reopened because its determination was wrong or premature, so
        the determination goes and the post-incident write-up stays: root cause,
        lessons learned and the executive summary are work, not a verdict, and
        deleting them is a data loss nobody asked for.

        What must not survive is the category.
        Left standing, the next status edit -- which states no category of its
        own -- would close the Case back into the determination the reopen
        retracted, and episodic memory would re-derive the Verdict the analyst
        reopened the Case to overturn. The cause is cleared with the
        category. ``evidence_opened`` stays, and so do the draw and its answer:
        a run's error is not forgiven by a later run that gets it right (#7057).

        **A person's conclusion is kept** (#7004): its category, closer and
        standing reason stay on the open case unless a person reopening says
        it ``no_longer_holds``. Vigil's own agent may not reopen over one
        (``ConclusionStands``, before anything is written), except to raise a
        ``challenge`` (#7005, ``challenge`` below), which keeps it. The entry
        says whether it was kept.

        Once this commits, the case's Elastic alerts take its status (#6895).
        """
        from core.cases.case_sla_service import CaseSLAService
        from core.storage.models import CaseClosureInfo

        # The status write calling this holds the case already.
        case_for_write(session, case_id, wait=True, write=OPEN)
        closure = session.get(CaseClosureInfo, case_id)
        stands = person_concluded(session, closure)
        if stands and own_agent() and not challenge:
            raise ConclusionStands(
                closure.closure_category, conclusion_author(closure), reopen=True
            )
        # Only a person withdraws it; anyone else's flag is not read.
        kept = stands and not (no_longer_holds and closer_is_person())
        # Withdrawn, it answers an open challenge to it (#7006), with the reason.
        if (
            no_longer_holds
            and closer_is_person()
            and (current := open_challenge(closure))
        ):
            if not (reason or "").strip():
                raise ChallengeAnswerRefused(
                    "Saying the conclusion no longer holds answers the agent's "
                    "challenge to it: say why in the reason. Nothing was changed.",
                    "reason_required",
                )
            self._answer(
                session,
                case_id,
                closure,
                current,
                answer=ANSWER_NO_LONGER_HOLDS,
                reason=reason.strip(),
                reopened=True,
            )
        # A plain reopen withdraws a question over a conclusion that is not a
        # person's (#7172); a person's keeps its question.
        elif not stands and not challenge and (current := open_challenge(closure)):
            _end(session, case_id, closure, current, ENDED_REOPENED)
        # What the reopen clears of the closure's text, for its entry.
        cleared = (
            {"false_positive_cause": closure.false_positive_cause}
            if closure is not None
            and not kept
            and (closure.false_positive_cause or "").strip()
            else None
        )
        if closure is not None and not kept:
            # The reason went with the determination it explained.
            closure.standing_reason = None
            closure.standing_reason_by = None
            closure.standing_reason_state = None
            closure.closure_category = ClosureCategory.UNSPECIFIED.value
            closure.false_positive_cause = None
        # The resolution clock runs again, without the time the case was closed.
        CaseSLAService().reopen_clock(
            session, case_id, closure.closed_at if closure else None
        )
        # One entry, with the reason beside the hash and any archived-team move.
        record_reopen(
            session,
            case_id,
            reason,
            kept=kept if stands else None,
            cleared=cleared,
            answers_containment=answers_containment,
        )
        from core.response.approval_service import reopen_settled

        # What the close settled is asked again (#5107).
        reopen_settled(session, case_id)
        elastic_alert_sync.queue(session, case_id, reopened_by)

    def reopen_for_answer(
        self, session: Session, case_id: str, reason: str, reopened_by: str
    ) -> None:
        """The reopen a person's answer to a containment item on a closed case
        makes (#7353): the status write a status edit makes, then ``reopen_case``
        with the answer's reason, in the caller's transaction. A conclusion a
        person reached is kept, as for any person's reopen."""
        case = case_for_write(session, case_id, write=OPEN)
        # A case the answerer can't read is not there (#4354).
        if not isinstance(case, Case):
            raise NotFoundError(f"Case {case_id} not found")
        if case.status != CLOSED:
            return
        require_current_owner(session, case.assignee, is_open=True)
        append_to_case(session, case_id, {}, write=OPEN, status="open")
        record_status_change(
            session,
            case_id,
            StatusChange.REOPEN,
            closed_by=reopened_by,
            reason=reason,
            answers_containment=True,
        )

    def challenge(
        self,
        session: Session,
        case_id: str,
        *,
        conclusion: ClosureCategory,
        evidence: str,
        finding_ids: List[str],
        run_id: str,
    ) -> Optional[dict]:
        """An agent's challenge to the person's conclusion on the case (#7005).

        Raised on the closure row, under the case's lock, with its
        ``case.challenge`` entry in the caller's transaction: if the entry
        fails, nothing changes. A closed case is reopened first, keeping the
        conclusion (``reopen_case(challenge=True)``). Where a challenge is
        already open, this call's evidence joins it instead.

        Returns ``{challenge, raised, reopened, author}``, or None when the case is
        unknown or the caller may not read it. Raises ``ChallengeRefused`` when
        no person's conclusion stands, or when it is the one the agent reaches.
        """
        from core.storage.models import CaseClosureInfo

        case = case_for_write(session, case_id, write=OPEN)
        if not isinstance(case, Case):
            return None
        closure = session.get(CaseClosureInfo, case_id, populate_existing=True)
        current = open_challenge(closure)
        stands = person_concluded(session, closure)
        if current is None and not stands:
            raise ChallengeRefused(
                "No person's conclusion stands on this case, so there is nothing "
                "to challenge. To reopen it, use update_case with status open and "
                "a reason. Nothing was changed.",
                "no_conclusion",
            )
        if stands and conclusion.value == closure.closure_category:
            raise ChallengeRefused(
                f"A person already concluded {conclusion.value} on this case; a "
                "challenge names a different conclusion. Nothing was changed.",
                "same_conclusion",
            )
        seen = _seen_evidence(current, closure, finding_ids)
        stood = _stored_close(session, closure)
        reopened = case.status == "closed" and stands
        if reopened:
            category = closure.closure_category.replace("_", " ")
            append_to_case(session, case_id, {}, write=OPEN, status="open")
            self.reopen_case(
                session,
                case_id,
                f"To challenge a person's {category}: this run would conclude "
                f"{conclusion.value.replace('_', ' ')}",
                challenge=True,
            )
        raised = _raise(
            session,
            case_id,
            closure,
            current,
            seen,
            stood,
            conclusion=conclusion,
            evidence=evidence,
            finding_ids=finding_ids,
            run_id=run_id,
            reopened=reopened,
        )
        return {
            "challenge": raised,
            "raised": current is None,
            "reopened": reopened,
            "author": conclusion_author(closure),
        }

    @staticmethod
    def question(
        session: Session,
        case_id: str,
        closure,
        *,
        conclusion: ClosureCategory,
        evidence: str,
        finding_ids: List[str],
        run_id: str,
        from_case: str,
    ) -> dict:
        """Put the standing conclusion of a closed case in question from another
        case (#7170): any closer's, and the case is not reopened. The caller holds
        the case's lock. Raises ``ChallengeRefused`` with no new evidence."""
        current = open_challenge(closure)
        seen = _seen_evidence(current, closure, finding_ids, from_case)
        return _raise(
            session,
            case_id,
            closure,
            current,
            seen,
            _stored_close(session, closure),
            conclusion=conclusion,
            evidence=evidence,
            finding_ids=finding_ids,
            run_id=run_id,
            reopened=False,
            from_case=from_case,
        )

    def _answer(
        self,
        session: Session,
        case_id: str,
        closure,
        current: dict,
        *,
        answer: str,
        reason: str,
        category: Optional[str] = None,
        closed: bool = False,
        reopened: bool = False,
        from_case: Optional[str] = None,
    ) -> dict:
        """Mark ``current`` answered on the locked closure row, with its one
        ``case.challenge`` entry, the reason beside the hash (#7006). Before the
        close or reopen it causes, so ``replaced`` is the conclusion that stood."""
        principal, _text = actor_identity(session)
        answered = {
            "answer": answer,
            "at": utcnow().isoformat() + "Z",
            "reason": reason,
            # Who as a principal only; the name is read live.
            **({"by": principal} if principal else {"by_unresolved": True}),
            **(
                {"replaced": closure.closure_category, "category": category}
                if answer == ANSWER_CHANGE
                else {}
            ),
            **(
                {"replaced": closure.closure_category}
                if answer == ANSWER_NO_LONGER_HOLDS
                else {}
            ),
            # A correction from another case answered it (#7170).
            **({"from_case": from_case} if from_case else {}),
        }
        closure.challenge = {**current, "answered": answered}
        # Flushed, so a close below that reads the row afresh sees it answered.
        session.flush()
        case_trail.append_case(
            session,
            case_trail.CHALLENGE,
            case_id,
            operator_text=reason,
            event="answered",
            answer=answer,
            raised_at=current.get("raised_at"),
            conclusion=current.get("conclusion"),
            closed=closed,
            reopened=reopened,
            **{
                k: answered[k]
                for k in ("replaced", "category", "from_case")
                if k in answered
            },
        )
        return answered

    def answer_challenge(
        self,
        session: Session,
        case_id: str,
        *,
        raised_at: str,
        answer: str,
        reason: Optional[str],
        answered_by: str,
        category: Optional[ClosureCategory] = None,
        close: bool = True,
    ) -> Optional[dict]:
        """A person's Keep or Change to the open challenge ``raised_at`` (#7006).

        Keep re-closes an open case with the standing conclusion and leaves a
        closed one closed. Change closes with ``category``, or with ``close``
        False keeps working: the case is open with the new conclusion standing
        (closed and reopened, keeping it). Only a person (``closer_is_person``)
        answers. Returns the answer, or None when the case is unknown or
        unreadable; raises ``ChallengeAnswerRefused`` before anything is written.
        """
        from core.storage.models import CaseClosureInfo

        if not closer_is_person():
            raise ChallengeAnswerRefused(
                "Only a person signed in to the console answers a challenge: open "
                "the case in the console and answer it there. Nothing was changed.",
                "answer_in_console",
                403,
            )
        reason = (reason or "").strip()
        if not reason:
            raise ChallengeAnswerRefused(
                f"Say why you {'keep' if answer == ANSWER_KEEP else 'change'} the "
                "conclusion: an answer needs a reason. Nothing was changed.",
                "reason_required",
            )
        case = case_for_write(session, case_id, write=OPEN)
        if not isinstance(case, Case):
            return None
        closure = session.get(CaseClosureInfo, case_id, populate_existing=True)
        current = _challenge_to_answer(closure, raised_at)
        standing = closure.closure_category
        was_closed = case.status == "closed"
        if answer == ANSWER_CHANGE:
            if category is None:
                raise ChallengeAnswerRefused(
                    "Choose the conclusion that replaces the one that stands. "
                    "Nothing was changed.",
                    "conclusion_required",
                )
            if category.value in (standing, ClosureCategory.UNSPECIFIED.value):
                raise ChallengeAnswerRefused(
                    "That is the conclusion that stands: answer Keep to keep it. "
                    "Nothing was changed.",
                    "same_conclusion",
                )
            if not close and (into := merged_into(session, case_id)):
                raise ChallengeAnswerRefused(
                    f"This case was merged into {into}, so it stays closed: change "
                    "its conclusion and leave it closed. Nothing was changed.",
                    "merged",
                )
        keep = answer == ANSWER_KEEP
        reopens = not keep and not close
        # A close of an open case records what it goes over, read under the lock (#7151).
        closed_over = None
        if not was_closed and (keep or close):
            from core.cases.close_check import unsettled

            closed_over = unsettled(
                case_id, outcome=standing if keep else category.value
            )
        answered = self._answer(
            session,
            case_id,
            closure,
            current,
            answer=answer,
            reason=reason,
            category=None if keep else category.value,
            closed=not was_closed and (keep or close),
            reopened=was_closed and reopens,
        )
        if keep and not was_closed:
            self.close_case(
                session,
                case_id,
                closure_category=ClosureCategory(standing),
                closed_by=answered_by,
                reason=reason,
                closed_over=closed_over,
            )
        elif not keep:
            # The reason becomes the standing reason of the new conclusion.
            fp = says_false(category.value)
            self.close_case(
                session,
                case_id,
                closure_category=category,
                closed_by=answered_by,
                reason=reason,
                false_positive_reason=reason if fp else None,
                closure_notes=None if fp else reason,
                reopens=reopens,
                closed_over=closed_over,
            )
            if reopens:
                append_to_case(session, case_id, {}, write=OPEN, status="open")
                self.reopen_case(
                    session,
                    case_id,
                    f"Kept working after answering a challenge: {reason}",
                    reopened_by=answered_by,
                )
        return answered

    def _choose(
        self,
        session: Session,
        target_case_id: str,
        source_case_id: str,
        choice: str,
        reason: str,
        source_closure,
        target_closure,
    ) -> None:
        """Apply a merging person's choice of which conclusion stands on the target
        (#7168), before the source is closed: the challenges it settles answered
        through ``_answer``, the target's row, and one entry of the person's own."""
        from core.storage.models import CaseClosureInfo

        came = source_closure.closure_category
        had = _concluded_category(target_closure)
        # The source's challenge: kept when its conclusion is chosen, else changed
        # to the target's, or no longer holding when none differs to change to.
        if (current := open_challenge(source_closure)) is not None:
            if choice == "source" or (
                choice == "target" and had and same_conclusion(had, came)
            ):
                answer, category = ANSWER_KEEP, None
            elif choice == "target" and had:
                answer, category = ANSWER_CHANGE, had
            else:
                answer, category = ANSWER_NO_LONGER_HOLDS, None
            self._answer(
                session,
                source_case_id,
                source_closure,
                current,
                answer=answer,
                reason=reason,
                category=category,
            )
        # The target's, only where the choice replaces the conclusion it questions.
        if (current := open_challenge(target_closure)) is not None and (
            choice == "neither"
            or (choice == "source" and not same_conclusion(came, had))
        ):
            self._answer(
                session,
                target_case_id,
                target_closure,
                current,
                answer=ANSWER_CHANGE if choice == "source" else ANSWER_NO_LONGER_HOLDS,
                reason=reason,
                category=came if choice == "source" else None,
            )
        replaces = (
            _stored_close(session, target_closure)
            if had and choice != "target"
            else None
        )
        if choice == "source":
            if target_closure is None:
                target_closure = CaseClosureInfo(
                    case_id=target_case_id, closure_category=came
                )
                session.add(target_closure)
            # The source's author, time and reason, so it reads as their
            # conclusion and stands as one (#7004).
            for field in (
                "closure_category",
                "closed_by",
                "closed_by_text",
                "close_channel",
                "closed_by_run_id",
                "closed_at",
                "standing_reason",
                "standing_reason_by",
                "standing_reason_state",
                "false_positive_cause",
            ):
                setattr(target_closure, field, getattr(source_closure, field))
        elif choice == "neither" and had:
            target_closure.closure_category = ClosureCategory.UNSPECIFIED.value
            target_closure.standing_reason = None
            target_closure.standing_reason_by = None
            target_closure.standing_reason_state = REASON_NONE
            target_closure.false_positive_cause = None
        session.flush()
        # The merging person's act, not the source author's.
        case_trail.append_case(
            session,
            case_trail.CONCLUSION_CHOSEN,
            target_case_id,
            operator_text=reason,
            source_case_id=source_case_id,
            choice=choice,
            category=(
                came if choice == "source" else had if choice == "target" else None
            ),
            replaces=replaces,
        )

    def merge_cases(
        self,
        target_case_id: str,
        source_case_id: str,
        merged_by: str = "system",
        merger: Optional[User] = None,
        reopen_reason: Optional[str] = None,
        conclusion_choice: Optional[str] = None,
        conclusion_reason: Optional[str] = None,
        source_threads: Optional[list] = None,
    ) -> Optional[int]:
        """Absorb ``source_case_id`` into ``target_case_id``.

        Moves findings, timeline, activities, IOCs, evidence, tasks, and
        comments across, and carries what else the source leaves behind: its
        notes, finding removals, related-case links, watchers and, for an
        unowned open target, its owner. Everything copied from the source names
        it in ``from_case_id``, and the ``case_merged`` activity lists the ids
        moved and both cases' conclusions. Closes an open source and links it
        with a 'merged_into' relationship. Returns the number of findings
        moved, and raises ``MergePartFailed`` naming a part that can't move, and
        ``NotFoundError`` naming whichever case is missing, or that the merger
        can't read. ``merger`` is the signed-in user, for the reader rules
        (``case_readers.merge_readers``); without one, a merge that widens a
        restricted case's readers is refused.

        ``reopen_reason`` reopens a closed target in the same transaction, as a
        status edit's reopen does (#7104); ignored for an open one. A closed
        target merged away itself is refused (``CaseClosed`` naming where it
        went), reason or not: it is never reopened by a merge.

        ``conclusion_choice`` (``source``, ``target`` or ``neither``) with
        ``conclusion_reason`` is which conclusion stands on the target (#7168).
        A person in the console must send one when the source is open, a
        person's conclusion stands on it, and the target's differs or the source
        is challenged (``ConclusionChoiceNeeded``, a 422); any other merge's is
        ignored, and the target keeps its own.

        The source's Slack threads move to the target; ``source_threads``, when
        given, is filled with the refs it had, for the notice after the commit.

        The source's Jira tickets move too, marked with ``from_case_id`` and
        ``merged_at``; a ticket the poller holds right now raises ``CaseBusy``.

        Runs in its own transaction — the whole merge must land or none of it,
        its trail entry included.
        """
        from core.cases import case_alarm
        from core.storage.models import (
            CaseClosureInfo,
            CaseComment,
            CaseEvidence,
            CaseIOC,
            CaseRelationship,
        )

        with unit_of_work() as session:
            # Both through the gate, in case-id order, so a merge the other
            # way round waits rather than deadlocks, and a list addition to
            # either case lands before the merge reads it or after it commits.
            # A closed target is sealed unless this merge reopens it; a closed
            # source merges as ever (#6967).
            reopen_reason = (reopen_reason or "").strip() or None
            target_write = OPEN if reopen_reason else EDIT
            taken = {
                case_id: case_for_write(
                    session,
                    case_id,
                    write=target_write if case_id == target_case_id else OPEN,
                )
                for case_id in sorted({target_case_id, source_case_id})
            }
            target, source = taken[target_case_id], taken[source_case_id]
            # A case the merger can't read is not there (#4354).
            if not isinstance(target, Case):
                raise NotFoundError(f"Target case {target_case_id} not found")
            if not isinstance(source, Case):
                raise NotFoundError(f"Source case {source_case_id} not found")
            from core.cases.linear_ticketing import guard_pending

            guard_pending(session, source_case_id)
            guard_pending(session, target_case_id)
            # A closed target merged away itself is never reopened (#7104).
            if target.status == CLOSED and (
                home := merged_home(session, target_case_id)
            ):
                raise closed_refusal(
                    target_case_id,
                    case_trail.standing_close(session, target_case_id),
                    readable_home(session, home),
                )
            # The gate loads no findings; the merge moves them.
            session.expire(target, ["findings"])
            session.expire(source, ["findings"])
            if source.team_id != target.team_id:
                require_merge_source(session, merged_by, source.team_id)
            case_readers.merge_readers(
                session,
                target,
                source,
                case_readers.http_restricter(session, merger) if merger else None,
            )
            remove_watchers_who_cannot_read(session, target)

            # Both conclusions as they stand, read before anything changes. The
            # target's stands; choosing between the two is the person's (#7006).
            source_closure = session.get(CaseClosureInfo, source_case_id)
            target_closure = session.get(CaseClosureInfo, target_case_id)
            conclusions = {
                "source": _conclusion(session, source_closure),
                "target": _conclusion(session, target_closure),
                "standing": "target",
            }
            # Which stands is a console person's to choose when the source's is a
            # person's and the target's differs, or the source is challenged (#7168).
            challenged = open_challenge(source_closure)
            # The reopen below clears a target's conclusion that is not a person's,
            # so the question is about what the target holds once it is open.
            cleared = (
                reopen_reason is not None
                and target.status == CLOSED
                and not person_concluded(session, target_closure)
            )
            asks = (
                source.status != CLOSED
                and closer_is_person()
                and person_concluded(session, source_closure)
                and (
                    challenged is not None
                    or not same_conclusion(
                        None if cleared else _concluded_category(target_closure),
                        source_closure.closure_category,
                    )
                )
            )
            choice = conclusion_choice if asks else None
            conclusion_reason = (conclusion_reason or "").strip()
            if asks and (choice is None or not conclusion_reason):
                raise ConclusionChoiceNeeded(
                    {
                        "source": conclusions["source"],
                        "target": None if cleared else conclusions["target"],
                    },
                    _open_challenge_view(challenged),
                    reason_only=choice is not None,
                )
            # The reopen a status edit makes, Record entry and all, after the
            # conclusions are read; the merge below then lands on an open case,
            # or with it nothing does.
            if reopen_reason and target.status == CLOSED:
                require_current_owner(session, target.assignee, is_open=True)
                append_to_case(session, target_case_id, {}, write=OPEN, status="open")
                record_status_change(
                    session,
                    target_case_id,
                    StatusChange.REOPEN,
                    closed_by=merged_by,
                    reason=reopen_reason,
                )
            if choice:
                self._choose(
                    session,
                    target_case_id,
                    source_case_id,
                    choice,
                    conclusion_reason,
                    source_closure,
                    target_closure,
                )
                conclusions.update(standing=choice, chosen_by=merged_by)
            source_open = source.status != "closed"
            owner = _carried_owner(session, source, target)

            # What the merge changes for the alerts: they follow the target, so
            # they are sent only when open and closed differ between the two.
            alerts_move = (source.status == "closed") != (target.status == "closed")
            source_finding_ids = [f.finding_id for f in source.findings]
            target_finding_ids = {f.finding_id for f in target.findings}
            moved_findings = 0
            moved_finding_ids: List[str] = []
            for finding in list(source.findings):
                if finding.finding_id not in target_finding_ids:
                    target.findings.append(finding)
                    moved_findings += 1
                    moved_finding_ids.append(finding.finding_id)
                source.findings.remove(finding)

            # Copies that name the source: it keeps its own entries as they were.
            target.timeline = (target.timeline or []) + _labelled(
                source.timeline, source_case_id
            )
            target.activities = (target.activities or []) + _labelled(
                source.activities, source_case_id
            )
            target.resolution_steps = (target.resolution_steps or []) + _labelled(
                source.resolution_steps, source_case_id
            )
            target.notes = (target.notes or []) + _labelled(
                source.notes, source_case_id
            )
            target.mitre_techniques = list(
                set((target.mitre_techniques or []) + (source.mitre_techniques or []))
            )
            target.tags = list(set((target.tags or []) + (source.tags or [])))

            now = utcnow()
            merged_activity = {
                "timestamp": now.isoformat() + "Z",
                "activity_type": "case_merged",
                "description": f"Merged case {source_case_id} into this case",
                "details": {
                    "source_case_id": source_case_id,
                    "source_title": source.title,
                    "target_case_id": target_case_id,
                    "findings_moved": moved_findings,
                    "finding_ids": moved_finding_ids,
                    "merged_by": merged_by,
                    "notes_moved": len(source.notes or []),
                    "conclusions": conclusions,
                },
                **activity_actor(merged_by, session),
            }
            target.activities.append(merged_activity)

            if target.priority and source.priority:
                target.priority = preferred_merge_priority(
                    target.priority, source.priority
                )

            # Reparent the source's child records onto the target. All or
            # nothing: a part that can't move fails the merge and names itself,
            # and the unit of work rolls the rest back.
            details = merged_activity["details"]
            session.flush()
            for key, part, model, id_column in (
                ("ioc_ids", "indicators", CaseIOC, "ioc_id"),
                ("evidence_ids", "evidence", CaseEvidence, "evidence_id"),
                ("task_ids", "tasks", CaseTask, "task_id"),
                ("comment_ids", "comments", CaseComment, "comment_id"),
            ):
                with _moving(part):
                    rows = session.query(model).filter_by(case_id=source_case_id).all()
                    for row in rows:
                        row.case_id = target_case_id
                    session.flush()
                details[key] = [getattr(row, id_column) for row in rows]
            from core.cases.indicator_confirmations import move_confirmations

            with _moving("indicator confirmations"):
                move_confirmations(session, source_case_id, target_case_id)
                session.flush()
            # Its Slack threads and Jira tickets follow, whoever holds the case.
            from core.cases import jira_readback, slack_thread

            threads = slack_thread.move_threads(session, source_case_id, target_case_id)
            jira_readback.move_links(session, source_case_id, target_case_id, now)
            slack_thread.move_links(session, source_case_id, target_case_id, "linear")

            _carry_leftovers(session, source, target, owner, merged_activity)
            # An attack nobody has goes on the target; before the close ends it.
            case_alarm.on_merge(session, source, target, merged_by)

            session.add(
                CaseRelationship(
                    case_id=source_case_id,
                    related_case_id=target_case_id,
                    relationship_type="merged_into",
                    created_by=merged_by,
                    notes=f"Case merged into {target_case_id}",
                )
            )

            # An open source closes as merged away: what a merge concludes is
            # that this record is the same record as another, which is
            # `duplicate`, the category that writes no Verdict. Whatever the
            # source states, its conclusion is on the target's case_merged
            # activity; close_case's rules for a person's conclusion (#7004)
            # decide what stays on the source. A closed source is never closed
            # again: its closer, time and reason stand.
            from core.response.approval_service import (
                reparent_acts_for_merge,
                reparent_for_merge,
            )

            # The source's asks follow its evidence rather than settle (#5107).
            reparent_for_merge(session, source_case_id, target_case_id, merged_by)
            # Its other acts follow too (timed or not), so they are seen and
            # released on the target, and the source's close below leaves them.
            reparent_acts_for_merge(session, source_case_id, target_case_id)
            if source_open:
                self.close_case(
                    session,
                    source_case_id,
                    closure_category=ClosureCategory.DUPLICATE,
                    closed_by=merged_by,
                    closure_notes=f"Merged into {target_case_id}",
                    on_trail=False,
                    write=OPEN,
                )

            # The source's queued requests follow to an open target (#7080). A
            # closed target (an API merge) leaves them: the daemon drops them.
            if target.status != "closed":
                from core.storage.intake_queue import move_queued_requests

                move_queued_requests(session, source_case_id, target_case_id)

            if alerts_move and source_finding_ids:
                elastic_alert_sync.queue(
                    session,
                    target_case_id,
                    merged_by,
                    finding_ids=source_finding_ids,
                )

            # Moved asks no longer name the source. On an already-closed target
            # they would otherwise never appear in any closure notes (#6483).
            if target.status == "closed":
                append_closure_block(session, target_case_id, settling=False)

            # Both Cases changed what they hold, whether or not the close ran.
            reconcile_case_safely(session, source_case_id)
            reconcile_case_safely(session, target_case_id)

            source.description = (source.description or "") + (
                f"\n\n[MERGED] This case was merged into {target_case_id} "
                f"by {merged_by} on {now.isoformat()}Z"
            )
            # The details were filled in after the activity was appended.
            flag_modified(target, "activities")
            _review_after_merge(session, target, merged_activity)
            carried = owner.get("carried")
            # One entry, on the target. The trail's case filter also matches
            # source_case_id, so the source's record finds it too.
            case_trail.append_or_legacy(
                session,
                action=case_trail.MERGE,
                signed_in=merged_by,
                case_id=target_case_id,
                ids=lambda: {
                    "source_case_id": source_case_id,
                    "findings_moved": moved_findings,
                    # Who the merge made owner, as a principal id; not an assignment.
                    "carried_owner": carried and principal_of(session, carried),
                },
            )
        # After the commit, so a run told of the merge finds it made (#7105).
        _tell_moved_runs(source_case_id, target_case_id, merged_by)
        if source_threads is not None:
            source_threads.extend(threads)
        return moved_findings
