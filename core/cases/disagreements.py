"""Where a person overruled an agent, read from the case trail (#7060).

No table of its own: each row is worked out from a case's ``case.close`` and
``case.reopen`` entries in seq order, from an investigation's verdict where
the run never closed, from a late run's note (#7074) and from a run's refused
close (#7115), and from an agent's challenge to a person's conclusion (#7140). A kind
is one source function: one more entry in ``SOURCES``, not a rewrite.

Who closed is read only through ``closer_kind``, and a side only through
``closure_says_real``. Nothing is guessed: an entry that cannot say who closed
or reopened (older than #7087's ``channel``), or a run that is not a row in
``workflow_runs``, makes no row.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

from sqlalchemy import text

from core.agents.run_record import FIRST_TERMINAL
from core.cases.agent_closure import CALLER_UNAUTHENTICATED
from core.cases.closure import (
    ANSWER_CHANGE,
    ANSWER_KEEP,
    ANSWER_NO_LONGER_HOLDS,
    CHANNEL_AGENT,
    CHANNEL_COOKIE,
    CHANNEL_LOCAL,
    KIND_PERSON,
    KIND_RUN,
    api_category,
    closer_kind,
    closure_says_real,
    exact_outcome,
)

CLOSE = "case.close"
REOPEN = "case.reopen"
# A late run's note: the journal entry that names its run (``late_run``) and what
# it concluded (``disposition``), written with the note (case_trail.append_update).
LATE = "case.journal"
# A run's close a person's standing conclusion refused (run_bridge_router.REFUSED_AUDIT).
REFUSED = "case.close.refused"
# An agent's challenge to a person's conclusion (case_trail.CHALLENGE): raised, more
# evidence, then answered by a person or ended with no answer.
CHALLENGE = "case.challenge"
# The channels whose close or reopen is a person's here (dev mode's local account
# is labelled as such on the row).
PERSON_CHANNELS = (CHANNEL_COOKIE, CHANNEL_LOCAL)
PERIODS = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}

# How a disagreement stands now: its latest stage.
REOPENED = "reopened"  # reopened, the person has not concluded yet
CONCLUDED = "concluded"  # a person closed on the other side
AGREED = "agreed"  # reopened, then a person closed on the same side
NO_SIDE = "no_side"  # reopened, then closed with a conclusion that takes no side
CLOSED_AGAIN = "closed_again"  # reopened, then someone else closed it again
STANDS = "stands"  # a run disagrees, and the person's close stands
# A challenge's stages: open until a person answers it or it ends unanswered.
CHALLENGE_OPEN = "open"
KEPT = ANSWER_KEEP
CHANGED = ANSWER_CHANGE
NO_LONGER_HOLDS = ANSWER_NO_LONGER_HOLDS
ENDED = "ended"

_UUID = (
    "'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'"
)


@dataclass
class Entry:
    """One ``case.close`` or ``case.reopen`` entry, with who it names."""

    seq: int
    at: datetime
    action: str
    payload: Mapping[str, Any]
    actor_text: Optional[str]
    operator_text: Optional[str]
    # Set for a run's close once ``workflow_runs`` says the run exists.
    run_id: Optional[str] = None

    @property
    def kind(self) -> Optional[str]:
        """``closer_kind`` of this entry; None when the entry cannot say (no channel)."""
        channel = self.payload.get("channel")
        return closer_kind(channel, self.run_id) if channel else None

    @property
    def by_person(self) -> bool:
        return self.payload.get("channel") in PERSON_CHANNELS

    @property
    def answers_containment(self) -> bool:
        """A reopen made to answer a containment item: not a disagreement."""
        return self.payload.get("answers_containment") is True

    @property
    def side(self) -> Optional[bool]:
        return closure_says_real(self.payload.get("category"))

    @property
    def run_side(self) -> Optional[bool]:
        """The side a late run's disposition takes, as the agreement figure reads it."""
        from core.reporting.analytics_service import _NOT_REAL, _REAL

        said = self.payload.get("disposition")
        return True if said in _REAL else False if said in _NOT_REAL else None


@dataclass
class Row:
    """One disagreement at its latest stage."""

    source: str
    case_id: str
    stage: str
    agent: Dict[str, Any]
    person: Dict[str, Any]
    disagreed_at: datetime
    latest_at: datetime
    reopened_at: Optional[datetime] = None
    ended_by: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)


def _conclusion(category: Optional[str]) -> Dict[str, Any]:
    """A stored category as the API carries it: the old word, plus the exact outcome."""
    return {
        "closure_category": api_category(category),
        "outcome": exact_outcome(category),
        "side": {True: "attack", False: "no_attack", None: None}[
            closure_says_real(category)
        ],
    }


def _reason(entry: Entry) -> Dict[str, Any]:
    """The reason beside the hash: given, none given, erased, or not recorded."""
    given = entry.payload.get("reason_given")
    if given is None:
        # A reopen from before #7003 kept its reason beside the hash without the flag.
        if entry.action == REOPEN and entry.operator_text:
            return {"reason": entry.operator_text, "reason_state": "given"}
        return {"reason": None, "reason_state": "not_recorded"}
    if not given:
        return {"reason": None, "reason_state": "none"}
    if entry.operator_text:
        return {"reason": entry.operator_text, "reason_state": "given"}
    return {"reason": None, "reason_state": "erased"}


def authority(payload: Mapping[str, Any]) -> str:
    """What permitted a model's close; "not recorded" when none is stored."""
    from core.cases.case_record import authority_text

    said = payload.get("authority")
    return authority_text(said) if isinstance(said, Mapping) else "not recorded"


def _run_side(entry: Entry, workflows: Mapping[str, str]) -> Dict[str, Any]:
    """The agent's conclusion when a run closed the case."""
    return {
        "kind": "close",
        "at": entry.at,
        "run_id": entry.run_id,
        "workflow_id": workflows.get(entry.run_id or ""),
        "authority": authority(entry.payload),
        **_conclusion(entry.payload.get("category")),
    }


def _late_side(entry: Entry, workflows: Mapping[str, str]) -> Dict[str, Any]:
    """The agent's conclusion when a run delivered to a closed case."""
    run_id = entry.payload["late_run"]
    side = entry.run_side
    return {
        "kind": "late_run",
        "at": entry.at,
        "run_id": run_id,
        "workflow_id": workflows.get(run_id),
        "authority": None,
        "disposition": entry.payload.get("disposition"),
        "closure_category": None,
        "outcome": None,
        "side": "attack" if side else "no_attack",
    }


def _person_side(entry: Entry) -> Dict[str, Any]:
    name = (entry.actor_text or "").strip()
    return {
        # A reopen by dev mode's account carries the unauthenticated sentinel, not a name.
        "name": name if name and name != CALLER_UNAUTHENTICATED else None,
        "at": entry.at,
        "local_account": entry.payload.get("channel") == CHANNEL_LOCAL,
        **_reason(entry),
    }


@dataclass
class Walk:
    """One case's entries in order, and what the sources read from them."""

    case_id: str
    entries: List[Entry]
    workflows: Mapping[str, str]
    # Newest investigation verdicts, oldest first: (time, run, workflow, side).
    verdicts: List[tuple]
    # Principal id -> the name read now (None once erased).
    names: Mapping[str, Optional[str]] = field(default_factory=dict)


# A source reads one case's walk and yields rows; see SOURCES.
Source = Callable[[Walk], Iterable[Row]]


def reopened_agent_close(walk: Walk) -> Iterable[Row]:
    """A person reopened a run's close; ended by what happened to the case next.

    A reopen names no close, so it pairs with the case.close before it in seq order.
    """
    standing: Optional[Entry] = None
    reopened: Optional[Entry] = None  # the run's close a person reopened
    row: Optional[Row] = None
    for e in walk.entries:
        if e.action == CLOSE:
            if row is not None:
                if e.by_person:
                    row.stage = (
                        NO_SIDE
                        if e.side is None or reopened.side is None
                        else AGREED if e.side == reopened.side else CONCLUDED
                    )
                    row.person = {
                        **_person_side(e),
                        "reopen_reason": row.person["reason"],
                    }
                else:
                    # Someone else's close: the person stays the one who reopened.
                    row.stage, row.ended_by = CLOSED_AGAIN, e.kind
                row.latest_at = e.at
                row.extra["closed"] = _conclusion(e.payload.get("category"))
                yield row
                row = None
            standing = e
        elif e.action == REOPEN and e.by_person and standing is not None:
            if e.answers_containment:
                standing = None  # reopened, but no one disagreed
                continue
            if standing.kind == KIND_RUN:
                reopened = standing
                row = Row(
                    source="reopened",
                    case_id=walk.case_id,
                    stage=REOPENED,
                    agent=_run_side(standing, walk.workflows),
                    person=_person_side(e),
                    disagreed_at=e.at,
                    latest_at=e.at,
                    reopened_at=e.at,
                )
            standing = None  # a close is reopened once
    if row is not None:
        yield row


def concluded_over_agent(walk: Walk) -> Iterable[Row]:
    """A person closed on the other side of what an agent concluded.

    The agent's conclusion is the run's close that stood before, or, where no
    close came before, the newest investigation verdict before the person's
    close. A close right after a person reopened a run's close is the same row
    ``reopened_agent_close`` yields, so it is not repeated here.
    """
    standing: Optional[Entry] = None
    after_reopen = False
    for e in walk.entries:
        if e.action == LATE:
            continue  # a late run's note is late_run_over_person's
        if e.action == REOPEN:
            if e.answers_containment:
                continue  # not the person's reopen: the agent's close stands
            after_reopen = after_reopen or (
                e.by_person and standing is not None and standing.kind == KIND_RUN
            )
            continue
        agent = None
        if e.by_person and e.side is not None and not after_reopen:
            if standing is not None:
                if standing.kind == KIND_RUN and standing.side == (not e.side):
                    agent = _run_side(standing, walk.workflows)
            else:
                # No close before: the run never concluded, so its newest verdict does.
                said = [v for v in walk.verdicts if v[0] <= e.at]
                if said and said[-1][3] == (not e.side):
                    at, run_id, workflow_id, side = said[-1]
                    agent = {
                        "kind": "verdict",
                        "at": at,
                        "run_id": run_id,
                        "workflow_id": workflow_id,
                        "authority": "not recorded",
                        "closure_category": None,
                        "outcome": None,
                        "side": "attack" if side else "no_attack",
                    }
        if agent is not None:
            yield Row(
                source="concluded",
                case_id=walk.case_id,
                stage=CONCLUDED,
                agent=agent,
                person=_person_side(e),
                disagreed_at=e.at,
                latest_at=e.at,
                extra={"closed": _conclusion(e.payload.get("category"))},
            )
        standing, after_reopen = e, False


def late_run_over_person(walk: Walk) -> Iterable[Row]:
    """A run delivered after a person closed the case on the other side.

    The standing close is the last ``case.close`` before the run's note that no
    reopen followed; it must be a person's and say a side, and the run's
    disposition the opposite one. The case stays closed until a person acts, so
    the row stands, then follows what happens to the case next.
    """
    standing: Optional[Entry] = None
    rows: List[Row] = []
    for e in walk.entries:
        if e.action == LATE:
            if (
                e.payload.get("late_run")
                and standing is not None
                and standing.by_person
                and standing.side is not None
                and e.run_side == (not standing.side)
            ):
                rows.append(
                    Row(
                        source="late_run",
                        case_id=walk.case_id,
                        stage=STANDS,
                        agent=_late_side(e, walk.workflows),
                        person=_person_side(standing),
                        disagreed_at=e.at,
                        latest_at=e.at,
                        extra={
                            "closed": _conclusion(standing.payload.get("category")),
                            "run_side": e.run_side,
                        },
                    )
                )
        elif e.action == REOPEN:
            for row in rows:
                if row.stage == STANDS and e.by_person and not e.answers_containment:
                    row.stage, row.reopened_at, row.latest_at = REOPENED, e.at, e.at
            standing = None
        elif e.action == CLOSE:
            # A close after the run's note, a reopen first or not, ends the row.
            for row in rows:
                if row.stage not in (STANDS, REOPENED):
                    continue
                if e.by_person:
                    row.stage = (
                        NO_SIDE
                        if e.side is None
                        else AGREED if e.side == row.extra["run_side"] else CONCLUDED
                    )
                else:
                    row.stage, row.ended_by = CLOSED_AGAIN, e.kind
                # ``closed`` stays the person's standing conclusion.
                row.latest_at = e.at
            standing = e
    return rows


def _stood_at(stood: Mapping[str, Any], fallback: datetime) -> datetime:
    """When the conclusion that stood was made, from the refusal's own copy."""
    try:
        return datetime.fromisoformat(stood["closed_at"]).replace(tzinfo=timezone.utc)
    except (KeyError, TypeError, ValueError):
        return fallback


def refused_by_conclusion(walk: Walk) -> Iterable[Row]:
    """A run's close was refused: a person's conclusion stood over it.

    One row per refusal entry, read with the conclusion it ran into (copied onto the
    entry, since a reopen does not end it). A standing closer that is not a person
    (the dev-mode local account, an outside caller) makes no row. The case is open,
    so the row stands until a person closes it again.
    """
    standing: Optional[Entry] = None
    rows: List[Row] = []
    for e in walk.entries:
        if e.action == REFUSED:
            stood = e.payload.get("stood") or {}
            kind = closer_kind(stood.get("channel"), stood.get("closed_by_run_id"))
            wanted = e.payload.get("wanted")
            if kind != KIND_PERSON or not wanted:
                continue
            by = standing if standing is not None and standing.by_person else None
            rows.append(
                Row(
                    source="refused",
                    case_id=walk.case_id,
                    stage=STANDS,
                    agent={
                        "kind": "refused",
                        "at": e.at,
                        "run_id": e.payload.get("run_id"),
                        "workflow_id": walk.workflows.get(
                            e.payload.get("run_id") or ""
                        ),
                        "authority": None,
                        "disposition": e.payload.get("disposition"),
                        **_conclusion(wanted),
                    },
                    person=(
                        _person_side(by)
                        if by
                        else {
                            "name": None,
                            "at": _stood_at(stood, e.at),
                            "local_account": False,
                            "reason": None,
                            "reason_state": "not_recorded",
                        }
                    ),
                    disagreed_at=e.at,
                    latest_at=e.at,
                    extra={
                        "closed": _conclusion(stood.get("category")),
                        "run_side": closure_says_real(wanted),
                    },
                )
            )
        elif e.action == CLOSE:
            # A close after the refusal ends the row; ``closed`` stays what stood.
            for row in rows:
                if row.stage != STANDS:
                    continue
                if e.by_person:
                    run_side = row.extra["run_side"]
                    row.stage = (
                        NO_SIDE
                        if e.side is None or run_side is None
                        else AGREED if e.side == run_side else CONCLUDED
                    )
                else:
                    row.stage, row.ended_by = CLOSED_AGAIN, e.kind
                row.latest_at = e.at
            standing = e
    return rows


def _challenge_row(walk: Walk, e: Entry, standing: Optional[Entry]) -> Optional[Row]:
    """The row a ``raised`` challenge starts, or None where the conclusion it
    challenged was not a person's console close (a run's, chat's, a token's, Jira's,
    the dev-mode account's: ``closer_kind`` says person only for the cookie)."""
    stood = e.payload.get("stood") or {}
    if closer_kind(
        stood.get("channel"), stood.get("closed_by_run_id")
    ) != KIND_PERSON or not e.payload.get("conclusion"):
        return None
    by = standing if standing is not None and standing.by_person else None
    person = (
        _person_side(by)
        if by
        else {
            "name": None,
            "at": _stood_at(stood, e.at),
            "local_account": False,
            "reason": None,
            "reason_state": "not_recorded",
        }
    )
    # The closer's name as the principal has it now, so an erasure reaches it.
    person["name"] = walk.names.get(stood.get("closed_by") or "")
    return Row(
        source="challenge",
        case_id=walk.case_id,
        stage=CHALLENGE_OPEN,
        agent={
            "kind": "challenge",
            "at": e.at,
            "run_id": e.payload.get("run_id"),
            "workflow_id": walk.workflows.get(e.payload.get("run_id") or ""),
            "authority": authority(e.payload),
            **_conclusion(e.payload.get("conclusion")),
        },
        person=person,
        disagreed_at=e.at,
        latest_at=e.at,
        extra={
            "closed": _conclusion(stood.get("category")),
            "challenge": {
                "evidence_count": 1,
                "from_case": e.payload.get("from_case"),
                "answer": None,
                "answered_by": None,
                "answered_at": None,
                "answer_reason": None,
                "answer_reason_state": None,
                "changed_to": None,
                "ended_reason": None,
            },
        },
    )


def challenged_conclusion(walk: Walk) -> Iterable[Row]:
    """An agent challenged a person's conclusion; one row per challenge.

    A ``raised`` entry starts a row, ``evidence`` entries add to it, and an
    ``answered`` or ``ended`` entry ends it. The next ``raised`` is a new row.
    Nothing a person does to the case afterwards (a close, a reopen, a merge)
    changes it. The ending is read from the entries, since the closure row keeps
    only the latest challenge.
    """
    standing: Optional[Entry] = None
    row: Optional[Row] = None
    for e in walk.entries:
        if e.action == CLOSE:
            standing = e
        elif e.action != CHALLENGE:
            continue
        else:
            event = e.payload.get("event")
            if event == "raised":
                if row is not None:
                    yield row
                row = _challenge_row(walk, e, standing)
            elif row is None:
                continue  # a challenge that is no row, or one before the trail starts
            elif event == "evidence":
                row.extra["challenge"]["evidence_count"] += 1
                row.latest_at = e.at
            elif event in ("answered", "ended"):
                said = row.extra["challenge"]
                row.latest_at = e.at
                if event == "ended":
                    row.stage, said["ended_reason"] = ENDED, e.payload.get("reason")
                else:
                    answer = e.payload.get("answer")
                    row.stage = (
                        answer
                        if answer in (KEPT, CHANGED, NO_LONGER_HOLDS)
                        else CHANGED
                    )
                    # An answer always has a reason beside the hash; none left is erased.
                    given = bool(e.operator_text)
                    said.update(
                        answer=answer,
                        answered_by=(e.actor_text or "").strip() or None,
                        answered_at=e.at,
                        answer_reason=e.operator_text or None,
                        answer_reason_state="given" if given else "erased",
                        changed_to=(
                            _conclusion(e.payload.get("category"))
                            if answer == ANSWER_CHANGE
                            else None
                        ),
                    )
                yield row
                row = None
    if row is not None:
        yield row


# Each kind of disagreement is one source.
SOURCES: tuple[Source, ...] = (
    reopened_agent_close,
    concluded_over_agent,
    late_run_over_person,
    refused_by_conclusion,
    challenged_conclusion,
)


def _candidates(session, since: datetime, until: datetime) -> List[str]:
    """Cases with a person's close or reopen, a late run's note, a refused close or a
    raised challenge, in the period, from the partial time indexes."""
    return [
        r[0]
        for r in session.execute(
            text(
                "SELECT payload->>'case_id' FROM audit_trail"
                " WHERE occurred_at >= :since AND occurred_at < :until"
                " AND payload->>'action' IN ('case.close', 'case.reopen')"
                " AND payload->>'channel' = ANY(:channels)"
                " AND payload->>'case_id' IS NOT NULL"
                " UNION SELECT payload->>'case_id' FROM audit_trail"
                " WHERE occurred_at >= :since AND occurred_at < :until"
                " AND payload->>'action' = 'case.journal'"
                " AND payload->>'late_run' IS NOT NULL"
                " AND payload->>'case_id' IS NOT NULL"
                " UNION SELECT payload->>'case_id' FROM audit_trail"
                " WHERE occurred_at >= :since AND occurred_at < :until"
                " AND payload->>'action' = 'case.close.refused'"
                " AND payload->>'case_id' IS NOT NULL"
                " UNION SELECT payload->>'case_id' FROM audit_trail"
                " WHERE occurred_at >= :since AND occurred_at < :until"
                " AND payload->>'action' = 'case.challenge'"
                " AND payload->>'event' = 'raised'"
                " AND payload->>'case_id' IS NOT NULL"
            ),
            {"since": since, "until": until, "channels": list(PERSON_CHANNELS)},
        )
    ]


def _entries(session, case_ids: List[str]) -> Dict[str, List[Entry]]:
    """Each case's closes, reopens, late-run notes, refused closes and challenges in
    seq order, from the case index."""
    out: Dict[str, List[Entry]] = {c: [] for c in case_ids}
    for r in session.execute(
        text(
            "SELECT payload->>'case_id', seq, occurred_at, payload, actor_text, operator_text"
            " FROM audit_trail WHERE payload->>'case_id' = ANY(:ids)"
            " AND (payload->>'action' IN ('case.close', 'case.reopen', 'case.close.refused',"
            " 'case.challenge')"
            " OR (payload->>'action' = 'case.journal' AND payload->>'late_run' IS NOT NULL))"
            " ORDER BY seq"
        ),
        {"ids": case_ids},
    ):
        out[r[0]].append(Entry(r[1], r[2], r[3]["action"], r[3], r[4], r[5]))
    return out


def _establish(session, walks: Dict[str, List[Entry]]) -> Dict[str, str]:
    """Set ``run_id`` on a close only where the id is a real workflow run.

    A close from before #7203 stored chat, token and MCP closes on the agent
    channel, and could carry a run id (chat's claims have one). Only a run that
    exists is a Vigil run, which is the test migration 0212 used. A late run's
    note, a refusal and a challenge name their run from Vigil's own delivery, so only
    the workflow is read.
    Returns ``{run_id: workflow_id}``.
    """
    late_runs = {
        e.payload["late_run"] if e.action == LATE else e.payload["run_id"]
        for entries in walks.values()
        for e in entries
        if (e.action == LATE and e.payload.get("late_run"))
        or (e.action in (REFUSED, CHALLENGE) and e.payload.get("run_id"))
    }
    close_runs = {
        e.payload.get("run_id")
        for entries in walks.values()
        for e in entries
        if e.action == CLOSE
        and e.payload.get("channel") == CHANNEL_AGENT
        and e.payload.get("run_id")
    }
    if not close_runs and not late_runs:
        return {}
    found = dict(
        session.execute(
            text(
                "SELECT run_id, workflow_id FROM workflow_runs WHERE run_id = ANY(:ids)"
            ),
            {"ids": sorted(close_runs | late_runs)},
        ).all()
    )
    for entries in walks.values():
        for e in entries:
            run = e.payload.get("run_id")
            if (
                e.action == CLOSE
                and e.payload.get("channel") == CHANNEL_AGENT
                and run in found
            ):
                e.run_id = run
    return found


def _names(session, walks: Dict[str, List[Entry]]) -> Dict[str, Optional[str]]:
    """The name now of each person whose conclusion a challenge put in question: the
    principal's label, which erasure blanks. The trail holds only the principal id."""
    ids = {
        e.payload["stood"]["closed_by"]
        for entries in walks.values()
        for e in entries
        if e.action == CHALLENGE
        and isinstance(e.payload.get("stood"), Mapping)
        and e.payload["stood"].get("closed_by")
    }
    if not ids:
        return {}
    return dict(
        session.execute(
            text(
                "SELECT principal_id, label FROM principals WHERE principal_id = ANY(:ids)"
            ),
            {"ids": sorted(ids)},
        ).all()
    )


def _verdicts(session, case_ids: List[str]) -> Dict[str, List[tuple]]:
    """Each case's investigation verdicts, oldest first, with the side the agreement
    figure gives them (``_REAL``, ``_NOT_REAL``); None when a verdict took none."""
    from core.reporting.analytics_service import _NOT_REAL, _REAL

    out: Dict[str, List[tuple]] = {c: [] for c in case_ids}
    rows = session.execute(
        text(
            "SELECT r.trigger_context->>'case_id', r.run_id, r.workflow_id, e.ts,"
            " e.payload->>'disposition'"
            " FROM workflow_runs r JOIN agent_events e ON e.run_id ="
            f" CAST(substring(r.run_id FROM {_UUID}) AS uuid)"
            " WHERE r.trigger_context->>'case_id' = ANY(:ids) AND r.deleted_at IS NULL"
            f" AND {FIRST_TERMINAL} AND e.run_kind = 'investigate'"
            " AND coalesce(e.payload->>'disposition', '') <> ''"
            # A case opened from a re-check is left out, as the agreement figure leaves it.
            " AND NOT EXISTS (SELECT 1 FROM cases c WHERE c.case_id ="
            " r.trigger_context->>'case_id' AND c.recheck_mark IS NOT NULL)"
            " ORDER BY e.ts, e.seq"
        ),
        {"ids": case_ids},
    )
    for case_id, run_id, workflow_id, ts, disposition in rows:
        # Any other disposition is the newest verdict, taking no side.
        side = disposition in _REAL if disposition in _REAL | _NOT_REAL else None
        out[case_id].append((ts, run_id, workflow_id, side))
    return out


def history_start(session) -> Optional[datetime]:
    """When the trail's oldest entry was made: the audit retention's start."""
    return session.execute(
        text("SELECT occurred_at FROM audit_trail ORDER BY seq LIMIT 1")
    ).scalar()


def disagreements(
    session, since: datetime, until: datetime
) -> tuple[List[Row], Optional[datetime]]:
    """Every disagreement whose person disagreed in ``[since, until)``, newest
    first, and where the history starts."""
    if not session.execute(text("SELECT to_regclass('audit_trail')")).scalar():
        return [], None
    started = history_start(session)
    case_ids = _candidates(session, since, until)
    if not case_ids:
        return [], started
    entries = _entries(session, case_ids)
    workflows = _establish(session, entries)
    verdicts = _verdicts(session, case_ids)
    names = _names(session, entries)
    rows: List[Row] = []
    for case_id in case_ids:
        walk = Walk(case_id, entries[case_id], workflows, verdicts[case_id], names)
        for source in SOURCES:
            rows.extend(r for r in source(walk) if since <= r.disagreed_at < until)
    rows.sort(key=lambda r: (r.disagreed_at, r.case_id), reverse=True)
    return rows, started


def period_bounds(
    period: Optional[str],
    since: Optional[datetime],
    until: Optional[datetime],
    now: Optional[datetime] = None,
) -> tuple[datetime, datetime]:
    """The list's window: a named period back from now, or two dates (``until`` is
    the end of its day)."""
    now = now or datetime.now(timezone.utc)
    if since is not None or until is not None:
        end = (until + timedelta(days=1)) if until else now + timedelta(seconds=1)
        return (since or datetime(1970, 1, 1, tzinfo=timezone.utc)), end
    return now - PERIODS[period or "7d"], now + timedelta(seconds=1)


def _restricted_when_deleted(session, case_ids: List[str]) -> set:
    """Deleted cases whose trail last said restricted: nobody can say who could
    read them, so their rows are left out for everyone."""
    return {
        r[0]
        for r in session.execute(
            text(
                "SELECT DISTINCT ON (payload->>'case_id') payload->>'case_id',"
                " payload->>'action' FROM audit_trail"
                " WHERE payload->>'case_id' = ANY(:ids)"
                " AND payload->>'action' IN ('case.restrict', 'case.unrestrict')"
                " ORDER BY payload->>'case_id', seq DESC"
            ),
            {"ids": case_ids},
        )
        if r[1] == "case.restrict"
    }


def _item(row: Row, title: Optional[str], deleted: bool) -> Dict[str, Any]:
    return {
        "case_id": row.case_id,
        "title": title,
        "deleted": deleted,
        "source": row.source,
        "stage": row.stage,
        "ended_by": row.ended_by,
        "agent": row.agent,
        "person": row.person,
        "closed": row.extra.get("closed"),
        "challenge": row.extra.get("challenge"),
        "disagreed_at": row.disagreed_at,
        "reopened_at": row.reopened_at,
        "latest_at": row.latest_at,
    }


def listing(
    session,
    *,
    period: Optional[str],
    since: Optional[datetime],
    until: Optional[datetime],
    limit: int,
    offset: int,
) -> Dict[str, Any]:
    """One page of the list for the caller. A case the caller may not read is left
    out of the rows and the total, and counted in ``left_out``."""
    from sqlalchemy import select

    from core.auth.permissions import may_read_case
    from core.storage.models import Case

    start, end = period_bounds(period, since, until)
    found, started = disagreements(session, start, end)
    ids = sorted({r.case_id for r in found})
    cases = (
        {
            c.case_id: c
            for c in session.execute(
                select(Case).where(Case.case_id.in_(ids))
            ).scalars()
        }
        if ids
        else {}
    )
    gone = [i for i in ids if i not in cases]
    secret = _restricted_when_deleted(session, gone) if gone else set()
    kept, left_out = [], 0
    for r in found:
        case = cases.get(r.case_id)
        if case is None and r.case_id not in secret:
            kept.append(_item(r, None, True))
        elif case is not None and may_read_case(case):
            kept.append(_item(r, case.title or "", False))
        else:
            left_out += 1
    return {
        "rows": kept[offset : offset + limit],
        "total": len(kept),
        "limit": limit,
        "offset": offset,
        "has_more": offset + limit < len(kept),
        "left_out": left_out,
        "history_starts": started,
        "since": start,
        "until": end,
    }
