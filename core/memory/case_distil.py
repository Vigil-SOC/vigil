"""The Case Distil (#733): a closed Case becomes a Verdict.

A Case is a Hypothesis, implicitly. Opening one asserts that the activity is
real and malicious; closing it answers that. So the case id is the
``hypothesis_id``, the title is the statement, and the closure category is the
outcome. A closure is a conclusion and not an observation -- what was *observed*
were the Case's Findings -- so this writes a Verdict and its sources, and never a
Sighting.

**Why this polls state rather than hooking a close.** There is no single
category-bearing close in this codebase. Analysts close by PATCHing ``status``
to ``closed``; the dedicated ``POST /cases/{id}/close`` records a category and
is not what the console calls; the MCP tool closes on its own; ``merge_cases``
closes the source of a merge. A hook on any one of them would miss the path the
issue exists for. Polling the closed *state* catches every writer that exists
and every writer added later, needs no change to any of them, and makes a
re-close or a re-categorised closure a re-derive rather than a duplicate.

The mapping's whole input is the Case: its closure row, its Findings and its
IOCs. Nothing is asked of a model and nothing is extracted from prose. That is
deliberate -- the entity extractor lives in the harness (TypeScript) and a second
implementation here would drift while only one is gated, which is the same
argument ``core/memory/distil.py`` makes about the fold.

Idempotency, the marker and the delete-then-insert are shared with the hunt
Distil, and the marker is keyed by investigation rather than by run, which is
what lets a Case take one at all.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from sqlalchemy import func, text
from sqlalchemy.orm import Session, noload
from sqlalchemy.orm.attributes import flag_modified

from core.cases.closure import (
    CLOSURE_OUTCOMES,
    ClosureCategory,
    open_challenge,
    says_false,
    trust_word,
)
from core.ingestion.sample_alerts import practice_case_sql
from core.memory.distil import (
    DEFAULT_BATCH,
    FailureKey,
    clear_failure,
    clear_investigation,
    write_marker,
    write_with_retry,
)
from core.memory.entity_keys import entity_key
from core.memory.recall_contract import (
    ENTITY_KEY_TYPES,
    VERDICT_SUBJECT_CAP,
    InvestigationKind,
    Stance,
    Trust,
    VerdictOutcome,
    WindowSource,
    bounded_prose,
)
from core.memory.source_tier import InvestigationKind as TierKind
from core.memory.source_tier import SourceTier, resolve_source_tier
from core.storage.entity_context import context_candidates
from core.storage.models import (
    Case,
    CaseClosureInfo,
    CaseIOC,
    EpisodicCoverageEntry,
    EpisodicDistilMarker,
    EpisodicVerdict,
    EpisodicVerdictSource,
    Finding,
    case_findings,
)
from core.storage.shared_ioc_repository import TYPE_ALIASES
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

# Bumped when the mapping below changes what it writes. Separate from the hunt
# Distil's version: re-deriving is delete-then-insert scoped to one
# investigation, and a change to how a Case maps must not re-offer every hunt.
# 2: IOC type aliases folded (#4160).
# 3: POSIX process paths and URL paths keep their case (#4542).
# 4: coverage entries, one per IOC key, uncapped (#5293).
# 5: subjects also take the ``agent:`` keys of the Case's Findings, so a closure
#    on an undeclared agent is recalled on the agent's key (#5661).
CASE_DISTIL_MAPPING_VERSION = 5

# A closure's outcome as coverage reads it, derived from ``CLOSURE_OUTCOMES``:
# a false positive (false alarm, expected activity) is a disproven check here,
# and duplicate checked nothing. Every older word maps as it did, so no stored
# close re-derives (no version bump for #7007).
_COVERAGE_OUTCOMES: Dict[ClosureCategory, str] = {
    category: {
        VerdictOutcome.PROVEN: "proven",
        VerdictOutcome.FALSE_POSITIVE: "disproven",
    }.get(outcome, "inconclusive")
    for category, outcome in CLOSURE_OUTCOMES.items()
}

# The closures whose Verdict a mark contradicts (see ``flag_mark``): every one
# that did not say the activity was not real.
_MARKED_VERDICTS = frozenset(
    c.value
    for c, o in CLOSURE_OUTCOMES.items()
    if o is not VerdictOutcome.FALSE_POSITIVE
)

# Cases whose episodic rows disagree with their current state, in both
# directions: closed ones whose Verdict is missing, stale, or derived at another
# version, and reopened ones still holding a Verdict they have retracted.
#
# The second direction is why the marker is joined without the version and the
# version compared in the predicate instead. Matching it in the join would make
# a marker at any other version invisible, and a reopened Case would keep a
# Verdict nothing could see to withdraw.
#
# ``closed_at`` and ``updated_at`` are naive UTC on these tables and
# ``concluded_at`` is timestamptz, so the close instant is cast rather than
# compared across the two -- an implicit cast reads a naive value in the
# server's zone and silently shifts the comparison.
#
# Two signals, not one date (#7079). A Verdict is dated by ``concluded_at``, when
# the conclusion was made, so an edit to an old conclusion does not make it look
# new and an Agree does re-date it. But what a Verdict says about a Case is drawn
# from the Case's Findings as much as from its closure, and a merge moves Findings
# across without touching either closure, so any edit (``updated_at``) must still
# make the Case be read again. The marker records the edit it saw in its own
# ``case_updated_at``, apart from the date it carries. A Case with no closure row
# is dated by ``updated_at``. ``GREATEST`` ignores nulls in the terms below.
#
# The failure join is the hunt poll's, against this table -- see
# ``core/memory/distil.py`` for what it is for. Two things are this poll's own.
#
# The predicate is ANDed over both directions: a withdrawal that keeps failing
# is as much a subject to stop hammering as a closure that does.
#
# And the failure only counts while the Case has not moved since it was
# recorded. A hunt's input is a frozen fold, so "this will not become mappable
# by being read again" holds and a refusal there waits forever. A Case's input
# is live rows, and this module polls state precisely so that a re-close or a
# re-categorisation is a re-derive. Without this clause a Case that failed --
# refused, and so parked at ``RETRY_NEVER`` -- would stay unwritten through every
# later edit that fixed it, and the staleness test above would be unreachable
# behind the failure predicate. Cast for the same reason that test is: these
# columns are naive UTC and ``last_failed_at`` is timestamptz.
#
# A false-positive mark or clear on a closed Case (``flag_mark``) moves neither
# of those, so it has its own signal: ``cases.ioc_marks_at``, offered until the
# marker has seen that value. It counts as the Case moving for the failure test
# too, so a write that failed before the mark does not hide the Case.
#
# A closed Case whose conclusion is under an open challenge (``open_challenge``:
# an object with neither a truthy ``answered`` nor a truthy ``ended``) holds no
# Verdict, so it is offered only while it still has a marker to withdraw. Once
# answered or ended, the missing marker offers it again; the challenge never
# moves the date a Verdict records. Both branches must test the same predicate,
# or a Case is offered on every tick or never.
_CANDIDATES = text("""
    SELECT c.case_id AS case_id
    FROM cases c
    LEFT JOIN case_closure_info i ON i.case_id = c.case_id
    LEFT JOIN episodic_distil_markers m
           ON m.investigation_kind = 'case'
          AND m.investigation_id = c.case_id
    LEFT JOIN episodic_distil_failures f
           ON f.investigation_kind = 'case'
          AND f.failure_key = c.case_id
          AND f.distil_version = :version
          AND f.last_failed_at >= (
                GREATEST(
                  i.closed_at, i.concluded_at, c.updated_at, c.ioc_marks_at
                ) AT TIME ZONE 'UTC'
              )
    WHERE (f.failure_key IS NULL OR f.next_attempt_at <= now())
      AND (
        (
          c.status = 'closed'
          AND jsonb_typeof(i.challenge) = 'object'
          AND COALESCE(i.challenge->'answered', 'null'::jsonb)
              IN ('null'::jsonb, 'false'::jsonb)
          AND COALESCE(i.challenge->'ended', 'null'::jsonb)
              IN ('null'::jsonb, 'false'::jsonb)
          AND m.investigation_id IS NOT NULL
        )
        OR (
          c.status = 'closed'
          AND NOT COALESCE(
            jsonb_typeof(i.challenge) = 'object'
            AND COALESCE(i.challenge->'answered', 'null'::jsonb)
                IN ('null'::jsonb, 'false'::jsonb)
            AND COALESCE(i.challenge->'ended', 'null'::jsonb)
                IN ('null'::jsonb, 'false'::jsonb),
            false
          )
          AND (
            m.investigation_id IS NULL
            OR m.distil_version <> :version
            OR m.concluded_at < (
              COALESCE(i.concluded_at, c.updated_at) AT TIME ZONE 'UTC'
            )
            OR m.case_updated_at IS NULL
            OR m.case_updated_at < c.updated_at
            OR (
              c.ioc_marks_at IS NOT NULL
              AND m.ioc_marks_at IS DISTINCT FROM c.ioc_marks_at
            )
          )
        )
        OR (c.status <> 'closed' AND m.investigation_id IS NOT NULL)
      )
    ORDER BY GREATEST(
      i.closed_at, i.concluded_at, c.updated_at, c.ioc_marks_at
    ) DESC, c.case_id
    LIMIT :limit
    """)


class CaseDistilRefused(RuntimeError):
    """A Case this job will not map. Raised rather than written around."""


@dataclass(frozen=True)
class ClosedCase:
    """One closed Case and everything a Verdict built from it needs.

    Read once, refused once if the Case records no instant it closed at, and
    then carried whole: no row can be built from a subset of these, and passing
    them separately invites a caller to build one from the wrong Case's closure.

    That the Case is closed at all is the caller's question, settled before this
    is built -- a Case that is not closed is withdrawn rather than mapped.
    """

    case: Case
    closure: Optional[CaseClosureInfo]
    concluded_at: datetime

    @property
    def category(self) -> Optional[ClosureCategory]:
        """What the closure determined, or None if it said something else.

        A Case closed without a closure row -- a status edit that predates the
        console recording one, or a direct write to the status column -- is not
        a Case with an unknown determination. It is a Case closed with no
        determination stated, which is exactly what ``unspecified`` says.

        None is the other thing: the API states this vocabulary and rejects
        anything outside it, but the column is free text and rows predating that
        exist, so a value nobody here can map is representable rather than a
        crash. The caller writes no Verdict for it and says so.
        """
        if self.closure is None:
            return ClosureCategory.UNSPECIFIED
        recorded = (self.closure.closure_category or "").strip()
        if not recorded:
            return ClosureCategory.UNSPECIFIED
        try:
            return ClosureCategory(recorded)
        except ValueError:
            return None

    @property
    def trust(self) -> Trust:
        """Who concluded, from what the close recorded rather than from a name.

        Absent -- a legacy row, or a close that never wrote one -- reads as
        ``agent``. That understates rather than overstates: ``analyst`` is the
        highest-trust record this system produces, and a close nobody can
        attribute has not earned it. A close made in Jira reads as ``jira``.
        """
        channel = (self.closure.close_channel if self.closure is not None else "") or ""
        return Trust(trust_word(channel))


_EPOCH = datetime.min.replace(tzinfo=timezone.utc)


def _utc(value: Optional[datetime]) -> Optional[datetime]:
    """A naive column value read as the UTC it was written as.

    These tables store naive UTC (``core.time.utcnow``) and the episodic columns
    are ``timestamptz``. Attaching the zone here is what stops a deployment
    outside UTC writing a window shifted by its own offset.
    """
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class _IocKey:
    """One Entity Key the Case's IOCs name, and the mark on it if there is one.

    The mark is the newest one taken whole (maker, channel, time), never a mix.
    ``channel`` is None for a mark made before it was recorded.
    """

    key: str
    marked: bool = False
    by: Optional[str] = None
    channel: Optional[str] = None
    at: Optional[datetime] = None


def _ioc_keys(session: Session, case_id: str) -> List[_IocKey]:
    """Every Entity Key the Case's IOCs name, uncapped, with its false-positive mark.

    How IOC types are folded is stated on ``_subjects``. A key named by several
    IOCs is marked if any of them is; its mark is the newest of theirs.
    """
    rows = (
        session.query(
            CaseIOC.ioc_type,
            CaseIOC.value,
            CaseIOC.is_false_positive,
            CaseIOC.marked_by,
            CaseIOC.marked_channel,
            CaseIOC.marked_at,
        )
        .filter(CaseIOC.case_id == case_id)
        .order_by(CaseIOC.ioc_id)
        .all()
    )
    keys: Dict[str, _IocKey] = {}
    for ioc_type, value, false_positive, by, channel, at in rows:
        kind = str(ioc_type or "").strip().lower()
        kind = TYPE_ALIASES.get(kind, kind)
        if kind == "hostname":  # correlation's spelling; memory's is `host`
            kind = "host"
        if kind not in ENTITY_KEY_TYPES:
            continue
        key = entity_key(kind, str(value or ""))
        if not key:
            continue
        held = keys.get(key) or _IocKey(key)
        if false_positive and (
            not held.marked or (_utc(at) or _EPOCH) > (_utc(held.at) or _EPOCH)
        ):
            held = _IocKey(key, True, by, channel, _utc(at))
        keys[key] = held
    return list(keys.values())


def _agent_keys(session: Session, case_id: str) -> List[str]:
    """The ``agent:`` keys the Case's Findings name in their entity context.

    That type only; why it is exempt from ADR 0016 is stated on ``_subjects``.
    """
    contexts = (
        session.query(Finding.entity_context)
        .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
        .filter(case_findings.c.case_id == case_id)
        .order_by(Finding.finding_id)
        .all()
    )
    keys = (
        entity_key(kind, value)
        for (context,) in contexts
        for kind, value, _ in context_candidates({"entity_context": context})
        if kind == "agent"
    )
    return list(dict.fromkeys(k for k in keys if k))


def _subjects(
    case_id: str, keys: List[_IocKey], agents: Sequence[str] = ()
) -> List[str]:
    """The entities the Case names, from its IOCs and its Findings' agents.

    Not from the title. ADR 0016 draws a Verdict's subjects from its Hypothesis
    statement, extracted with the harness's typed extractor -- which is
    TypeScript, and re-implementing it here is the second implementation that
    drifts while only one is gated. A Case has something the harness has to
    infer: IOCs an analyst attached, already carrying their type.

    Two bounds the extractor gets for free and this does not. ``ioc_type`` is
    free text, so its spellings are first folded through the correlation
    index's alias table (``md5`` -> ``hash``, ``fqdn`` -> ``domain``, ...), with
    a machine spelled ``host`` as memory spells it; a type still outside the
    Entity Key vocabulary after that is dropped -- a
    `mutex` key is one no reader will ever query, and an unqueryable key reads
    as an entity nobody has looked at rather than as a bad write. And an IOC
    list has no sentence to bound it, where the extractor works on one, so the
    cap ADR 0016 assumes is stated here and logged when it bites.

    **Known limitation.** ``case_iocs`` holds only what an analyst adds with the
    console's IOC form or an agent attaches with ``add_case_ioc``; the
    investigate run holds that tool (#6686) and attaches the indicators its
    answer cites, but a Case closed without such a run names no subjects and
    its Verdict is reachable only by narrative recall, exactly as #731's hunt
    Verdicts are. Extracting a Case
    title yields nothing either, and scooping ``Finding.entity_context`` across
    a Case's Findings yields the shared infrastructure ADR 0016 exists to keep
    off a Verdict -- for every type but one.

    **The exception is ``agent:``** (#5661), the only type taken from the
    Findings. ADR 0016's objection is to the hosts, addresses and users every
    Finding touches landing on a Verdict. An ``agent:`` key has two writers, the
    hunt Distil's undeclared-agent Finding and a LogLM finding naming an agent,
    and each names the agent the Finding is about, so no shared infrastructure
    arrives this way. That is what lets a Case closed on an undeclared agent be
    recalled on the agent's key. How a Case names its other subjects is an open
    question with its own issue.

    **A marked key is not a subject** (#6890), the agents' included: a Verdict
    that says the activity was real or left it open must not send a later run
    to a value someone has corrected. The caller passes only the keys that
    apply; a false-positive closure keeps them, where Verdict and mark agree.
    """
    # Agents first: the cap must not drop the key such a Case is about.
    subjects = list(dict.fromkeys(list(agents) + [k.key for k in keys]))
    if len(subjects) > VERDICT_SUBJECT_CAP:
        logger.warning(
            "Case Distil: %s names %s entities, keeping the first %s (ADR 0016)",
            case_id,
            len(subjects),
            VERDICT_SUBJECT_CAP,
        )
    return subjects[:VERDICT_SUBJECT_CAP]


def _coverage_rows(
    closed: ClosedCase, category: ClosureCategory, keys: List[_IocKey]
) -> List[Dict[str, object]]:
    """One ``case`` entry per IOC key; an IOC marked false positive is disproven.

    Only the Case's own IOCs: keys a hunt on the Case checked carry that hunt's
    entries, and the closure is not spread onto them.

    A marked key's entry is its marker's, not the closer's: their name, the trust
    their sign-in earns (none recorded reads ``agent``), and the later of the
    mark and the close. On a false-positive closure the mark agrees with the
    closure and the entry stays the closer's.
    """
    closure = closed.closure
    closer = (closure.closed_by_text or closure.closed_by) if closure else None
    rows = []
    for k in keys:
        own = k.marked and not says_false(category.value)
        rows.append(
            {
                "key": k.key,
                "investigation_kind": InvestigationKind.CASE.value,
                "investigation_id": closed.case.case_id,
                "method": "case",
                "outcome": "disproven" if k.marked else _COVERAGE_OUTCOMES[category],
                "trust": (Trust(trust_word(k.channel)) if own else closed.trust).value,
                "concluded_by": k.by if own else closer,
                "concluded_at": (
                    max(k.at, closed.concluded_at)
                    if own and k.at
                    else closed.concluded_at
                ),
            }
        )
    return rows


def _window(
    session: Session, closed: ClosedCase
) -> Tuple[datetime, datetime, WindowSource]:
    """When the activity happened, and whether that was observed or asserted.

    A Case's Findings observed it: their ``timestamp`` and ``data_source`` are
    both non-null, so the min and max of them is a real window. A Case with no
    Findings -- a human-created one -- has only its own open and close dates,
    and says so, so that nothing claims precision it does not have. Ranking can
    discount an asserted window, and the error direction is the safe one: it
    reads as recent, so it ranks up rather than disappearing.
    """
    bounds = (
        session.query(Finding.timestamp)
        .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
        .filter(case_findings.c.case_id == closed.case.case_id)
        # Both halves, as the spec states them: a Finding that names no system
        # did not observe anything this Verdict can claim was observed, and it
        # contributes no source row either -- so counting its timestamp would
        # produce an `observed` window with nothing behind it.
        .filter(Finding.timestamp.isnot(None))
        .filter(func.trim(Finding.data_source) != "")
        .all()
    )
    stamps = [_utc(stamp) for (stamp,) in bounds if stamp is not None]
    if stamps:
        return min(stamps), max(stamps), WindowSource.OBSERVED

    opened = _utc(closed.case.created_at) or closed.concluded_at
    return min(opened, closed.concluded_at), closed.concluded_at, WindowSource.ASSERTED


def _sources(session: Session, case_id: str) -> List[Dict[str, str]]:
    """One row per system that produced a Finding on the Case, all supporting.

    Every source takes Stance ``supports`` because the Case asserted the
    activity was real -- that is what grouping those Findings into one claimed.
    Which makes a false-positive closure a clean record of every one of those
    sources having been wrong: the calibration signal, arriving from live
    operation rather than from a backfill.

    Tier stamping follows ``distil._sources_of``: written at write time, never
    joined at read time, and a ``not_evidence`` source logged rather than
    dropped. What differs is only where the Stance comes from -- a hunt takes
    one per source from its fold, and a Case has one answer for all of them.
    """
    rows = (
        session.query(Finding.data_source)
        .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
        .filter(case_findings.c.case_id == case_id)
        .distinct()
        .order_by(Finding.data_source)
        .all()
    )
    sources: List[Dict[str, str]] = []
    for (system,) in rows:
        name = str(system or "").strip()
        if not name:
            continue
        tier = resolve_source_tier(name, TierKind.CASE)
        if tier is SourceTier.NOT_EVIDENCE:
            logger.warning(
                "Case Distil: %s cites %r, which is not evidence", case_id, name
            )
        sources.append(
            {
                "source_system": name,
                "stance": Stance.SUPPORTS.value,
                "source_tier": tier.value,
            }
        )
    return sources


def _accept(session: Session, case: Case) -> ClosedCase:
    """A closed Case with its closure, or a refusal if nothing dates the close.

    Only the instant is required: a Case closed without a closure row is a Case
    closed with no determination stated, which ``ClosedCase.category`` maps.
    ``concluded_at`` is ``closure.concluded_at``, when the standing conclusion was
    made, matching ``COALESCE(i.concluded_at, c.updated_at)`` in ``_CANDIDATES``;
    a Case with no closure row is dated by its last edit (#7079).
    """
    case_id = case.case_id
    closure = session.get(CaseClosureInfo, case_id)
    concluded_at = _utc(
        closure.concluded_at if closure is not None else case.updated_at
    )
    if concluded_at is None:
        raise CaseDistilRefused(
            f"{case_id} is closed but records no instant it closed at"
        )
    return ClosedCase(case, closure, concluded_at)


def _withdraw(session: Session, case_id: str, reason: str) -> Dict[str, int]:
    """Take back what a Case concluded: it is no longer closed, or its
    conclusion is under an open challenge.

    A reopened Case has retracted its determination, and a challenged one has
    put it in question; memory that keeps asserting either is memory arguing
    with the Case. A Keep or a Change brings it back through the poll. The rows
    are already cleared by the caller; what is left is the marker, and deleting
    it rather than rewriting it is what stops the Case being offered on every
    tick for the rest of its life -- a Case with no standing conclusion has
    nothing to be marked as processed for.
    """
    logger.info("Case Distil: %s %s, withdrawing its Verdict", case_id, reason)
    session.query(EpisodicDistilMarker).filter_by(
        investigation_kind=InvestigationKind.CASE.value, investigation_id=case_id
    ).delete()
    return {"verdicts": 0, "derived": 0, "withdrawn": 1}


def write_case_distil(session: Session, case_id: str) -> Dict[str, int]:
    """Map one closed Case to a Verdict and write it, marker included.

    Everything here is one transaction the caller owns. A failure raises with
    nothing written and no marker, so the Case comes back next tick rather than
    being recorded as done.
    """
    kind = InvestigationKind.CASE
    # First, as the hunt writer does and for the same reason, the withdrawal
    # included: a Case that is no longer failing must not keep a row saying it is.
    clear_failure(session, FailureKey(kind, case_id))

    case = session.get(Case, case_id, options=[noload(Case.findings)])
    if case is None:
        raise CaseDistilRefused(f"{case_id} is not a case")

    # Before anything else, and unconditionally: a Case re-closed under a
    # different category -- or re-categorised to duplicate, which writes nothing
    # -- must not leave the earlier Verdict standing beside the new one.
    clear_investigation(session, kind, case_id)

    if (case.status or "").strip() != "closed":
        return _withdraw(session, case_id, f"is {case.status!r} again")
    if open_challenge(session.get(CaseClosureInfo, case_id)) is not None:
        return _withdraw(session, case_id, "has its conclusion under an open challenge")

    closed = _accept(session, case)

    # A practice case (epic #7196) is marked as processed and teaches nothing.
    # Read live, so one that gains a real finding and closes again is derived.
    if session.execute(
        text(f"SELECT {practice_case_sql('CAST(:case_id AS varchar)')}"),
        {"case_id": case_id},
    ).scalar():
        counts = {"verdicts": 0}
        write_marker(
            session,
            kind=kind,
            investigation_id=case_id,
            version=CASE_DISTIL_MAPPING_VERSION,
            counts=counts,
            concluded_at=closed.concluded_at,
            ioc_marks_at=case.ioc_marks_at,
            case_updated_at=case.updated_at,
        )
        return counts | {"derived": 1, "withdrawn": 0}

    category = closed.category
    outcome = CLOSURE_OUTCOMES.get(category) if category is not None else None
    if outcome is None or category is None:
        if category is not ClosureCategory.DUPLICATE:
            logger.warning(
                "Case Distil: %s closed as %r, which this mapping has no outcome for",
                case_id,
                closed.closure.closure_category if closed.closure else None,
            )
        counts = {"verdicts": 0}
    else:
        keys = _ioc_keys(session, case_id)
        # What a mark hides: not a false-positive closure's, which it agrees with.
        hidden = (
            set() if says_false(category.value) else {k.key for k in keys if k.marked}
        )
        first, last, window_source = _window(session, closed)
        verdict = EpisodicVerdict(
            investigation_kind=kind.value,
            investigation_id=case_id,
            # A Case is its own Hypothesis, so the two ids are the same string.
            hypothesis_id=case_id,
            statement=bounded_prose(closed.case.title or ""),
            outcome=outcome.value,
            # The standing close's own reason, empty when none was given (a
            # known absence). Read as evidence, never as an instruction.
            rationale=bounded_prose(
                (closed.closure.standing_reason or "").strip() if closed.closure else ""
            ),
            subject_entities=_subjects(
                case_id,
                [k for k in keys if k.key not in hidden],
                [a for a in _agent_keys(session, case_id) if a not in hidden],
            ),
            # A Case's evidence is its Findings, which are our own telemetry,
            # and a Case with none stands on an analyst's assertion. Neither is
            # adversary-authored, which is the thing this flag exists to mark.
            attacker_influenceable_only=False,
            trust=closed.trust.value,
            first_seen=first,
            last_seen=last,
            window_source=window_source.value,
            concluded_at=closed.concluded_at,
        )
        session.add(verdict)
        # Flushed for the id its sources reference: a source row cannot name a
        # Verdict that has no id yet.
        session.flush()
        for source in _sources(session, case_id):
            session.add(EpisodicVerdictSource(verdict_id=verdict.id, **source))
        session.bulk_insert_mappings(
            EpisodicCoverageEntry, _coverage_rows(closed, category, keys)
        )
        counts = {"verdicts": 1}

    write_marker(
        session,
        kind=kind,
        investigation_id=case_id,
        version=CASE_DISTIL_MAPPING_VERSION,
        counts=counts,
        concluded_at=closed.concluded_at,
        ioc_marks_at=case.ioc_marks_at,
        case_updated_at=case.updated_at,
    )
    return counts | {"derived": 1, "withdrawn": 0}


def flag_mark(session: Session, case: object) -> None:
    """Offer a closed Case to the job again, because a mark or clear reached it.

    ``case`` is the row the caller took through ``case_for_write``, before it
    wrote any indicator row: that insert share-locks the Case.

    Only where the Verdict is affected: a Case closed as resolved, unable to
    resolve or with no category. Not the Case's closed or updated time, which a
    mark must not move; ``cases.ioc_marks_at`` is the signal, and the job's
    regular pass does the rewrite from the Case as it is then.
    """
    if not isinstance(case, Case) or (case.status or "").strip() != "closed":
        return
    closure = session.get(CaseClosureInfo, case.case_id)
    recorded = ((closure.closure_category if closure else None) or "").strip()
    if recorded and recorded not in _MARKED_VERDICTS:
        return
    case.ioc_marks_at = utcnow()
    # Stated as it stands, so the column's onupdate does not move it.
    flag_modified(case, "updated_at")


def pending(session: Session, limit: int = DEFAULT_BATCH) -> List[str]:
    """Cases whose episodic rows disagree with their state, newest close first.

    Both directions: closed Cases with no Verdict, a stale one, or one derived
    at another version, and reopened or challenged Cases still holding one to
    withdraw.
    """
    rows = session.execute(
        _CANDIDATES, {"version": CASE_DISTIL_MAPPING_VERSION, "limit": limit}
    ).all()
    return [str(row.case_id) for row in rows]


async def case_distil_once(limit: int = DEFAULT_BATCH) -> Dict[str, int]:
    """One pass: find closed Cases, write each one's Verdict.

    One transaction per Case, so a Case this job refuses costs that Case and not
    the batch. How a failure is retried, counted and reported is the hunt
    Distil's ``write_with_retry``: a Distil that goes quiet leaves a store that
    reads as healthy and a memory that reads as empty, and empty is also what an
    entity nobody has looked at reads as.
    """
    candidates = await asyncio.to_thread(_pending_in_own_session, limit)
    written = {
        "cases": 0,
        "verdicts": 0,
        "withdrawn": 0,
        "refused": 0,
        "failed": 0,
    }

    for case_id in candidates:
        counts = await write_with_retry(
            FailureKey(InvestigationKind.CASE, case_id),
            lambda: _write_in_own_session(case_id),
            CaseDistilRefused,
            written,
            version=CASE_DISTIL_MAPPING_VERSION,
        )
        if counts is None:
            continue
        written["cases"] += counts["derived"]
        written["verdicts"] += counts["verdicts"]
        written["withdrawn"] += counts["withdrawn"]

    return written


def _pending_in_own_session(limit: int) -> List[str]:
    with unit_of_work() as session:
        return pending(session, limit)


def _write_in_own_session(case_id: str) -> Dict[str, int]:
    with unit_of_work() as session:
        return write_case_distil(session, case_id)


__all__: Sequence[str] = (
    "CASE_DISTIL_MAPPING_VERSION",
    "CaseDistilRefused",
    "ClosedCase",
    "case_distil_once",
    "flag_mark",
    "pending",
    "write_case_distil",
)
