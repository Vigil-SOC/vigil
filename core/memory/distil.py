"""The Distil (#731): a finished hunt becomes Sightings, Verdicts and Gaps.

Poll rather than push. Nothing tells this job that a run ended; it finds
terminals no marker covers itself, using the ledger's partial index. That buys
three things a trigger does not: no change to the agent layer, a lost signal
becomes a late write rather than a missing one, and backfill is the same code
path exercised on every tick. Nothing is waiting on it either — memory is read
at the *start* of the next run, so a write that lands an hour later is a write
that lands in time. Memory that waits to be told stops being written the moment
the teller is down.

It maps the harness's already-typed conclusions and never re-derives them. The
fold is TypeScript and a second implementation here would drift while only one
is gated, so a field this job needs and cannot find is a contract change to ask
for. What it reads is ``GET /runs/<id>/distil``.

Idempotency is delete-then-insert, scoped to the investigation, in one
transaction. Not ``ON CONFLICT DO UPDATE``: upserting fixes rows that still
exist and does nothing about rows that should not, so bumping the version on
logic that now yields six Sightings where it yielded eight would leave two stale
rows indistinguishable from real ones. The marker goes in the same transaction —
split them and a crash between either double-writes the investigation or marks
it done when it is not.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Type,
)

from sqlalchemy import delete, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from core.agents.projections import read_distil
from core.agents.run_record import FIRST_TERMINAL
from core.memory.entity_keys import entity_key, entity_keys
from core.memory.recall_contract import (
    VERDICT_SUBJECT_CAP,
    DistilFailureReason,
    GapDisposition,
    InvestigationKind,
    Stance,
    Trust,
    VerdictOutcome,
    WindowSource,
    bounded_prose,
)
from core.memory.source_tier import InvestigationKind as TierKind
from core.memory.source_tier import SourceTier, resolve_source_tier
from core.storage.models import (
    EpisodicCoverageEntry,
    EpisodicDistilFailure,
    EpisodicDistilMarker,
    EpisodicGap,
    EpisodicSighting,
    EpisodicVerdict,
    EpisodicVerdictSource,
)
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

# This side's version: bumped when the mapping below changes what it writes.
# Re-deriving is delete-then-insert, so a bump that now yields fewer rows leaves
# none behind. Stamped on the marker, and the poll re-offers everything stamped
# with any other value.
# 4: coverage entries, one per checked key, uncapped (#5293).
DISTIL_MAPPING_VERSION = 4

# The other side's version: the wire schema of the payload this understands,
# which `DISTIL_SCHEMA_VERSION` in services/agent/plugins/hunt/distil.ts
# stamps. A newer one is refused rather than mis-mapped -- a field that changed
# meaning is worse read optimistically than not read at all, and the marker's
# absence brings the investigation back next tick.
SUPPORTED_SCHEMA_VERSION = 2

# Only hunts are distilled today. A Case closure writes its own Verdict from the
# Case, not from a ledger, and no other run kind concludes anything.
DISTILLED_RUN_KINDS: Tuple[str, ...] = ("hunt",)

DEFAULT_BATCH = 25

# One retry, and then it is reported. A write that fails twice is a store that is
# down or a payload that is wrong, and neither gets better by being hammered
# inside a poll tick that will come round again anyway.
ATTEMPTS = 2

# How long a failed subject waits before the poll offers it again, indexed by how
# many ticks it has now failed on. Widening rather than fixed: a store down for a
# minute should not cost an hour, and one down for a day should not be asked a
# thousand times about it. The last entry is the ceiling, and is where a subject
# that will never write settles.
#
# There is no attempt count that gives up. A count cannot tell a store that will
# come back from one that will not, so a ceiling would have to choose between
# abandoning the first and hammering the second. The row is what makes either
# findable (#734); the interval is only what stops it being hammered.
RETRY_INTERVALS: Tuple[timedelta, ...] = (
    timedelta(minutes=1),
    timedelta(minutes=5),
    timedelta(minutes=15),
    timedelta(hours=1),
)

# A refusal's next attempt, which is to say never. What this job would not map
# will not become mappable by being read again -- the fix is on the other side of
# the contract -- so a refusal is the far end of the same column rather than a
# second rule, and the poll compares one thing. A version bump still re-offers
# it, because the failure join matches on version the way the marker join does.
RETRY_NEVER = datetime(9999, 12, 31, tzinfo=timezone.utc)

# A crash is not an outcome. Nothing an aborted run believed at the moment it
# died is a conclusion, so none of it becomes memory. Running out is different:
# a hunt that spent its budget or found no data still concluded what it
# concluded, and those write normally.
ABORTED = "aborted"
BUDGET_TERMINATED = "budget_terminated"

# Terminals no marker at this version covers. Matching the version in the join
# rather than the filter is what makes a bump re-offer every run.
#
# The failure join is the second half of the same idea (#734). A failure writes
# no marker, so without it a run that cannot be written comes back on every tick
# forever; joined here, the run is offered again when its interval is up and not
# before. Matched on version so that a bump re-offers everything that failed
# under the old mapping -- a mapping change is the fix for most of what fails.
#
# And matched on seq, for the reason the marker clause below exists: a hunt that
# resumed past its own terminal appends a second one to the same run, and a
# failure keyed on the run alone would speak for terminals it never saw. A
# refusal parks at RETRY_NEVER, so without this a run refused at seq N would be
# invisible for the rest of its life and the later terminal that answers the
# refusal could never be read. Comparing what the failure recorded is what makes
# the later conclusions re-derive -- the same comparison, against the same
# column, that the marker makes.
_CANDIDATES = text(f"""
    SELECT DISTINCT ON (e.run_id) e.run_id AS run_id, e.seq AS seq
    FROM agent_events e
    LEFT JOIN episodic_distil_markers m
           ON m.origin_run_id = e.run_id
          AND m.distil_version = :version
    LEFT JOIN episodic_distil_failures f
           ON f.investigation_kind = 'hunt'
          AND f.failure_key = e.run_id::text
          AND f.distil_version = :version
          AND f.origin_seq >= e.seq
    WHERE {FIRST_TERMINAL}
      AND e.run_kind = ANY(:kinds)
      AND (f.failure_key IS NULL OR f.next_attempt_at <= now())
      AND (m.investigation_id IS NULL OR m.origin_seq < e.seq)
    ORDER BY e.run_id, e.seq DESC
    LIMIT :limit
    """)


@dataclass(frozen=True)
class Terminal:
    """One run's terminal event: what the poll finds and the writer works from."""

    run_id: uuid.UUID
    seq: int


@dataclass(frozen=True)
class Origin:
    """The terminal a marker's rows were derived from.

    Absent on a Case, which is closed rather than run — the marker's origin
    columns are null there, and the schema's CHECK ties that to the kind.
    """

    run_id: uuid.UUID
    seq: int


@dataclass(frozen=True)
class FailureKey:
    """What a failure is recorded against: what the poll held before it failed.

    Not the investigation, which is what a marker is keyed by and what a failure
    frequently never learns — an unreadable fold has only a run id, and a refused
    payload is often refused *because* it carries no investigation id. So a hunt
    is its terminal and a Case is its case id, and one table holds both.
    """

    kind: InvestigationKind
    value: str
    seq: Optional[int] = None

    def __post_init__(self) -> None:
        """A hunt names the terminal it failed on and nothing else does.

        Checked here rather than left to the schema's CHECK, because the only
        caller is inside a failure path that swallows what it cannot record: a
        hunt key built without its seq would be rejected by the database,
        logged, and dropped, and the run would come back unpaced — which is the
        behaviour this table exists to end, arriving silently.

        The seq is not a breadcrumb. The poll compares it to decide whether a
        later terminal supersedes the failure, so a hunt missing one is a run
        that could never be rescued by concluding again.
        """
        if self.kind is InvestigationKind.HUNT and self.seq is None:
            raise ValueError(
                "a hunt failure key must name the terminal it failed on, "
                "because the poll compares it against later terminals"
            )
        if self.kind is not InvestigationKind.HUNT and self.seq is not None:
            raise ValueError(
                f"a {self.kind.value} failure key cannot carry seq={self.seq!r}: "
                "only a hunt has a terminal to name"
            )

    @classmethod
    def of(cls, terminal: Terminal) -> "FailureKey":
        """The key one terminal is recorded under."""
        return cls(InvestigationKind.HUNT, str(terminal.run_id), terminal.seq)


@dataclass(frozen=True)
class Concluded:
    """A payload the writer has accepted, with what every row built from it needs.

    The investigation id and the conclusion time are read once, refused once if
    they are absent, and then travel together because no row can be built
    without all three.
    """

    payload: Mapping[str, Any]
    investigation_id: str
    concluded_at: datetime


class DistilRefused(RuntimeError):
    """A payload this job will not map. Raised rather than written around."""


def _utc(value: object) -> Optional[datetime]:
    """The UTC instant a harness timestamp names, or None if it names none.

    The columns are ``timestamptz``, so a value that arrived without an offset
    is read as UTC rather than as the server's local time — the harness stamps
    in UTC and a naive value here would silently shift by the deployment's zone.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _gap_disposition(status: str, run_outcome: str) -> GapDisposition:
    """Why nothing was gathered for this question.

    ``parked`` is the hunt saying it chose not to pursue this one. Everything
    else is the hunt not getting to it, which is budget when the run ran out of
    budget and plain absence otherwise.
    """
    if status == "parked":
        return GapDisposition.DEPRIORITISED
    if run_outcome == BUDGET_TERMINATED:
        return GapDisposition.BUDGET_EXHAUSTED
    return GapDisposition.NO_EVIDENCE_GATHERED


# Why a Gap exists, when the harness gave no reason of its own. Stated rather
# than left empty: an empty reason reads as a missing field, and these are the
# three known absences.
_GAP_REASONS: Mapping[GapDisposition, str] = {
    GapDisposition.DEPRIORITISED: "parked at the hunt's terminal and never resumed",
    GapDisposition.BUDGET_EXHAUSTED: "the hunt ran out of budget before gathering evidence for it",
    GapDisposition.NO_EVIDENCE_GATHERED: "the hunt ended with no evidence gathered for it",
}


# The hunt's subjects are declared by whoever put the claim up, so nothing upstream
# bounds them. ADR 0016's rule is memory's, and this is where it is applied on this
# side, as it is for a Case.
def _capped(keys: List[str], investigation_id: str, hypothesis_id: str) -> List[str]:
    if len(keys) > VERDICT_SUBJECT_CAP:
        logger.warning(
            "Distil: %s/%s names %s entities, keeping the first %s (ADR 0016)",
            investigation_id,
            hypothesis_id,
            len(keys),
            VERDICT_SUBJECT_CAP,
        )
    return keys[:VERDICT_SUBJECT_CAP]


def _outcome_of(status: str) -> Optional[VerdictOutcome]:
    """The Verdict a Hypothesis status becomes, or None when it becomes a Gap.

    ``active`` and ``inconclusive`` are the same case: a claim still standing at
    a terminal did not conclude, and whether that is a Verdict or a Gap is
    decided by whether anything was gathered, not by which of the two it is.
    ``false_positive`` is unreachable here — it arrives only from a Case closure.
    """
    if status in ("proven", "disproven", "handed_off"):
        return VerdictOutcome(status)
    if status in ("inconclusive", "active"):
        return VerdictOutcome.INCONCLUSIVE
    return None


def _sources_of(
    conclusion: Mapping[str, Any], investigation_id: str
) -> List[Dict[str, str]]:
    """Per-source Stance and stamped Source Tier.

    The tier is stamped here and never joined at read time: an integration
    removed or recategorised later must not retroactively change how a past
    Verdict was corroborated.

    The harness's own records are already gone — the fold drops them before a
    stance is taken, which is what makes ``not_evidence`` impossible on a Verdict
    rather than merely visible on one. What survives to be graded here is a real
    source the tier map regrades, and one that comes back ``not_evidence`` is
    written and logged rather than dropped: a silent drop is a Verdict that looks
    thinner than it is for no recorded reason.
    """
    rows: List[Dict[str, str]] = []
    seen = set()
    for source in conclusion.get("sources") or []:
        system = str(source.get("source_system", "")).strip()
        try:
            stance = Stance(str(source.get("stance", "")).strip())
        except ValueError:
            logger.warning(
                "Distil: %s cites %r with a stance this contract has no value for",
                investigation_id,
                system,
            )
            continue
        if not system or system in seen:
            continue
        seen.add(system)
        tier = resolve_source_tier(system, TierKind.HUNT)
        if tier is SourceTier.NOT_EVIDENCE:
            logger.warning(
                "Distil: %s cites %r on hypothesis %s, which is not evidence",
                investigation_id,
                system,
                conclusion.get("hypothesis_id"),
            )
        rows.append(
            {"source_system": system, "stance": stance.value, "source_tier": tier.value}
        )
    return rows


def _techniques_of(conclusion: Mapping[str, Any]) -> List[str]:
    """Distinct T-IDs the conclusion cited, in order; ``[]`` when it names none.

    A schema-1 payload carries no field at all, and that is read as none rather
    than refused: the column's empty default already says known-to-be-none.
    """
    seen: List[str] = []
    for technique in conclusion.get("techniques") or []:
        if isinstance(technique, str) and technique.strip() and technique not in seen:
            seen.append(technique)
    return seen


def _sighting_rows(concluded: Concluded) -> List[Dict[str, Any]]:
    """One row per (Entity Key, source system).

    The harness groups by its own spelling, and two spellings it keeps apart can
    mint one key here (a nested defang token, a handle literal rewritten after
    grouping). Those are merged rather than written twice: two rows would break
    the unique constraint and roll the whole hunt back on every retry.
    """
    payload, investigation_id = concluded.payload, concluded.investigation_id
    rows: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for sighting in payload.get("sightings") or []:
        entity = sighting.get("entity") or {}
        key = entity_key(str(entity.get("type", "")), str(entity.get("value", "")))
        first = _utc(sighting.get("first_seen"))
        last = _utc(sighting.get("last_seen"))
        hits = int(sighting.get("hit_count") or 0)
        # A row missing any of these cannot be joined, ordered or counted, and
        # writing a guessed one puts an entity in history it was never in.
        if not key or first is None or last is None or hits <= 0:
            logger.warning(
                "Distil: %s dropped an unusable sighting %r", investigation_id, sighting
            )
            continue
        system = str(sighting.get("source_system", ""))
        merged = rows.get((key, system))
        if merged is not None:
            merged["hit_count"] += hits
            # Either spelling being attacker-shaped makes the merged row so.
            merged["attacker_influenceable"] |= bool(
                sighting.get("attacker_influenceable")
            )
            merged["first_seen"] = min(merged["first_seen"], first, last)
            merged["last_seen"] = max(merged["last_seen"], first, last)
            continue
        rows[(key, system)] = {
            "entity_key": key,
            "investigation_kind": InvestigationKind.HUNT.value,
            "investigation_id": investigation_id,
            "source_system": system,
            "hit_count": hits,
            "attacker_influenceable": bool(sighting.get("attacker_influenceable")),
            # Both ends inclusive, and ordered: a harness that stamped them
            # out of order would otherwise fail the window constraint and
            # take the whole investigation down with it.
            "first_seen": min(first, last),
            "last_seen": max(first, last),
            "concluded_at": concluded.concluded_at,
        }
    return list(rows.values())


def _conclusion_rows(
    concluded: Concluded, run_id: uuid.UUID
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Split the hunt's conclusions into Verdict, Gap and coverage entry rows.

    Coverage entries take every subject, not the capped twelve: the cap is
    recall's (ADR 0016), and coverage has to account for each key a hunt checked.
    """
    payload, investigation_id = concluded.payload, concluded.investigation_id
    run_outcome = str(payload.get("outcome") or "")
    verdicts: List[Dict[str, Any]] = []
    gaps: List[Dict[str, Any]] = []
    entries: List[Dict[str, Any]] = []

    def cover(keys: Sequence[str], outcome: VerdictOutcome) -> None:
        entries.extend(
            {
                "key": key,
                "investigation_kind": InvestigationKind.HUNT.value,
                "investigation_id": investigation_id,
                "run_id": run_id,
                "method": "hunt",
                "outcome": outcome.value,
                "trust": Trust.AGENT.value,
                "concluded_at": concluded.concluded_at,
            }
            for key in keys
        )

    for conclusion in payload.get("conclusions") or []:
        hypothesis_id = str(conclusion.get("hypothesis_id", "")).strip()
        if not hypothesis_id:
            logger.warning(
                "Distil: %s has a conclusion with no hypothesis id", investigation_id
            )
            continue

        status = str(conclusion.get("status", ""))
        all_subjects = entity_keys(conclusion.get("subject_entities"))
        subjects = _capped(all_subjects, investigation_id, hypothesis_id)
        statement = bounded_prose(conclusion.get("statement", ""))
        rationale = bounded_prose(conclusion.get("rationale", ""))
        outcome = _outcome_of(status)
        gathered = int(conclusion.get("evidence_count") or 0) > 0

        # A claim that concluded nothing and gathered nothing is a question the
        # hunt never answered, not a conclusion with an empty outcome. handed_off
        # is never one: it carries evidence, a window and sources, so neither
        # "never looked" nor "failed to conclude" is true of it.
        if outcome is None or (outcome is VerdictOutcome.INCONCLUSIVE and not gathered):
            disposition = _gap_disposition(status, run_outcome)
            # Not looked at by choice is not a check; not got to is inconclusive.
            if disposition is not GapDisposition.DEPRIORITISED:
                cover(all_subjects, VerdictOutcome.INCONCLUSIVE)
            gaps.append(
                {
                    "investigation_kind": InvestigationKind.HUNT.value,
                    "investigation_id": investigation_id,
                    "hypothesis_id": hypothesis_id,
                    "statement": statement,
                    "disposition": disposition.value,
                    "reason": rationale or _GAP_REASONS[disposition],
                    "subject_entities": subjects,
                    "concluded_at": concluded.concluded_at,
                }
            )
            continue

        first = _utc(conclusion.get("first_seen")) or concluded.concluded_at
        last = _utc(conclusion.get("last_seen")) or concluded.concluded_at
        techniques = _techniques_of(conclusion)
        cover(all_subjects + techniques, outcome)
        verdicts.append(
            {
                "row": {
                    "investigation_kind": InvestigationKind.HUNT.value,
                    "investigation_id": investigation_id,
                    "hypothesis_id": hypothesis_id,
                    "statement": statement,
                    "outcome": outcome.value,
                    "rationale": rationale,
                    "subject_entities": subjects,
                    "techniques": techniques,
                    "attacker_influenceable_only": bool(
                        conclusion.get("attacker_influenceable_only")
                    ),
                    # A hunt is agent-concluded. `analyst` arrives only when a
                    # person closed the Case that authored the Verdict.
                    "trust": Trust.AGENT.value,
                    "first_seen": min(first, last),
                    "last_seen": max(first, last),
                    "window_source": (
                        WindowSource.OBSERVED.value
                        if conclusion.get("window_observed")
                        else WindowSource.ASSERTED.value
                    ),
                    "concluded_at": concluded.concluded_at,
                },
                "sources": _sources_of(conclusion, investigation_id),
            }
        )

    return verdicts, gaps, entries


def clear_investigation(
    session: Session, kind: InvestigationKind, investigation_id: str
) -> None:
    """Everything this investigation wrote, scoped to it and to nothing else.

    Verdict sources go with their Verdicts through the foreign key, which is why
    they are not deleted here: deleting them separately would leave a window in
    which a Verdict has none.

    Shared with the Case Distil rather than written twice: re-deriving is
    delete-then-insert, and two implementations of the delete half is two
    definitions of what an investigation owns.
    """
    for model in (
        EpisodicSighting,
        EpisodicVerdict,
        EpisodicGap,
        EpisodicCoverageEntry,
    ):
        session.execute(
            delete(model).where(
                model.investigation_kind == kind.value,
                model.investigation_id == investigation_id,
            )
        )


def _accept(terminal: Terminal, payload: Mapping[str, Any]) -> Concluded:
    """The payload, or a refusal saying which field it could not be read on."""
    version = payload.get("distil_schema_version")
    # An absent version is refused rather than read as 0: a payload that does not
    # say what it is could be any shape, and mapping it optimistically writes
    # rows nobody can trust more quietly than writing none.
    if not isinstance(version, int) or version > SUPPORTED_SCHEMA_VERSION:
        raise DistilRefused(
            f"{terminal.run_id} answered distil schema {version!r}; "
            f"this Distil understands {SUPPORTED_SCHEMA_VERSION}"
        )

    investigation_id = str(payload.get("investigation_id", "")).strip()
    if not investigation_id:
        raise DistilRefused(
            f"{terminal.run_id} answered a distil payload with no investigation id"
        )

    concluded_at = _utc(payload.get("concluded_at"))
    if concluded_at is None:
        raise DistilRefused(
            f"{terminal.run_id} has not concluded, so there is nothing to distil"
        )

    return Concluded(payload, investigation_id, concluded_at)


def record_failure(
    session: Session,
    *,
    key: FailureKey,
    reason: DistilFailureReason,
    error: str,
    version: int,
    now: Optional[datetime] = None,
) -> None:
    """Record that this subject could not be written, and when to try again.

    Its own transaction, always: the write this is recording has just rolled
    back, so anything added to that session goes down with it.

    The interval is read off ``RETRY_INTERVALS`` by the new attempt count and a
    refusal takes ``RETRY_NEVER``, which is the same column and not a special case. The
    count is the one that survives the tick — ``ATTEMPTS`` bounds the retry
    inside a tick and is not what this counts.

    The count is read and then written rather than incremented in the statement,
    which is safe only because the daemon is a singleton: its StatefulSet is
    pinned to one replica and deliberately does not expose the count, because
    its loops are not safe to share. A second Distil ticking concurrently would
    pin this at 1 and the interval would never widen.
    """
    at = now or datetime.now(timezone.utc)
    existing = session.get(EpisodicDistilFailure, (key.kind.value, key.value))
    attempts = (existing.attempts if existing is not None else 0) + 1

    if reason is DistilFailureReason.REFUSED:
        next_attempt = RETRY_NEVER
    else:
        next_attempt = at + RETRY_INTERVALS[min(attempts, len(RETRY_INTERVALS)) - 1]

    row: Dict[str, Any] = {
        "investigation_kind": key.kind.value,
        "failure_key": key.value,
        "origin_seq": key.seq,
        "reason": reason.value,
        "attempts": attempts,
        "last_error": error,
        "first_failed_at": existing.first_failed_at if existing is not None else at,
        "last_failed_at": at,
        "next_attempt_at": next_attempt,
        "distil_version": version,
    }
    session.execute(
        insert(EpisodicDistilFailure)
        .values(**row)
        .on_conflict_do_update(
            index_elements=["investigation_kind", "failure_key"],
            set_={
                key: row[key]
                for key in row
                if key not in ("investigation_kind", "failure_key", "first_failed_at")
            },
        )
    )
    # Expired rather than returned: the row read at the top is still in the
    # identity map and the upsert went round it, so a caller that reads it back
    # through this session would be handed the count from before the increment.
    if existing is not None:
        session.expire(existing)


def clear_failure(session: Session, key: FailureKey) -> None:
    """Forget that this subject ever failed, in the transaction that wrote it.

    In that transaction and not after it, so a write that lands and a row that
    says it did not cannot both be true. Not scoped to the version: what failed
    under an older mapping has now been written under this one, and a row left
    behind at another version is a subject reading as stuck when it is done.
    """
    session.execute(
        delete(EpisodicDistilFailure).where(
            EpisodicDistilFailure.investigation_kind == key.kind.value,
            EpisodicDistilFailure.failure_key == key.value,
        )
    )


def _practice_run(session: Session, terminal: Terminal) -> bool:
    """Whether the run this terminal ended is practice."""
    from core.ingestion.sample_alerts import is_practice_run

    ctx = session.execute(
        text("SELECT trigger_context FROM workflow_runs WHERE run_id = :run_id"),
        {"run_id": str(terminal.run_id)},
    ).scalar()
    return is_practice_run(session, ctx)


def write_distil(
    session: Session, terminal: Terminal, payload: Mapping[str, Any]
) -> Dict[str, Any]:
    """Map one payload to rows and write them, marker included.

    Everything here is one transaction the caller owns. A failure raises with
    nothing written and no marker, so the investigation comes back next tick
    rather than being recorded as done.
    """
    # First, so that every path that returns rather than raises clears it, and
    # harmless if this transaction then rolls back -- the delete goes with it,
    # which is the point of doing it here rather than after the write.
    clear_failure(session, FailureKey.of(terminal))

    concluded = _accept(terminal, payload)
    kind = InvestigationKind.HUNT

    # A crash is not an outcome, so an aborted run contributes no memory — and
    # withdraws none either. What an earlier terminal of this investigation
    # concluded was concluded; a later run dying does not unsay it, so the clear
    # belongs to the re-derive and not to the abort. The abort still takes a
    # marker: a marker records that the investigation was processed, not that it
    # was remembered, and without one this run comes back on every tick forever.
    agent_keys: List[str] = []
    if _practice_run(session, terminal):
        # Practice (epic #7196) is marked as processed and teaches nothing:
        # anything an earlier version wrote for it goes too.
        clear_investigation(session, kind, concluded.investigation_id)
        counts = {"sightings": 0, "verdicts": 0, "gaps": 0}
    elif str(payload.get("outcome") or "") == ABORTED:
        counts = {"sightings": 0, "verdicts": 0, "gaps": 0}
    else:
        clear_investigation(session, kind, concluded.investigation_id)

        sightings = _sighting_rows(concluded)
        verdicts, gaps, entries = _conclusion_rows(concluded, terminal.run_id)

        session.bulk_insert_mappings(EpisodicSighting, sightings)
        session.bulk_insert_mappings(EpisodicGap, gaps)
        session.bulk_insert_mappings(EpisodicCoverageEntry, entries)
        for verdict in verdicts:
            row = EpisodicVerdict(**verdict["row"])
            session.add(row)
            # Flushed for the id its sources reference. One statement per Verdict
            # rather than one for the batch, because a source row cannot name a
            # Verdict that has no id yet.
            session.flush()
            for source in verdict["sources"]:
                session.add(EpisodicVerdictSource(verdict_id=row.id, **source))

        counts = {
            "sightings": len(sightings),
            "verdicts": len(verdicts),
            "gaps": len(gaps),
        }
        # The agents this hunt sighted, for the grant read after the writes.
        agent_keys = sorted(
            {s["entity_key"] for s in sightings if s["entity_key"].startswith("agent:")}
        )

    write_marker(
        session,
        kind=kind,
        investigation_id=concluded.investigation_id,
        version=DISTIL_MAPPING_VERSION,
        counts=counts,
        concluded_at=concluded.concluded_at,
        origin=Origin(terminal.run_id, terminal.seq),
    )
    return counts | {"derived": 1, "agent_keys": agent_keys}


def write_marker(
    session: Session,
    *,
    kind: InvestigationKind,
    investigation_id: str,
    version: int,
    counts: Mapping[str, int],
    concluded_at: datetime,
    origin: Optional[Origin] = None,
    ioc_marks_at: Optional[datetime] = None,
    case_updated_at: Optional[datetime] = None,
) -> None:
    """Record that this investigation was processed, at this version.

    The one upsert in either Distil, and the only row it is right for: a marker
    is one row keyed by the investigation, so there is no set of stale rows to
    leave behind. Counts are set from what was just written, never incremented.

    Each kind versions its own mapping, so the version is passed rather than
    read from a module constant — a change to how a Case maps must not re-offer
    every hunt.
    """
    row: Dict[str, Any] = {
        "investigation_kind": kind.value,
        "investigation_id": investigation_id,
        "origin_run_id": origin.run_id if origin is not None else None,
        "origin_seq": origin.seq if origin is not None else None,
        "distil_version": version,
        "sightings_written": counts.get("sightings", 0),
        "verdicts_written": counts.get("verdicts", 0),
        "gaps_written": counts.get("gaps", 0),
        "concluded_at": concluded_at,
        "ioc_marks_at": ioc_marks_at,
        "case_updated_at": case_updated_at,
    }
    session.execute(
        insert(EpisodicDistilMarker)
        .values(**row)
        .on_conflict_do_update(
            index_elements=["investigation_kind", "investigation_id"],
            set_={
                key: row[key]
                for key in row
                if key not in ("investigation_kind", "investigation_id")
            }
            | {"distilled_at": text("now()")},
        )
    )


def pending(session: Session, limit: int = DEFAULT_BATCH) -> List[Terminal]:
    """Terminals no marker at this version covers, newest terminal per run."""
    rows = session.execute(
        _CANDIDATES,
        {
            "kinds": list(DISTILLED_RUN_KINDS),
            "version": DISTIL_MAPPING_VERSION,
            "limit": limit,
        },
    ).all()
    return [Terminal(uuid.UUID(str(row.run_id)), int(row.seq)) for row in rows]


async def distil_once(limit: int = DEFAULT_BATCH) -> Dict[str, int]:
    """One pass: find terminals, read each fold, write each investigation.

    One transaction per investigation, so a payload this job refuses costs that
    investigation and not the batch. Nothing here is swallowed: a refusal, an
    unreadable fold and a failed write are each counted and each logged at a
    level that says which, because a Distil that goes quiet leaves a store that
    reads as healthy and a memory that reads as empty — and empty is also what an
    entity nobody has looked at reads as. None of the three writes a marker,
    which is what brings the investigation back once the reason is fixed.
    """
    candidates = await asyncio.to_thread(_pending_in_own_session, limit)
    written = {
        "investigations": 0,
        "sightings": 0,
        "verdicts": 0,
        "gaps": 0,
        "refused": 0,
        "unreadable": 0,
        "failed": 0,
    }
    sighted_agents: set = set()

    for terminal in candidates:
        key = FailureKey.of(terminal)
        payload = await read_distil(str(terminal.run_id))
        if payload is None:
            # Not terminal and not a skip-forever: the agent layer may simply be
            # unreachable, and this run is a candidate again once its interval is
            # up. Said out loud all the same, because an agent layer that is
            # never reachable is a memory that silently never fills.
            logger.warning("Distil: %s had no readable fold", terminal.run_id)
            await _note_failure(
                key,
                DistilFailureReason.UNREADABLE,
                "no readable fold",
                DISTIL_MAPPING_VERSION,
            )
            written["unreadable"] += 1
            continue

        counts = await write_with_retry(
            key,
            lambda: _write_in_own_session(terminal, payload),
            DistilRefused,
            written,
            version=DISTIL_MAPPING_VERSION,
        )
        if counts is None:
            continue

        written["investigations"] += counts["derived"]
        for name in ("sightings", "verdicts", "gaps"):
            written[name] += counts[name]
        sighted_agents.update(counts.get("agent_keys") or ())

    # After the writes and on every tick, so a Finding that failed to file is
    # filed on a later one without reopening a marker. Never fails the tick.
    try:
        written["undeclared_agents"] = await asyncio.to_thread(raise_undeclared_agents)
    except Exception:
        logger.error("Distil could not raise undeclared agents", exc_info=True)
        written["undeclared_agents"] = 0

    # Only when a hunt this tick sighted an agent: no schedule of its own.
    if sighted_agents:
        try:
            await read_agent_grants(sighted_agents)
        except Exception:
            logger.error("Distil could not read agent grants", exc_info=True)

    # From held rows alone, on every tick, so a failed filing comes back.
    try:
        written["agent_grants"] = await asyncio.to_thread(raise_agent_grants)
    except Exception:
        logger.error("Distil could not raise agent grants", exc_info=True)
        written["agent_grants"] = 0

    # From stored findings alone, on every tick, so a failed filing comes back.
    try:
        written["agent_identities"] = await asyncio.to_thread(raise_agent_identities)
    except Exception:
        logger.error("Distil could not raise agent identities", exc_info=True)
        written["agent_identities"] = 0

    return written


UNDECLARED_AGENT_SOURCE = "undeclared-agent"
# How many hunts and source systems one Finding's body names.
_UNDECLARED_EVIDENCE_CAP = 10

# Kept hunt Sightings of ``agent:`` keys, read as the site's agents read reads
# them: memory seen only through a restricted Case is left out.
_AGENT_SIGHTINGS = """
    SELECT s.entity_key, s.investigation_id, s.source_system, s.hit_count,
           s.first_seen, s.last_seen, m.origin_run_id
    FROM episodic_sightings AS s
    LEFT JOIN episodic_distil_markers AS m
           ON m.investigation_kind = s.investigation_kind
          AND m.investigation_id = s.investigation_id
    WHERE s.entity_key LIKE 'agent:%'
      AND s.investigation_kind = 'hunt'
      AND {offered}
    ORDER BY s.entity_key, s.concluded_at, s.id
"""


def _undeclared_external_id(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def raise_undeclared_agents() -> int:
    """File one ``undeclared-agent`` Finding per sighted agent the site does not
    declare (#5661). Returns how many were filed.

    Only when the applied site declares at least one agent: declaring one is
    the operator opting in to "everything else is unsanctioned". Matching is
    ``core.site``'s, the rule the Site card's agents read marks ``undeclared``
    with. The ``(data_source, external_id)`` dedupe makes it once per agent,
    ever, and filing again after a failure safe.
    """
    from core.ingestion.ingestion_service import IngestionService, _content_finding_id
    from core.memory.offered import _OFFERED
    from core.site import applied_site, declared, selector_matches
    from core.storage.models import Finding

    row = applied_site()
    agents = (row.get("items") or {}).get("agents") or [] if declared(row) else []
    selectors = [s for agent in agents for s in agent.get("selectors") or []]
    if not selectors:
        return 0

    with unit_of_work() as session:
        rows = session.execute(
            text(_AGENT_SIGHTINGS.format(offered=_OFFERED.format(alias="s"))),
            {"own_case": None},
        ).all()
        seen: Dict[str, List[Any]] = {}
        for r in rows:
            if not any(selector_matches(s, r.entity_key) for s in selectors):
                seen.setdefault(r.entity_key, []).append(r)
        if not seen:
            return 0
        ids = {_undeclared_external_id(k): k for k in seen}
        filed = {
            eid
            for (eid,) in session.query(Finding.external_id).filter(
                Finding.data_source == UNDECLARED_AGENT_SOURCE,
                Finding.external_id.in_(list(ids)),
            )
        }
    todo = [(eid, key) for eid, key in ids.items() if eid not in filed]
    if not todo:
        return 0

    service = IngestionService()
    count = 0
    for external_id, key in todo:
        name = key.partition(":")[2]
        evidence = seen[key]
        lines = [
            f"Hunts saw AI agent {name!r} acting in the estate, and no agent the "
            "site declares matches it.",
            "",
            "Evidence:",
            *(
                f"- hunt {e.investigation_id}"
                + (f" (run {e.origin_run_id})" if e.origin_run_id else "")
                + f": {e.hit_count} hit(s) in {e.source_system},"
                f" {e.first_seen.isoformat()} to {e.last_seen.isoformat()}"
                for e in evidence[:_UNDECLARED_EVIDENCE_CAP]
            ),
        ]
        if len(evidence) > _UNDECLARED_EVIDENCE_CAP:
            lines.append(f"- and {len(evidence) - _UNDECLARED_EVIDENCE_CAP} more")
        lines += [
            "",
            "Declare it in the site's agents list if it is sanctioned, or close "
            "its Case as a false positive (expected activity) so later hunts "
            "recall that.",
        ]
        try:
            ok = service.ingest_finding(
                {
                    "finding_id": _content_finding_id(
                        f"{UNDECLARED_AGENT_SOURCE}:{external_id}"
                    ),
                    "external_id": external_id,
                    "data_source": UNDECLARED_AGENT_SOURCE,
                    "timestamp": min(e.first_seen for e in evidence).isoformat(),
                    "severity": "medium",
                    "title": f"Undeclared AI agent {name} acting in the estate",
                    "description": "\n".join(lines),
                    # The bare name: every reader prefixes it with entity_key.
                    "entity_context": {"agents": [name]},
                }
            )
        except Exception:  # noqa: BLE001 - retried next tick
            logger.error("Distil could not file %s", key, exc_info=True)
            continue
        if ok:
            count += 1
            logger.info("Distil raised undeclared agent %s", key)
        else:
            logger.error("Distil could not file %s; retrying next tick", key)
    return count


async def read_agent_grants(agent_keys: Iterable[str]) -> int:
    """Read the literal ``user:`` identities of the declared agents a hunt this
    tick sighted (#5808), with one caseless ``entity_facts.read_keys``. That read
    holds the limits, tool-class checks and trail. Returns the keys read."""
    from core.integrations import entity_facts
    from core.site import applied_site, declared, selector_matches

    row = await asyncio.to_thread(applied_site)
    agents = (row.get("items") or {}).get("agents") or [] if declared(row) else []
    keys = sorted(
        {
            i
            for a in agents
            if any(
                selector_matches(s, k)
                for s in a.get("selectors") or []
                for k in agent_keys
            )
            for i in a.get("identities") or []
            if i.startswith("user:") and "*" not in i
        }
    )
    if not keys:
        return 0
    read = await entity_facts.read_keys(keys)
    if read.dropped:
        logger.warning(
            "Distil agent grant read dropped %d identities past max_keys",
            read.dropped,
        )
    return len(read.keys)


AGENT_GRANT_SOURCE = "agent-grant"
_CONSENTER = re.compile(r"\(([^()]+)\)\s*$")


def _agent_grant_external_id(name: str, grant: str) -> str:
    return hashlib.sha256(f"{name}\n{grant}".encode()).hexdigest()


def _grant_severity(grant: str, field: str) -> str:
    """``high`` when the grant's resource, or a delegated grant's consenting
    user, names a declared crown jewel (exact selectors only), else ``medium``."""
    from core.site import crown_jewel

    values = [grant.partition(": ")[0].strip()]
    m = _CONSENTER.search(grant)
    if "delegated" in field.lower() and m and m.group(1).strip().lower() != "admin":
        values.append(m.group(1).strip())
    return "high" if crown_jewel(values, exact=True) else "medium"


def raise_agent_grants() -> int:
    """File one ``agent-grant`` Finding per grant a sighted declared agent holds
    and its ``grants`` do not list (#5808). Returns how many were filed.

    From held rows only: ``core.site._grant_reach`` reads them and applies
    ``grant_differences``, the comparison the Site card shows. An agent with no
    ``grants`` field compares nothing; *declared, not granted* never files. The
    ``(data_source, external_id)`` dedupe makes it once per agent and grant.
    """
    from core.ingestion.ingestion_service import IngestionService, _content_finding_id
    from core.memory.offered import _OFFERED
    from core.site import SEEN, _grant_reach, applied_site, declared, selector_matches
    from core.storage.models import Finding

    row = applied_site()
    items = (row.get("items") or {}).get("agents") or [] if declared(row) else []
    # Copies: _grant_reach writes into them, and the applied row is cached.
    agents = [dict(a) for a in items if a.get("grants") is not None]
    if not agents:
        return 0

    with unit_of_work() as session:
        rows = session.execute(
            text(_AGENT_SIGHTINGS.format(offered=_OFFERED.format(alias="s"))),
            {"own_case": None},
        ).all()
    seen: Dict[str, List[Any]] = {}
    for agent in agents:
        selectors = agent.get("selectors") or []
        hits = [
            r for r in rows if any(selector_matches(s, r.entity_key) for s in selectors)
        ]
        if hits:
            agent["state"] = SEEN
            seen[agent["name"]] = hits
    agents = [a for a in agents if a["name"] in seen]
    if not agents:
        return 0
    _grant_reach(agents)

    todo: Dict[str, Tuple[Dict[str, Any], Dict[str, Any], str]] = {}
    for agent in agents:
        for entry in agent.get("reach") or []:
            for grant in entry.get("granted_not_declared") or []:
                eid = _agent_grant_external_id(agent["name"], grant)
                todo.setdefault(eid, (agent, entry, grant))
    if not todo:
        return 0
    with unit_of_work() as session:
        filed = {
            eid
            for (eid,) in session.query(Finding.external_id).filter(
                Finding.data_source == AGENT_GRANT_SOURCE,
                Finding.external_id.in_(list(todo)),
            )
        }

    service = IngestionService()
    count = 0
    for external_id, (agent, entry, grant) in todo.items():
        if external_id in filed:
            continue
        name = agent["name"]
        hits = seen[name]
        latest = max(hits, key=lambda r: r.last_seen)
        held = (entry.get("held_by") or {}).get(grant) or {}
        holders = held.get("identities") or entry.get("identities") or []
        lines = [
            f"Declared AI agent {name!r} holds {grant!r}, which its declared "
            "grants do not list.",
            "",
            f"- grant: {grant}",
            f"- held by: {', '.join(holders)}",
            f"- read from: {entry['label']} ({entry['source']}),"
            f" fetched {entry.get('fetched_at')} UTC",
            f"- last sighted by hunt {latest.investigation_id}"
            + (f" (run {latest.origin_run_id})" if latest.origin_run_id else "")
            + f" in {latest.source_system}, {latest.last_seen.isoformat()}",
            f"- declared at {agent.get('file')}:{agent.get('line')}",
            "",
            "Add the grant to the declaration's grants if it is sanctioned, close "
            "its Case as a false positive (expected activity) so later hunts "
            "recall that, or remove the grant in the identity provider.",
        ]
        try:
            ok = service.ingest_finding(
                {
                    "finding_id": _content_finding_id(
                        f"{AGENT_GRANT_SOURCE}:{external_id}"
                    ),
                    "external_id": external_id,
                    "data_source": AGENT_GRANT_SOURCE,
                    "timestamp": latest.last_seen.isoformat(),
                    "severity": _grant_severity(grant, held.get("field") or ""),
                    "title": f"AI agent {name} holds undeclared grant {grant}",
                    "description": "\n".join(lines),
                    # The bare sighted names, as raise_undeclared_agents files them.
                    "entity_context": {
                        "agents": sorted({r.entity_key.partition(":")[2] for r in hits})
                    },
                }
            )
        except Exception:  # noqa: BLE001 - retried next tick
            logger.error(
                "Distil could not file grant %s of %s", grant, name, exc_info=True
            )
            continue
        if ok:
            count += 1
            logger.info("Distil raised grant %s of agent %s", grant, name)
        else:
            logger.error(
                "Distil could not file grant %s of %s; retrying next tick", grant, name
            )
    return count


AGENT_IDENTITY_SOURCE = "agent-identity"
# Own filers' output is never evidence: the filer reads what hunts saw, not
# what Vigil filed itself.
_AGENT_IDENTITY_SKIP_SOURCES = frozenset(
    {AGENT_IDENTITY_SOURCE, AGENT_GRANT_SOURCE, UNDECLARED_AGENT_SOURCE}
)
# How far back each tick looks for pairings. A fixed recent window, not since
# the last tick, so a pair a failed tick missed is still found on the next one.
_AGENT_IDENTITY_WINDOW = timedelta(days=7)


def _agent_identity_external_id(agent_key: str, identity_key: str) -> str:
    return hashlib.sha256(f"{agent_key}\n{identity_key}".encode()).hexdigest()


def raise_agent_identities() -> int:
    """File one ``agent-identity`` Finding per declared agent acting with an
    identity another declared agent lists (#6590). Returns how many were filed.

    The pairing comes from one stored finding, never from co-occurrence across
    a hunt: its ``entity_context`` names the agent and the identity together.
    An agent the site does not declare is ``undeclared-agent``'s case, and an
    identity the acting agent lists itself (shared identities included, #6579)
    files nothing. The ``(data_source, external_id)`` dedupe makes it once per
    agent key and identity pair, ever, and filing again after a failure safe.
    """
    from sqlalchemy import or_

    from core.ingestion.ingestion_service import IngestionService, _content_finding_id
    from core.memory.entity_keys import normalise_key
    from core.site import applied_site, crown_jewel, declared, selector_matches
    from core.storage.models import Finding

    row = applied_site()
    agents = (row.get("items") or {}).get("agents") or [] if declared(row) else []
    agents = [a for a in agents if a.get("selectors")]
    if not agents:
        return 0

    def literals(agent: Dict[str, Any]) -> List[str]:
        out = []
        for raw in agent.get("identities") or []:
            if not isinstance(raw, str) or "*" in raw:
                continue
            key = normalise_key(raw)
            if key.startswith("user:") and key.partition(":")[2]:
                out.append(key)
        return out

    owned = [(a, literals(a)) for a in agents]

    since = datetime.now(timezone.utc) - _AGENT_IDENTITY_WINDOW
    with unit_of_work() as session:
        findings = (
            session.query(Finding)
            .filter(
                Finding.created_at >= since,
                ~Finding.data_source.in_(sorted(_AGENT_IDENTITY_SKIP_SOURCES)),
                Finding.entity_context.has_key("agents"),
                or_(
                    Finding.entity_context.has_key("usernames"),
                    Finding.entity_context.has_key("users"),
                ),
            )
            .order_by(Finding.created_at.desc())
            .all()
        )

    todo: Dict[str, Tuple[str, str, List[Dict[str, Any]], Any]] = {}
    for found in findings:
        ctx = found.entity_context or {}
        # The first spelling present wins, as context_candidates reads it.
        users = ctx.get("usernames") or ctx.get("users") or []
        names = [v for v in ctx.get("agents") or [] if v]
        users = [v for v in users if v]
        if not names or not users:
            continue
        for name in names:
            akey = normalise_key(f"agent:{name}")
            if not akey.partition(":")[2]:
                continue
            matched = [
                a
                for a, _ in owned
                if any(selector_matches(s, akey) for s in a.get("selectors") or [])
            ]
            if not matched:
                continue  # undeclared-agent's case
            for user in users:
                ukey = normalise_key(f"user:{user}")
                if not ukey.partition(":")[2]:
                    continue
                if any(ukey in keys for a, keys in owned if a in matched):
                    continue  # its own identity, shared ones included
                owners = [a for a, keys in owned if ukey in keys]
                if not owners:
                    continue
                eid = _agent_identity_external_id(akey, ukey)
                todo.setdefault(eid, (akey, ukey, owners, found))
    if not todo:
        return 0
    with unit_of_work() as session:
        filed = {
            eid
            for (eid,) in session.query(Finding.external_id).filter(
                Finding.data_source == AGENT_IDENTITY_SOURCE,
                Finding.external_id.in_(list(todo)),
            )
        }

    service = IngestionService()
    count = 0
    for external_id, (akey, ukey, owners, found) in todo.items():
        if external_id in filed:
            continue
        agent_name = akey.partition(":")[2]
        identity = ukey.partition(":")[2]
        servers = [s for o in owners for s in o.get("mcp_servers") or []]
        severity = "high" if crown_jewel(servers, exact=True) else "medium"
        stamp = found.timestamp
        lines = [
            f"Declared AI agent {agent_name!r} acted with identity {identity!r}, "
            "which the site declares for "
            + ", ".join(repr(o.get("name")) for o in owners)
            + ".",
            "",
            f"- agent: {akey}",
            f"- identity: {ukey}",
            "- declared by: "
            + "; ".join(
                f"{o.get('name')} ({o.get('file')}:{o.get('line')})" for o in owners
            ),
            f"- seen in finding {found.finding_id}: {found.title or 'untitled'} "
            f"({found.data_source}, "
            f"{stamp.isoformat() if stamp else 'no timestamp'})",
            "",
            "Add the identity to the agent's declaration if it is sanctioned, or "
            "close its Case as a false positive (expected activity) so later runs "
            "recall that.",
        ]
        try:
            ok = service.ingest_finding(
                {
                    "finding_id": _content_finding_id(
                        f"{AGENT_IDENTITY_SOURCE}:{external_id}"
                    ),
                    "external_id": external_id,
                    "data_source": AGENT_IDENTITY_SOURCE,
                    "timestamp": stamp.isoformat() if stamp else None,
                    "severity": severity,
                    "title": f"AI agent {agent_name} acted with identity {identity} "
                    f"declared for {', '.join(str(o.get('name')) for o in owners)}",
                    "description": "\n".join(lines),
                    # Bare values: the credential lead mints its user keys
                    # from usernames, as it mints agent keys from agents.
                    "entity_context": {
                        "agents": [agent_name],
                        "usernames": [identity],
                    },
                }
            )
        except Exception:  # noqa: BLE001 - retried next tick
            logger.error(
                "Distil could not file identity %s of %s", ukey, akey, exc_info=True
            )
            continue
        if ok:
            count += 1
            logger.info("Distil raised identity %s of agent %s", ukey, akey)
        else:
            logger.error(
                "Distil could not file identity %s of %s; retrying next tick",
                ukey,
                akey,
            )
    return count


async def write_with_retry(
    key: FailureKey,
    write: Callable[[], Dict[str, Any]],
    refusal: Type[Exception],
    written: Dict[str, int],
    *,
    version: int,
) -> Optional[Dict[str, Any]]:
    """One investigation's write, off the loop and retried once. None if it did
    not land.

    A refusal is not retried: what this job would not map will not become
    mappable by being read again, and the fix is on the other side of the
    contract. Everything else gets one more go and is then reported with a
    traceback -- a write that fails twice is a store that is down or an input
    that is wrong, and neither improves for being hammered inside a tick that
    comes round again anyway.

    Neither outcome writes a marker. Both now write a failure row (#734): the
    marker's absence is what brings the subject back, and the failure row is
    what says the absence is a failure and not a subject nothing has reached
    yet. It is also what paces the return, so a subject that will never write
    stops arriving on every tick.

    Shared by both Distils rather than written twice, because "how a failed
    write is counted, reported and paced" is one decision and the daemon reads
    both sets of counters the same way.
    """
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return await asyncio.to_thread(write)
        except refusal as exc:
            logger.warning("%s Distil refused %s: %s", key.kind.value, key.value, exc)
            await _note_failure(key, DistilFailureReason.REFUSED, repr(exc), version)
            written["refused"] += 1
            return None
        except Exception as exc:
            if attempt < ATTEMPTS:
                logger.warning(
                    "%s Distil failed on %s, attempt %s of %s; retrying",
                    key.kind.value,
                    key.value,
                    attempt,
                    ATTEMPTS,
                )
                continue
            logger.error(
                "%s Distil failed on %s after %s attempts, leaving neither rows "
                "nor marker",
                key.kind.value,
                key.value,
                ATTEMPTS,
                exc_info=True,
            )
            await _note_failure(key, DistilFailureReason.FAILED, repr(exc), version)
            written["failed"] += 1
            return None
    return None


async def _note_failure(
    key: FailureKey,
    reason: DistilFailureReason,
    error: str,
    version: int,
) -> None:
    """Record the failure, and do not fail the tick if that fails too.

    The store that just refused a write is the store this row goes to, so it can
    be down for both -- and the caller is already in a failure path, so raising
    here would cost the rest of the batch to report something about one subject.

    Said at ERROR rather than counted, because what is lost is the pacing and
    not the report: the subject comes back next tick as it did before #734, and
    the write's own ERROR is already saying it failed.
    """
    try:
        await asyncio.to_thread(_record_in_own_session, key, reason, error, version)
    except Exception:
        logger.error(
            "%s Distil could not record the failure on %s; it will be re-offered "
            "on the next tick unpaced",
            key.kind.value,
            key.value,
            exc_info=True,
        )


def _record_in_own_session(
    key: FailureKey, reason: DistilFailureReason, error: str, version: int
) -> None:
    with unit_of_work() as session:
        record_failure(
            session,
            key=key,
            reason=reason,
            error=error,
            version=version,
        )


def _pending_in_own_session(limit: int) -> List[Terminal]:
    with unit_of_work() as session:
        return pending(session, limit)


def _write_in_own_session(
    terminal: Terminal, payload: Mapping[str, Any]
) -> Dict[str, Any]:
    with unit_of_work() as session:
        return write_distil(session, terminal, payload)


__all__: Sequence[str] = (
    "DISTIL_MAPPING_VERSION",
    "DistilRefused",
    "Origin",
    "FailureKey",
    "Terminal",
    "ATTEMPTS",
    "RETRY_INTERVALS",
    "DEFAULT_BATCH",
    "RETRY_NEVER",
    "clear_failure",
    "clear_investigation",
    "distil_once",
    "pending",
    "raise_agent_grants",
    "raise_agent_identities",
    "raise_undeclared_agents",
    "read_agent_grants",
    "record_failure",
    "write_distil",
    "write_marker",
    "write_with_retry",
)
