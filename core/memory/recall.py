"""Reading episodic memory (#732): an entity's history, and the log of the read.

One query serves both callers. A hunt worker calls ``recall_entity`` mid-run and
gets the mapping as the single row of a ToolResult; the run-start read hands the
same function the keys its harness extracted and journals the same mapping as the
recall event. A second query for the second caller would be a second contract,
and the second one drifts.

Three things the query has to get right, and each of them fails quietly rather
than loudly if it does not.

**A total order.** ``LIMIT`` over a partial order lets Postgres return a
different set on identical data. Nothing errors; the run simply remembers
something else, and it surfaces a release later as a replay diff. Ties break on
the primary key, which is what :data:`RECALL_ORDER` says and what the recall
indexes are built for.

**A per-key cap before the overall budget, as a LATERAL.** A trailing ``LIMIT``
lets one entity present in every hunt -- a resolver, a domain controller -- spend
the whole budget on itself, which makes memory *less* useful the more of it there
is. The cap is applied per key and per kind, inside a lateral, before the overall
cap sees a row.

**The dropped count is reported.** A caller shown a partial view has no way to
tell it apart from an entity with a short history unless it is told.

``concluded_at <= as_of`` is a freshness filter and nothing more, never a
substitute for logging the rows. The baseline's comment on the
column that carries it says so.

The log is written here, inside the query, rather than at either call site, so a
read through ``/internal/tools/invoke`` and a direct ``execute_backend_tool``
leave the same record. What it is for, and why it alone is retained, is stated on
the table in ``core/upgrade/versions/0001_baseline.sql``.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

from sqlalchemy import DateTime, Integer
from sqlalchemy import Text as SAText
from sqlalchemy import bindparam, text
from sqlalchemy.dialects.postgresql import ARRAY as PGArray
from sqlalchemy.orm import Session

from core import site
from core.agents.attribution import column_present, current_claims
from core.agents.mcp_tools import MCPFailure
from core.memory import entity_links, parallel_hold
from core.memory.entity_keys import normalise_key, normalise_keys
from core.memory.offered import _OFFERED, _RESTRICTED_CASE  # noqa: F401 - re-exported
from core.memory.recall_contract import (
    DROPPED_KINDS,
    ENTITY_KEY_TYPES,
    RECALL_COLLAPSE_BIN,
    RECALL_COLLAPSE_ORIGIN,
    RECALL_IGNORED_ARGS,
    RECALL_KEY_ARGS,
    RECALL_ORDER,
    RECALL_OVERALL_CAP,
    RECALL_PEER_MAX_AGE_DAYS,
    RECALL_PER_KEY_CAP,
    RECALL_TOOL,
    UNKNOWN_CALLER,
    InvestigationKind,
    empty_dropped,
    recall_ranking,
)
from core.storage.unit_of_work import unit_of_work
from core.workflows.redecision_hold import memory_as_of, redecision_close

logger = logging.getLogger(__name__)

Args = Dict[str, Any]
Row = Dict[str, Any]

# The keys a read joins on (#6582): the asked keys, then each key linked to one,
# with the link's address window (D6; null bounds for none) and its index into
# the result's ``links.entries`` (null for an asked key). A linked key reached
# through two links is two entries; _page dedupes the rows by id.
_KEYS = (
    "unnest(CAST(:keys AS text[]), CAST(:win_from AS timestamptz[]), "
    "CAST(:win_to AS timestamptz[]), CAST(:via AS integer[])) AS k(key, wfrom, wto, via)"
)
_KEY_PARAMS = (
    bindparam("keys", type_=PGArray(SAText)),
    bindparam("asked", type_=PGArray(SAText)),
    bindparam("win_from", type_=PGArray(DateTime(timezone=True))),
    bindparam("win_to", type_=PGArray(DateTime(timezone=True))),
    bindparam("via", type_=PGArray(Integer)),
)


def in_window(time: str) -> str:
    """A row joins a key through an address link only when its time is inside
    the link's window; every other key has null bounds and no window."""
    return f"(k.wfrom IS NULL OR {time} BETWEEN k.wfrom AND k.wto)"


# The kinds, in the order a result presents them, and the keys of `dropped` and
# `row_counts` too -- the contract's tuple rather than a second copy of it, so a
# kind added there cannot be one this module quietly stops returning.
KINDS: Tuple[str, ...] = DROPPED_KINDS

# What the overall budget is spent across. Notes are a person's few words on an
# entity, capped per key alone, so a busy read never withholds one.
UNCAPPED_KINDS: Tuple[str, ...] = ("notes",)
OVERALL_KINDS: Tuple[str, ...] = tuple(k for k in KINDS if k not in UNCAPPED_KINDS)


# RECALL_ORDER as (field, descending) pairs. Both the SQL below and the overall
# cap in Python sort on these, because the result and the read log report
# RECALL_ORDER as the basis the rows were chosen on -- and a step that restated
# the order instead of deriving it would go on keeping the old rows while the
# result reported the new constant, which is the drift this exists to prevent.
_ORDER_TERMS: Tuple[Tuple[str, bool], ...] = tuple(
    (term.split()[0], term.split()[-1].upper() == "DESC")
    for term in RECALL_ORDER.split(",")
)

# The term the kind has to outrank; see _apply_overall_cap.
_PRIMARY_KEY = "id"


def _order_by(alias: str) -> str:
    """RECALL_ORDER as a clause on one alias."""
    return ", ".join(f"{alias}.{term.strip()}" for term in RECALL_ORDER.split(","))


# One statement per kind, and two laterals in it: how many distinct rows matched
# at all, and the per-key capped page of them. Two statements would read two
# snapshots under READ COMMITTED, and the dropped count would then describe a set
# nobody was shown.
#
# The total counts distinct rows over *all* the keys, not per key. A Verdict
# naming two of the queried keys matches twice and is returned once, so a per-key
# sum would report ten rows withheld where five distinct conclusions were.
#
# The outer ORDER BY is not decoration. Without it the join order is Postgres's
# to choose, and the dedup in _page -- that same Verdict, arriving twice -- would
# keep whichever copy came first.
def _statement(
    table: str,
    predicate: str,
    matches_any: str,
    columns: str,
    scoped: bool = True,
    collapse: bool = False,
    hold: str = "",
    time: str = "{alias}.concluded_at",
) -> Any:
    shown = f" AND {_OFFERED}" if scoped else ""
    # Applied in each key's lateral, so a row outside a link's window never
    # spends that key's cap.
    hold = f" AND {in_window(time)}{hold}"
    # A verdict returned through two keys keeps the copy with the larger burst, so
    # the rows _page folds away are accounted for on the row it keeps.
    # An asked key's copy first, so a direct row keeps its own burst.
    copies = " k.via IS NOT NULL," + (" r.burst_count DESC," if collapse else "")
    if collapse:
        matched, page = _collapsed_laterals(table, predicate, shown, hold)
    else:
        # Nothing folds, so every matched row is its own representative. The
        # any-key match is the indexed one; EXISTS applies each key's window.
        matched = f"""
            SELECT count(*) AS total, count(*) AS reps
            FROM {table} AS c
            WHERE {matches_any.format(alias="c")} AND c.concluded_at <= :as_of{shown.format(alias="c")}
              AND EXISTS (SELECT 1 FROM {_KEYS} WHERE {predicate.format(alias="c")}{hold.format(alias="c")})"""
        page = f"""
            SELECT *
            FROM {table} AS p
            WHERE {predicate.format(alias="p")} AND p.concluded_at <= :as_of{shown.format(alias="p")}{hold.format(alias="p")}"""
    return text(f"""
        SELECT m.total AS matched_total, m.reps AS matched_reps, {columns}
        FROM {_KEYS}
        CROSS JOIN LATERAL ({matched}
        ) AS m
        CROSS JOIN LATERAL (
            SELECT * FROM ({page}) AS p
            ORDER BY {_order_by("p")}
            LIMIT :per_key_cap
        ) AS r
        ORDER BY {_order_by("r")},{copies} k.key ASC, k.via ASC
        """).bindparams(*_KEY_PARAMS)


def _burst_partition(alias: str) -> str:
    """RECALL_COLLAPSE's group within one queried key: outcome, trust, UTC bin."""
    return (
        f"{alias}.outcome, {alias}.trust, date_bin(CAST('{RECALL_COLLAPSE_BIN}' AS interval), "
        f"{alias}.concluded_at, CAST('{RECALL_COLLAPSE_ORIGIN}' AS timestamptz))"
    )


def _collapsed_laterals(
    table: str, predicate: str, shown: str, hold: str = ""
) -> Tuple[str, str]:
    """The total and page laterals with bursts folded to their newest row.

    In SQL and before the LIMIT, so the per-key cap counts representatives. The
    total reports two counts over distinct rows across all keys: every match, and
    those that represent a burst under at least one key -- the rest were folded
    away under every key that matched them, and are what ``collapsed`` reports.
    """
    matched = f"""
            SELECT count(*) AS total, count(*) FILTER (WHERE t.rep) AS reps
            FROM (
                SELECT c.id, bool_or(c.burst_rank = 1) AS rep
                FROM (
                    SELECT c.id, row_number() OVER (
                        PARTITION BY k.key, k.via, {_burst_partition("c")}
                        ORDER BY {_order_by("c")}) AS burst_rank
                    FROM {_KEYS}
                    JOIN {table} AS c ON {predicate.format(alias="c")}
                    WHERE c.concluded_at <= :as_of{shown.format(alias="c")}{hold.format(alias="c")}
                ) AS c
                GROUP BY c.id
            ) AS t"""
    page = f"""
            SELECT * FROM (
                SELECT p.*,
                    row_number() OVER (b ORDER BY {_order_by("p")}) AS burst_rank,
                    count(*) OVER b AS burst_count,
                    min(p.concluded_at) OVER b AS burst_first,
                    max(p.concluded_at) OVER b AS burst_last
                FROM {table} AS p
                WHERE {predicate.format(alias="p")} AND p.concluded_at <= :as_of{shown.format(alias="p")}{hold.format(alias="p")}
                WINDOW b AS (PARTITION BY {_burst_partition("p")})
            ) AS p
            WHERE p.burst_rank = 1"""
    return matched, page


# A re-decision drops imported verdicts and gaps. Sightings stay. Live reads
# pass drop_imported false, so the predicate adds nothing.
_IMPORTED_HOLD = (
    " AND (NOT CAST(:drop_imported AS boolean)"
    " OR {alias}.investigation_kind <> 'imported')"
)

# A Parallel Run's hold (#5466): under a run's claims, imported rows from the run's
# window are left out. A verdict sits at its first_seen (the vendor's creation
# time); a sighting spans first_seen to last_seen and is held when that overlaps.
# Bound as aware UTC against timestamptz, so the session timezone cannot shift it.
_HOLD_ON = "CAST(:hold_on AS boolean) AND {alias}.investigation_kind = 'imported' AND "
_FROM, _TO = "CAST(:hold_from AS timestamptz)", "CAST(:hold_to AS timestamptz)"
_HELD = {
    "verdicts": f"{_HOLD_ON}{{alias}}.first_seen BETWEEN {_FROM} AND {_TO}",
    "sightings": f"{_HOLD_ON}{{alias}}.first_seen <= {_TO} AND {{alias}}.last_seen >= {_FROM}",
}
_RUN_HOLD = {kind: f" AND NOT ({cond})" for kind, cond in _HELD.items()}


# Sightings carry the key on a column. Verdicts and Gaps name their subjects in
# an array -- typically one to three entities, not the 38 to 76 their evidence
# touched (ADR 0016) -- and the containment operator is what the GIN indexes on
# subject_entities answer.
_BY_KEY = "{alias}.entity_key = k.key"
_BY_SUBJECT = "{alias}.subject_entities @> ARRAY[k.key]"

# The same joins against the whole key list at once, for the distinct total the
# per-key cap is measured against. Both are the indexed forms: `= ANY` uses the
# recall index and the overlap operator uses the GIN one.
_ANY_KEY = "{alias}.entity_key = ANY(CAST(:keys AS text[]))"
_ANY_SUBJECT = "{alias}.subject_entities && CAST(:keys AS text[])"

# Which link a copy came through, and whether the row also matches an asked key
# directly -- which it may do outside that key's capped page.
_VIA_BY_KEY = (
    ", k.via AS via_index, r.entity_key = ANY(CAST(:asked AS text[])) AS direct"
)
_VIA_BY_SUBJECT = (
    ", k.via AS via_index, r.subject_entities && CAST(:asked AS text[]) AS direct"
)

_SIGHTING_COLUMNS = (
    "r.id, r.entity_key, r.investigation_kind, r.investigation_id, "
    "r.source_system, r.hit_count, r.attacker_influenceable, "
    "r.first_seen, r.last_seen, r.concluded_at" + _VIA_BY_KEY
)
_VERDICT_COLUMNS = (
    "r.id, r.investigation_kind, r.investigation_id, r.hypothesis_id, "
    "r.statement, r.outcome, r.rationale, r.subject_entities, "
    "r.attacker_influenceable_only, r.trust, r.first_seen, r.last_seen, "
    "r.window_source, r.concluded_at, "
    "k.key AS burst_key, r.burst_count, r.burst_first, r.burst_last" + _VIA_BY_SUBJECT
)
_GAP_COLUMNS = (
    "r.id, r.investigation_kind, r.investigation_id, r.hypothesis_id, "
    "r.statement, r.disposition, r.reason, r.subject_entities, r.concluded_at"
    + _VIA_BY_SUBJECT
)

_NOTE_COLUMNS = (
    "r.id, r.entity_key, r.statement, r.written_by, r.concluded_at" + _VIA_BY_KEY
)

# A row's time for an address link's window (D6): last_seen where it has one.
_LAST_SEEN = "{alias}.last_seen"

_QUERIES = {
    "sightings": _statement(
        "episodic_sightings",
        _BY_KEY,
        _ANY_KEY,
        _SIGHTING_COLUMNS,
        hold=_RUN_HOLD["sightings"],
        time=_LAST_SEEN,
    ),
    "verdicts": _statement(
        "episodic_verdicts",
        _BY_SUBJECT,
        _ANY_SUBJECT,
        _VERDICT_COLUMNS,
        collapse=True,
        hold=_IMPORTED_HOLD + _RUN_HOLD["verdicts"],
        time=_LAST_SEEN,
    ),
    "gaps": _statement(
        "episodic_gaps",
        _BY_SUBJECT,
        _ANY_SUBJECT,
        _GAP_COLUMNS,
        hold=_IMPORTED_HOLD,
    ),
    # Notes are an analyst's, keyed to no case: install-wide (a stated limit).
    "notes": _statement(
        "episodic_notes", _BY_KEY, _ANY_KEY, _NOTE_COLUMNS, scoped=False
    ),
}

# Fetched for the Verdicts that survived both caps rather than joined into the
# page above, which would multiply a Verdict by its sources and spend the per-key
# cap on copies of one conclusion.
_VERDICT_SOURCES = text("""
    SELECT verdict_id, source_system, stance, source_tier
    FROM episodic_verdict_sources
    WHERE verdict_id = ANY(CAST(:verdict_ids AS bigint[]))
    ORDER BY verdict_id ASC, source_system ASC
    """)

# Imported rows the hold withheld from a read, per kind: distinct rows the read
# would otherwise have offered (same filters, the hold inverted).
_HELD_COUNTS = {
    kind: text(f"""
        SELECT count(DISTINCT c.id) FROM {table} AS c
        WHERE {matches.format(alias="c")} AND c.concluded_at <= :as_of
          AND {_OFFERED.format(alias="c")}{imported.format(alias="c")}
          AND {_HELD[kind].format(alias="c")}
          AND EXISTS (SELECT 1 FROM {_KEYS}
                      WHERE {one.format(alias="c")} AND {in_window(_LAST_SEEN).format(alias="c")})
        """).bindparams(*_KEY_PARAMS[:1], *_KEY_PARAMS[2:])
    for kind, table, matches, one, imported in (
        ("verdicts", "episodic_verdicts", _ANY_SUBJECT, _BY_SUBJECT, _IMPORTED_HOLD),
        ("sightings", "episodic_sightings", _ANY_KEY, _BY_KEY, ""),
    )
}

_LOG_CASTS = {
    "keys": "text[]",
    "row_counts": "jsonb",
    "dropped": "jsonb",
    "ranking": "jsonb",
}
# Columns a process started before the revision may not have yet.
_OPTIONAL_LOG_COLUMNS = ("caller_principal_id", "own_case", "hold_run_id")


_EXPIRE_READ_LOG = text("DELETE FROM episodic_read_log WHERE ts < :cutoff")

_log_columns: Dict[str, bool] = {}


def _log_column(session: Session, column: str) -> bool:
    """Cached: a process started before the revision does not grow the column."""
    if column not in _log_columns:
        _log_columns[column] = column_present(session, "episodic_read_log", column)
    return _log_columns[column]


def iso(value: Any) -> Any:
    """Timestamps travel as ISO-8601 with an offset, matching the contract."""
    if isinstance(value, datetime):
        return value.isoformat().replace("+00:00", "Z")
    return value


def _refuse(detail: str) -> MCPFailure:
    return MCPFailure("invalid_args", f"{RECALL_TOOL}: {detail}")


def _as_of(raw: Any) -> datetime:
    """The freshness filter, defaulting to now.

    A naive value is read as UTC rather than refused: every timestamp this tier
    stores is offset-aware, so a caller that dropped the offset meant UTC, and
    failing the read would tell it nothing it could act on. An unreadable one is
    the caller's mistake and is refused as such, the same as a call naming no key.
    """
    if isinstance(raw, datetime):
        moment = raw
    elif raw is None or (isinstance(raw, str) and not raw.strip()):
        return datetime.now(timezone.utc)
    else:
        stamp = str(raw).strip()
        try:
            moment = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except ValueError:
            raise _refuse(f"as_of {stamp!r} is not ISO-8601 with an offset") from None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _window(row: Mapping[str, Any]) -> Dict[str, Any]:
    return {"first_seen": iso(row["first_seen"]), "last_seen": iso(row["last_seen"])}


def _provenance(row: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "investigation_kind": row["investigation_kind"],
        "investigation_id": row["investigation_id"],
        "concluded_at": iso(row["concluded_at"]),
    }


def _sighting(row: Mapping[str, Any]) -> Row:
    return {
        **_provenance(row),
        "entity_key": row["entity_key"],
        "source_system": row["source_system"],
        "hit_count": int(row["hit_count"]),
        "attacker_influenceable": bool(row["attacker_influenceable"]),
        "window": _window(row),
    }


def verdict_row(row: Mapping[str, Any]) -> Row:
    return {
        **_provenance(row),
        "hypothesis_id": row["hypothesis_id"],
        "statement": row["statement"],
        "outcome": row["outcome"],
        "rationale": row["rationale"],
        "subject_entities": list(row["subject_entities"] or []),
        "attacker_influenceable_only": bool(row["attacker_influenceable_only"]),
        "trust": row["trust"],
        "window": _window(row),
        "window_source": row["window_source"],
        "sources": [],
    }


def gap_row(row: Mapping[str, Any]) -> Row:
    return {
        **_provenance(row),
        "hypothesis_id": row["hypothesis_id"],
        "statement": row["statement"],
        "disposition": row["disposition"],
        "reason": row["reason"],
        "subject_entities": list(row["subject_entities"] or []),
    }


def note_row(row: Mapping[str, Any]) -> Row:
    return {
        "investigation_kind": InvestigationKind.ANALYST.value,
        "investigation_id": str(row["id"]),
        "concluded_at": iso(row["concluded_at"]),
        "entity_key": row["entity_key"],
        "statement": row["statement"],
        "written_by": row["written_by"],
    }


def _recalled_verdict(row: Mapping[str, Any]) -> Row:
    """A verdict as recall returns it: with the burst it represents, if any."""
    count = int(row["burst_count"])
    burst = None
    if count > 1:
        burst = {
            "entity_key": row["burst_key"],
            "count": count,
            "first_concluded_at": iso(row["burst_first"]),
            "last_concluded_at": iso(row["burst_last"]),
        }
    return {**verdict_row(row), "burst": burst}


_SHAPES = {
    "sightings": _sighting,
    "verdicts": _recalled_verdict,
    "gaps": gap_row,
    "notes": note_row,
}


class _Selected(NamedTuple):
    """A chosen row, beside the two values the total order sorts it on.

    They sit alongside the row rather than in it because neither belongs in the
    result: ``id`` is per-table and would collide across kinds, and
    ``concluded_at`` is already on the row as a string. Named rather than a bare
    tuple so :func:`_apply_overall_cap` can reach the field RECALL_ORDER
    nominates by name instead of by position.
    """

    concluded_at: datetime
    id: int
    row: Row


def _page(
    session: Session,
    kind: str,
    params: Mapping[str, Any],
    vias: Sequence[Row] = (),
) -> Tuple[List[_Selected], int, int]:
    """One kind's rows, per-key capped, deduped, and what the cap withheld.

    A Verdict or Gap naming two of the queried keys matches twice and is returned
    once; the first copy wins, which the statement's ORDER BY makes a decision
    rather than an accident.

    The drop count is distinct rows matched minus distinct rows returned, and not
    a per-key sum of overshoot -- that same shared Verdict would otherwise be
    counted as withheld from each key it names, reporting ten rows lost where
    five conclusions were. Zero rows matched means the total was never observed,
    which is the same thing as nothing having been withheld.

    Verdicts fold bursts first (RECALL_COLLAPSE): the cap's count is measured
    against distinct representatives, and the rows folded under every key that
    matched them are returned third, as ``collapsed``. Other kinds fold nothing.

    A row reached only through a link carries ``via`` (``vias`` by the copy's
    link index); one matching an asked key directly carries none.
    """
    shape = _SHAPES[kind]
    selected: List[_Selected] = []
    seen: set = set()
    matched = reps = 0

    for row in session.execute(_QUERIES[kind], dict(params)).mappings():
        # Constant across every row -- the lateral that computes it joins on the
        # whole key list and is uncorrelated -- so this reads the same value each
        # time rather than accumulating one.
        matched = int(row["matched_total"])
        reps = int(row["matched_reps"])
        if row["id"] in seen:
            continue
        seen.add(row["id"])
        shaped = shape(row)
        if not row["direct"] and row["via_index"] is not None:
            shaped["via"] = dict(vias[row["via_index"]])
        selected.append(_Selected(row["concluded_at"], int(row["id"]), shaped))

    return selected, max(0, reps - len(selected)), max(0, matched - reps)


def _apply_overall_cap(
    pages: Mapping[str, List[_Selected]],
) -> Tuple[Dict[str, List[_Selected]], Dict[str, int]]:
    """Spend the overall cap across sightings, verdicts and gaps, newest first.

    Notes pass through with their per-key cap alone (:data:`UNCAPPED_KINDS`).
    One budget rather than one per kind, which is what the contract's
    ``overall_cap`` says. This is the step that decides which rows a caller
    actually sees, so it sorts on :data:`_ORDER_TERMS` -- RECALL_ORDER parsed --
    and not on directions written out here. Restating them would leave the
    laterals following the constant while the budget kept the opposite rows, and
    the result would go on reporting the constant as the basis for a set chosen
    some other way.

    Ordering across kinds needs one term more than RECALL_ORDER has. Ids are
    per-table, so a Sighting and a Gap sharing a ``concluded_at`` and an ``id``
    are a tie it cannot break, and an unbroken tie is the nondeterminism the
    total order exists to prevent. The kind breaks it, and it is applied directly
    above the primary key -- the term it exists to make meaningful -- rather than
    appended, which would leave it below the tie it is there to settle.

    That extra term decides *which* rows the budget keeps and never the order
    they are presented in: each returned list is one kind, and within a kind the
    order is RECALL_ORDER exactly as the result and the log report it.

    One stable sort per term, applied least-significant first, rather than one
    key over the whole tuple: the terms differ in direction, and reversing just
    one of them by negating it would need a number -- which for ``concluded_at``
    means a float epoch, turning two rows a microsecond apart into a tie.
    """
    ordered = [(kind, selected) for kind in OVERALL_KINDS for selected in pages[kind]]

    for field, descending in reversed(_ORDER_TERMS):
        ordered.sort(
            key=lambda entry, f=field: getattr(entry[1], f), reverse=descending
        )
        if field == _PRIMARY_KEY:
            ordered.sort(key=lambda entry: entry[0])

    kept: Dict[str, List[_Selected]] = {kind: [] for kind in OVERALL_KINDS}
    kept.update({kind: list(pages[kind]) for kind in UNCAPPED_KINDS})
    for kind, selected in ordered[:RECALL_OVERALL_CAP]:
        kept[kind].append(selected)

    dropped = {kind: len(pages[kind]) - len(kept[kind]) for kind in KINDS}
    return kept, dropped


def attach_sources(session: Session, by_id: Mapping[int, Row]) -> None:
    """Give each Verdict, keyed by id, its per-source Stance and stamped Source Tier."""
    if not by_id:
        return
    for row in session.execute(
        _VERDICT_SOURCES, {"verdict_ids": sorted(by_id)}
    ).mappings():
        by_id[row["verdict_id"]]["sources"].append(
            {
                "source_system": row["source_system"],
                "stance": row["stance"],
                "source_tier": row["source_tier"],
            }
        )


# Peer history (#6037): offered verdicts in the age window that name none of the
# queried keys but name a key of a type some group's role selects. No LIMIT: the
# per-group counts and the withheld count cover every offered peer verdict.
# Membership is decided in Python by site.match -- selectors never become SQL.
_PEER_CANDIDATES = text(f"""
    SELECT p.*
    FROM episodic_verdicts AS p
    WHERE p.concluded_at BETWEEN :peer_from AND :as_of
      AND NOT (p.subject_entities && CAST(:keys AS text[]))
      AND EXISTS (
          SELECT 1 FROM unnest(p.subject_entities) AS s(key)
          WHERE split_part(s.key, ':', 1) = ANY(CAST(:peer_types AS text[])))
      AND {_OFFERED.format(alias="p")}{_IMPORTED_HOLD.format(alias="p")}{_RUN_HOLD["verdicts"].format(alias="p")}
    ORDER BY {_order_by("p")}
    """).bindparams(
    bindparam("keys", type_=PGArray(SAText)),
    bindparam("peer_types", type_=PGArray(SAText)),
)


def _site_row() -> Tuple[str, Dict[str, Any]]:
    """The applied site, read once per recall, and its condition.

    A revision whose site files were removed declares nothing, and reads as none.
    """
    try:
        row = site.applied_site(strict=True)
    except site.SiteUnreadable:
        return "unreadable", {}
    if site.declared(row) and any((row.get("items") or {}).values()):
        return "declared", row
    return "none", {}


def _roles_zones(key: str, row: Dict[str, Any]) -> Tuple[set, set]:
    found = site.match([key], row=row)
    return (
        {m["name"] for m in found if m["kind"] == "roles"},
        {m["name"] for m in found if m["kind"] == "zones"},
    )


def _peers(
    session: Session, keys: List[str], params: Mapping[str, Any]
) -> Dict[str, Any]:
    """Verdicts on other entities sharing a queried key's declared role and zone.

    Outside both caps: per (role, zone) group, the newest verdict of each outcome
    with the count it stands for; the rest are withheld. Counted after the access
    filters, so a restricted Case's verdict reaches no count.
    """
    condition, row = _site_row()
    peers: Dict[str, Any] = {
        "site": condition,
        "groups": [],
        "verdicts": [],
        "withheld": 0,
    }
    groups: Dict[Tuple[str, str], None] = {}
    for key in keys:
        roles, zones = _roles_zones(key, row)
        groups.update({(r, z): None for r in sorted(roles) for z in sorted(zones)})
    if not groups:
        return peers
    peers["groups"] = [{"role": r, "zone": z} for r, z in groups]

    # Key types any group's role selects; a cidr selector selects ip keys.
    wanted = {r for r, _ in groups}
    types = sorted(
        {
            "ip" if sel.startswith("cidr:") else sel.partition(":")[0]
            for item in (row.get("items") or {}).get("roles") or []
            if item.get("name") in wanted
            for sel in item.get("selectors") or []
        }
    )
    queried = set(keys)
    memo: Dict[str, Tuple[set, set]] = {}
    chosen: Dict[Tuple[str, str, str], Row] = {}
    base: Dict[int, Row] = {}
    for verdict in session.execute(
        _PEER_CANDIDATES,
        {
            **params,
            "peer_from": params["as_of"] - timedelta(days=RECALL_PEER_MAX_AGE_DAYS),
            "peer_types": types,
        },
    ).mappings():
        members: Dict[Tuple[str, str], List[str]] = {}
        for subject in verdict["subject_entities"] or []:
            if subject in queried:
                continue
            if subject not in memo:
                memo[subject] = _roles_zones(subject, row)
            roles, zones = memo[subject]
            for r, z in groups:
                if r in roles and z in zones:
                    members.setdefault((r, z), []).append(subject)
        for (r, z), peer_keys in members.items():
            slot = (r, z, verdict["outcome"])
            if slot in chosen:  # newer one already stands for this outcome
                chosen[slot]["count"] += 1
                continue
            vid = int(verdict["id"])
            if vid not in base:
                base[vid] = verdict_row(verdict)
            # Shallow copy: one verdict in two groups shares its sources list.
            chosen[slot] = {
                **base[vid],
                "peer_keys": peer_keys,
                "role": r,
                "zone": z,
                "count": 1,
            }

    attach_sources(session, base)
    order = list(groups)
    rows = sorted(
        chosen.values(), key=lambda v: order.index((v["role"], v["zone"]))
    )  # stable: RECALL_ORDER within a group
    peers["verdicts"] = rows
    peers["withheld"] = sum(v["count"] - 1 for v in rows)
    return peers


class Expansion(NamedTuple):
    """What the asked keys link to (D6/D7): ``links`` as the result carries it,
    each followed link's ``via`` by its index in ``links["entries"]``, and the
    linked keys to join as (key, window from, window to, index)."""

    links: Dict[str, Any]
    vias: List[Row]
    joins: List[Tuple[str, Optional[datetime], Optional[datetime], int]]


def follow(keys: Sequence[str], now: datetime) -> Expansion:
    """The asked keys' links, one hop, through ``entity_links.linked``.

    A refused link is reported and not followed. A link with an ``ip:`` key and
    a first statement holds over [first - ttl, (ended or now) + ttl] (D6); a
    declared one, or a name or identity link, has no window. Links that cannot
    be read are reported as such, and the asked keys are read alone.
    """
    from core.integrations.entity_facts import read_limits

    try:
        found = entity_links.linked(keys)
    except Exception as exc:  # noqa: BLE001 - "unread" is reported, never fatal
        logger.warning("recall: entity links not read; asked keys only: %s", exc)
        return Expansion({"condition": "unreadable", "entries": []}, [], [])
    ttl = timedelta(hours=read_limits().ttl_hours) if found else timedelta(0)
    asked = set(keys)
    entries: List[Row] = []
    vias: List[Row] = []
    joins: List[Tuple[str, Optional[datetime], Optional[datetime], int]] = []
    for link in found:
        # entity_links stores naive UTC; aware here, so bounds and output agree.
        first, ended = (
            t.replace(tzinfo=timezone.utc) if t is not None and t.tzinfo is None else t
            for t in (link["first_stated_at"], link["ended_at"])
        )
        address = link["key"].startswith("ip:") or link["linked_key"].startswith("ip:")
        bounds = (
            (first - ttl, (ended or now) + ttl)
            if address and first is not None
            else (None, None)
        )
        entries.append(
            {
                "key": link["key"],
                "linked_key": link["linked_key"],
                "source": link["source"],
                "subject": link["subject"],
                "first_stated_at": iso(first),
                "ended_at": iso(ended),
                "window": (
                    None
                    if bounds[0] is None
                    else {"from": iso(bounds[0]), "to": iso(bounds[1])}
                ),
                "refused": link["refused"],
            }
        )
        vias.append({k: link[k] for k in ("key", "linked_key", "source")})
        if link["refused"] is None and link["linked_key"] not in asked:
            joins.append((link["linked_key"], *bounds, len(vias) - 1))
    # A key some link joins without a window is one entry, with none: it
    # already reaches every row the key's windowed links would.
    unbounded: Dict[str, Tuple[str, None, None, int]] = {}
    for key, start, _, index in joins:
        if start is None:
            unbounded.setdefault(key, (key, None, None, index))
    joins = [j for j in joins if j[0] not in unbounded] + list(unbounded.values())
    return Expansion({"condition": "read", "entries": entries}, vias, joins)


def _empty_peers(condition: str) -> Dict[str, Any]:
    return {"site": condition, "groups": [], "verdicts": [], "withheld": 0}


def _log(
    session: Session,
    result: Mapping[str, Any],
    as_of: datetime,
    caller_kind: str,
    caller_id: str,
    caller_principal_id: Optional[str] = None,
    held: Optional[Mapping[str, int]] = None,
    own_case: Optional[str] = None,
    hold_run_id: Optional[str] = None,
) -> None:
    """Record that the read happened, whoever asked.

    ``held`` is the Parallel Run hold's count (#5466). It goes on the log row
    alone, never in ``result``, which the agent sees; ``own_case`` and
    ``hold_run_id`` tie the row to its Case and run.

    In the same transaction as the read and not best-effort. "Every read is
    logged" is the whole claim this table exists to make, and a read that
    answered without leaving a record is indistinguishable afterwards from a read
    nobody made. A failure here means the table is gone or the database is down,
    in which case the query above would not have answered either.
    """
    dropped = dict(result["dropped"])
    if held is not None:
        dropped["held"] = dict(held)
    # The expansion (#6582), in the existing payload rather than a column.
    links = result["links"]
    dropped["links"] = {
        "condition": links["condition"],
        "followed": sorted(
            {
                e["linked_key"]
                for e in links["entries"]
                if e["refused"] is None and e["linked_key"] not in result["keys"]
            }
        ),
        "refused": sum(1 for e in links["entries"] if e["refused"] is not None),
    }
    peers = result["peers"]
    # Peers sit outside both caps; their withheld count and groups go under their own key.
    dropped["peers"] = {
        "site": peers["site"],
        "withheld": peers["withheld"],
        "groups": [
            {
                **group,
                "rows": sum(
                    1
                    for v in peers["verdicts"]
                    if (v["role"], v["zone"]) == (group["role"], group["zone"])
                ),
            }
            for group in peers["groups"]
        ],
    }
    params: Dict[str, Any] = {
        "caller_kind": caller_kind,
        "caller_id": caller_id,
        "keys": list(result["keys"]),
        "as_of": as_of,
        "row_counts": json.dumps(
            {
                **{kind: len(result[kind]) for kind in KINDS},
                "peers": len(peers["verdicts"]),
            }
        ),
        "dropped": json.dumps(dropped),
        "ranking": json.dumps(result["ranking"]),
    }
    optional = {
        "caller_principal_id": caller_principal_id,
        "own_case": own_case if held is not None else None,
        "hold_run_id": hold_run_id,
    }
    for column in _OPTIONAL_LOG_COLUMNS:
        if optional[column] and _log_column(session, column):
            params[column] = optional[column]
    columns = ", ".join(params)
    values = ", ".join(
        f"CAST(:{name} AS {_LOG_CASTS[name]})" if name in _LOG_CASTS else f":{name}"
        for name in params
    )
    session.execute(
        text(f"INSERT INTO episodic_read_log ({columns}) VALUES ({values})").bindparams(
            bindparam("keys", type_=PGArray(SAText))
        ),
        params,
    )


def recall(
    keys: Iterable[str],
    *,
    as_of: Any = None,
    caller_kind: str = UNKNOWN_CALLER,
    caller_id: str = UNKNOWN_CALLER,
    caller_principal_id: Optional[str] = None,
    own_case: Optional[str] = None,
    session: Optional[Session] = None,
) -> Dict[str, Any]:
    """What is remembered about these entities, and a log row saying it was asked.

    ``own_case`` is the case this read is for: its memory is offered even when it
    is restricted, and no other restricted case's is (#4358).

    Unknown keys are empty lists and zeros rather than an error: an entity nobody
    has investigated and an entity that does not exist are the same answer, and
    there is nothing a caller could do differently about either.

    Passing ``session`` joins the caller's transaction, and ``unit_of_work`` then
    neither commits nor closes it. The log row is written into that transaction,
    so committing it becomes the caller's obligation -- a caller that rolls back
    has un-logged the read it performed. Only the tests pass one today.
    """
    normalised = normalise_keys(list(keys))
    # A marked run forces the close and ignores as_of in the arguments; a look of a
    # hunt forces its group's first start, so it never reads a sibling's verdicts.
    # recall_entity and the opening recall reach that here, the same way they take
    # own_case from the claims. Other runs pass through with the as_of they gave.
    claims = current_claims()
    close = (
        memory_as_of(claims.run_id) if claims is not None and claims.run_id else None
    )
    moment = close if close is not None else _as_of(as_of)
    hold = parallel_hold.for_caller()
    result: Dict[str, Any] = {
        "keys": normalised,
        "as_of": iso(moment),
        "sightings": [],
        "verdicts": [],
        "gaps": [],
        "notes": [],
        "dropped": empty_dropped(),
        "ranking": recall_ranking(),
        "peers": None,
        "links": {"condition": "read", "entries": []},
    }

    held: Optional[Dict[str, int]] = None
    with unit_of_work(session) as db:
        if normalised:
            expansion = follow(normalised, moment)
            result["links"] = expansion.links
            joins = [(key, None, None, None) for key in normalised] + expansion.joins
            params = {
                # The asked keys first, then each linked key with its window.
                "keys": [j[0] for j in joins],
                "win_from": [j[1] for j in joins],
                "win_to": [j[2] for j in joins],
                "via": [j[3] for j in joins],
                "asked": normalised,
                "as_of": moment,
                "per_key_cap": RECALL_PER_KEY_CAP,
                "own_case": own_case,
                # A re-decision's rule only; a look recalls imported verdicts as any hunt.
                "drop_imported": (
                    redecision_close(claims.run_id) is not None
                    if claims is not None and claims.run_id
                    else False
                ),
                "hold_on": hold is not None,
                "hold_from": (hold.start if hold else parallel_hold.NO_WINDOW[0]),
                "hold_to": (hold.end if hold else parallel_hold.NO_WINDOW[1]),
            }
            pages: Dict[str, List[_Selected]] = {}
            for kind in KINDS:
                pages[kind], over, folded = _page(db, kind, params, expansion.vias)
                result["dropped"][kind]["per_key_cap"] = over
                result["dropped"][kind]["collapsed"] = folded

            kept, spent = _apply_overall_cap(pages)
            for kind in KINDS:
                result[kind] = [selected.row for selected in kept[kind]]
                result["dropped"][kind]["overall_cap"] = spent[kind]

            attach_sources(db, {s.id: s.row for s in kept["verdicts"]})
            # Groups are the asked keys'; a linked key's own verdicts are not peers.
            result["peers"] = _peers(db, normalised, params)
            if hold is not None:
                held = {
                    kind: int(db.execute(stmt, params).scalar() or 0)
                    for kind, stmt in _HELD_COUNTS.items()
                }
        else:
            result["peers"] = _empty_peers(_site_row()[0])

        _log(
            db,
            result,
            moment,
            caller_kind,
            caller_id,
            caller_principal_id,
            held,
            own_case,
            hold.run_id if hold else None,
        )

    return result


def _run_case(claims: Any) -> Optional[str]:
    """The case the calling run belongs to now (merges followed), if any."""
    if claims is None or not claims.run_id:
        return None
    from core.cases.case_access import run_case_id

    with unit_of_work() as db:
        return run_case_id(db, claims.run_id)


def recall_entity(args: Args, own_case: Optional[str] = None) -> Dict[str, Any]:
    """The backend tool, taking an args mapping rather than keyword parameters.

    ``tools_router._bounded`` injects ``limit`` into every backend call, so an
    explicit signature would answer ``invalid_args`` to every recall. That bound
    is ignored here on purpose -- the caps are memory's own, and a row budget
    meant for a page of findings is not one for an entity's history.

    ``own_case`` is never read from ``args``: a model could name any case. The
    case shell passes its case; a run's is the case it belongs to now.
    """
    supplied = dict(args or {})
    for ignored in RECALL_IGNORED_ARGS:
        supplied.pop(ignored, None)

    keys = supplied.get("entity_keys")
    if isinstance(keys, str):
        keys = [keys]
    if not keys:
        single = supplied.get("entity_key")
        keys = [single] if single else []
    if not keys:
        raise _refuse("a call needs " + " or ".join(RECALL_KEY_ARGS))
    unknown = [
        key
        for key in keys
        if normalise_key(str(key)).partition(":")[0] not in ENTITY_KEY_TYPES
    ]
    if unknown:
        raise _refuse(
            f"{unknown} are not type:value with a type in {list(ENTITY_KEY_TYPES)}"
        )

    claims = current_claims()
    principal = None if claims is None else (claims.agent_id or claims.person_id)
    return recall(
        keys,
        as_of=supplied.get("as_of"),
        caller_kind=str(supplied.get("caller_kind") or UNKNOWN_CALLER),
        caller_id=str(supplied.get("caller_id") or UNKNOWN_CALLER),
        caller_principal_id=principal,
        own_case=own_case or _run_case(claims),
    )


def expire_read_log(cutoff: datetime, *, session: Optional[Session] = None) -> int:
    """Delete read log rows older than ``cutoff``, returning how many went.

    Called by the daemon's cleanup sweep with ``scheduler.cleanup_retention_days``
    rather than a setting of its own: a second knob would be a second thing
    to get wrong.
    """
    with unit_of_work(session) as db:
        return int(db.execute(_EXPIRE_READ_LOG, {"cutoff": cutoff}).rowcount or 0)
