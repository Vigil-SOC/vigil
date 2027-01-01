"""
Database service layer for Vigil SOC.

Provides high-level database operations for cases, findings, and related entities.
"""

import json
import logging
import re
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

from sqlalchemy import (
    DateTime,
    String,
    Text,
    and_,
)
from sqlalchemy import case as sql_case
from sqlalchemy import (
    cast,
    delete,
    distinct,
    exists,
    func,
    literal,
    literal_column,
    or_,
    select,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.orm import lazyload, noload, selectinload

from core.config import is_demo_mode
from core.exceptions import CaseBusy, CaseClosed, TeamRefused, default_on_error
from core.storage import case_merges, case_read_hook, case_seal_hook, case_trail_hook
from core.storage.call_bodies import clear_finding_bodies
from core.storage.case_insert import insert_case
from core.storage.case_repository import CASE_FINDING_IDS_ONLY, CaseRepository
from core.storage.connection import get_db_manager
from core.storage.intake_return import return_removed_findings
from core.storage.ip_address import normalize_ip
from core.storage.ip_exclusion_repository import (
    backfill_exclusion_filter,
    exclusion_view_filter,
)
from core.storage.models import (
    LIVE_INVESTIGATION_STATUSES,
    Case,
    CaseClosureInfo,
    CaseFindingRemoval,
    CaseRelationship,
    Finding,
    FindingMitrePrediction,
    Investigation,
    case_findings,
)
from core.storage.models.finding import (
    ACTIVITY_FROM,
    ACTIVITY_TO,
    EVENT_END_IS_NUMBER,
    EVENT_END_MS,
    HAS_ACTIVITY,
)
from core.storage.schemas import FindingSchema
from core.storage.shared_ioc_repository import reconcile_case_safely
from core.storage.technique_confidence import rank_by_confidence
from core.time import utcnow

logger = logging.getLogger(__name__)

_UNSET = object()

# Failures that mean the database itself is unreachable, not that a row is bad.
# Retrying a batch row by row against them would only repeat the failure (and
# any pool timeout) once per row.
_CONNECTION_ERRORS = (OperationalError, InterfaceError, PoolTimeoutError)


class FindingLinkResult(NamedTuple):
    """What ``add_finding_to_case`` did.

    ``ok`` is true when the case and the finding both exist, so the finding is
    on the case afterwards. Intake reads that as success. ``attached`` is true
    only when this call inserted the link. A missing case and a missing finding
    are separate: linking an unknown id is not a missing case. ``case_closed``:
    an ``open_only`` link found the case closed and linked nothing.
    """

    ok: bool
    attached: bool = False
    case_missing: bool = False
    finding_missing: bool = False
    case_closed: bool = False

    def __bool__(self) -> bool:
        return self.ok


class FindingUnlinkResult(NamedTuple):
    """What ``remove_finding_from_case`` did.

    ``ok`` is true when the case and the finding both exist, whether or not
    they were linked. ``detached`` is true only when this call deleted the link.
    """

    ok: bool
    detached: bool = False
    case_missing: bool = False
    finding_missing: bool = False

    def __bool__(self) -> bool:
        return self.ok


def _record_removals(session, case_id: str, *, added, removed) -> None:
    """Remember findings a person took off a Case, and forget ones put back (#4682).

    Intake reads these rows so it does not join a removed finding to the same
    Case again. Runs in the caller's session, so the row and the unlink commit
    together.
    """
    if removed:
        session.execute(
            pg_insert(CaseFindingRemoval)
            .values([{"case_id": case_id, "finding_id": f} for f in removed])
            .on_conflict_do_nothing()
        )
    if added:
        session.execute(
            delete(CaseFindingRemoval).where(
                CaseFindingRemoval.case_id == case_id,
                CaseFindingRemoval.finding_id.in_(added),
            )
        )


def _naive(value: datetime) -> datetime:
    """A datetime as naive UTC, the way Finding.timestamp stores it."""
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _is_connection_error(e: Exception) -> bool:
    return isinstance(e, _CONNECTION_ERRORS) or bool(
        getattr(e, "connection_invalidated", False)
    )


def _external_key(row: Dict[str, Any]) -> Optional[tuple]:
    """The (data_source, external_id) identity of a finding row, or None.

    Mirrors the uniq_findings_source_extid index: only a row carrying an
    external id is keyed by it. Rows default their source to "imported"
    at insert, so the key does the same.
    """
    external_id = row.get("external_id")
    if not external_id:
        return None
    return (row.get("data_source", "imported"), external_id)


# Sentinels for a map value that is not a stored score. None is a real
# confidence (unknown), so it cannot mark "warn" or "skip" by itself.
_UNKNOWN = object()
_SKIP = object()


def _parse_confidence(value: Any) -> Any:
    """A float to store, None for unknown, or a sentinel to warn or skip.

    Numeric strings are scores (``"0.4"`` is 0.4). ``is_score`` rejects those,
    so this does not call it. Values outside 0–1 stay as given.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return _UNKNOWN
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return _UNKNOWN
    if isinstance(value, (list, dict)):
        return _SKIP
    return _UNKNOWN


def _mitre_prediction_items(
    mitre_predictions: Any,
    *,
    finding_id: Optional[str] = None,
    data_source: Optional[str] = None,
) -> List[tuple[str, Optional[float]]]:
    """Rows for a technique map. Keys stay text (tactic names included).

    A number or numeric string is that number. None is null. A bool or any
    other string is null and logged. A list or object is skipped and logged.
    The log names the finding's data_source or id, the key, and the value.
    """
    if not isinstance(mitre_predictions, dict):
        return []
    who = data_source or finding_id or "unknown"
    items: List[tuple[str, Optional[float]]] = []
    for key, value in mitre_predictions.items():
        technique_id = str(key)
        parsed = _parse_confidence(value)
        if parsed is _SKIP:
            logger.warning(
                "mitre_predictions %s=%r on %s skipped",
                technique_id,
                value,
                who,
            )
            continue
        if parsed is _UNKNOWN:
            logger.warning(
                "mitre_predictions %s=%r on %s stored as unknown",
                technique_id,
                value,
                who,
            )
            items.append((technique_id, None))
            continue
        items.append((technique_id, parsed))
    return items


def _set_mitre_prediction_rows(finding: Finding, mitre_predictions: Any) -> None:
    finding.mitre_prediction_rows.clear()
    for technique_id, confidence in _mitre_prediction_items(
        mitre_predictions,
        finding_id=finding.finding_id,
        data_source=finding.data_source,
    ):
        finding.mitre_prediction_rows.append(
            FindingMitrePrediction(
                technique_id=technique_id,
                confidence=confidence,
            )
        )


# Keys daemon triage owns inside ``findings.ai_enrichment``; every other key
# belongs to the on-demand AI analysis. Each writer replaces only its own keys
# (``write_ai_enrichment``), so neither wipes the other (#2316).
DAEMON_ENRICHMENT_KEYS = (
    "ai_triage",
    "ai_triage_error",
    "enrichment",
    "enriched_at",
    "triage_confidence",
    "category",
    "recommended_action",
    "triage_reasoning",
    "triage_retry",  # {"attempts", "next_at"}: backoff after a failed triage
    # "storm": a storm member left for its storm case; "shadow: ...": a finding of
    # a Falco or Tetragon copy in shadow, kept and counted, never triaged (#7568).
    "ai_triage_skipped",
    "ai_triage_skipped_at",
)


SHADOW_SKIP = "shadow"  # an ai_triage_skipped reason's prefix: "shadow: <why>"


def keep_first_verdict(current: Any, stamp: Any) -> Any:
    """The first recorded verdict time. A later stamp does not move it."""
    if current is not None or stamp is None:
        return current
    return stamp


def merge_ai_enrichment(
    stored: Optional[Dict[str, Any]], new: Dict[str, Any], *, daemon: bool
) -> Dict[str, Any]:
    """The other writer's keys from ``stored``, plus this writer's from ``new``.

    Not ``{**stored, **new}``: a writer's keys missing from ``new`` are dropped,
    so a failed re-triage clears a stale ``ai_triage``.
    """

    def owned(key: str) -> bool:
        return (key in DAEMON_ENRICHMENT_KEYS) == daemon

    kept = {k: v for k, v in (stored or {}).items() if not owned(k)}
    return {**kept, **{k: v for k, v in new.items() if owned(k)}}


# No read path or ``FindingSchema`` uses ``Finding.cases`` (#1439, #3658). It
# lazy-loads on access, so on a detached finding it would raise; read paths
# that hand back detached findings or dumps pin it empty with ``noload``.
_FINDING_READ_OPTIONS = (
    selectinload(Finding.mitre_prediction_rows),
    noload(Finding.cases),
)


def technique_confidence_filter(min_confidence: float):
    """A prediction row the ATT&CK threshold keeps.

    An unknown (NULL) confidence counts at 0 and is excluded above it: ``NULL >=
    0`` is not true, so the comparison alone would drop it even at 0.
    """
    known = FindingMitrePrediction.confidence >= min_confidence
    if min_confidence > 0:
        return known
    return or_(known, FindingMitrePrediction.confidence.is_(None))


def _technique_occurrence_scope(
    stmt,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    exclusions: str = "include",
):
    """The time window and exclusion view shared by the rollup and its drill-down."""
    if start_time is not None:
        stmt = stmt.where(Finding.timestamp >= start_time)
    if end_time is not None:
        stmt = stmt.where(Finding.timestamp <= end_time)
    exclusion_filter = exclusion_view_filter(exclusions)
    if exclusion_filter is not None:
        stmt = stmt.where(exclusion_filter)
    return stmt


def findings_by_technique_stmt(
    technique_id: str,
    min_confidence: float = 0.0,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    exclusions: str = "include",
):
    """(Finding, confidence) rows predicting ``technique_id``, unordered.

    The caller ranks them with ``rank_by_confidence``: ``confidence DESC`` would
    put unknowns first.
    """
    stmt = (
        select(Finding, FindingMitrePrediction.confidence)
        .join(
            FindingMitrePrediction,
            FindingMitrePrediction.finding_id == Finding.finding_id,
        )
        .where(FindingMitrePrediction.technique_id == technique_id)
        .where(technique_confidence_filter(min_confidence))
        .options(*_FINDING_READ_OPTIONS)
    )
    return _technique_occurrence_scope(stmt, start_time, end_time, exclusions)


def technique_severity_counts_stmt(
    min_confidence: float = 0.0,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    exclusions: str = "include",
):
    """(technique_id, severity, count) over the prediction rows the threshold keeps."""
    stmt = (
        select(FindingMitrePrediction.technique_id, Finding.severity, func.count())
        .join(Finding, Finding.finding_id == FindingMitrePrediction.finding_id)
        .where(technique_confidence_filter(min_confidence))
        .group_by(FindingMitrePrediction.technique_id, Finding.severity)
    )
    return _technique_occurrence_scope(stmt, start_time, end_time, exclusions)


def unscored_technique_occurrences_stmt(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    exclusions: str = "include",
):
    """How many prediction rows have no confidence, in the rollup's scope."""
    stmt = (
        select(func.count())
        .select_from(FindingMitrePrediction)
        .join(Finding, Finding.finding_id == FindingMitrePrediction.finding_id)
        .where(FindingMitrePrediction.confidence.is_(None))
    )
    return _technique_occurrence_scope(stmt, start_time, end_time, exclusions)


# entity_context keys naming a finding's source and destination addresses, as
# the ingesters write them: each a string or a list of strings.
IP_FACET_KEYS = {
    "by_source_ip": ("src_ip", "src_ips", "source_ips"),
    "by_destination_ip": ("dst_ip", "dst_ips", "dest_ips"),
}


# The derived state a findings read filters and groups by. A dismissal wins
# over any case, as in core.findings.alert_outcomes._state.
FINDING_STATES = ("open", "dismissed", "resolved")


def _in_closed_case():
    return exists().where(
        case_findings.c.finding_id == Finding.finding_id,
        case_findings.c.case_id == Case.case_id,
        Case.status == "closed",
    )


def _state_predicate(state: str):
    dismissed = Finding.noise_marked_at.isnot(None)
    if state == "dismissed":
        return dismissed
    if state == "resolved":
        return and_(~dismissed, _in_closed_case())
    if state == "open":
        return and_(~dismissed, ~_in_closed_case())
    raise ValueError(f"Unknown finding state {state!r}")


def _state_bucket():
    """The ``FINDING_STATES`` bucket of each row, as a SQL expression."""
    return sql_case(
        (Finding.noise_marked_at.isnot(None), literal("dismissed")),
        (_in_closed_case(), literal("resolved")),
        else_=literal("open"),
    )


def _finding_filters(
    severity: Optional[str] = None,
    data_source: Optional[str] = None,
    cluster_id: Optional[str] = None,
    min_anomaly_score: Optional[float] = None,
    state: Optional[str] = None,
    search_query: Optional[str] = None,
    exclusions: str = "include",
) -> list:
    """WHERE clauses every findings list, count and summary filters by."""
    filters = []
    if severity:
        filters.append(Finding.severity == severity)
    if data_source:
        filters.append(Finding.data_source == data_source)
    if cluster_id is not None:
        filters.append(Finding.cluster_id == cluster_id)
    if min_anomaly_score is not None:
        filters.append(Finding.anomaly_score >= min_anomaly_score)
    if state:
        filters.append(_state_predicate(state))
    # each whitespace/comma-separated term must match one of the text columns
    for term in re.split(r"[\s,]+", search_query or ""):
        if not term:
            continue
        pattern = f"%{term}%"
        address = normalize_ip(term)
        filters.append(
            or_(
                Finding.finding_id.ilike(pattern),
                Finding.description.ilike(pattern),
                # A whole address shares its trigrams with most other addresses,
                # so the text index narrows little and most of a large table is
                # rechecked. The ip_addresses index finds the address itself.
                # Left bare: wrapped in a function, that index is not used.
                (
                    Finding.ip_addresses.contains([address])
                    if address
                    else cast(Finding.entity_context, Text).ilike(pattern)
                ),
            )
        )
    exclusion_filter = exclusion_view_filter(exclusions)
    if exclusion_filter is not None:
        filters.append(exclusion_filter)
    return filters


def _top_ips(session, criteria: list, keys, limit: int):
    """``({address: findings naming it}, distinct addresses)`` over the matches:
    the ``limit`` busiest, read from ``keys`` of ``entity_context``."""
    matched = select(Finding.finding_id, Finding.entity_context).where(*criteria)
    matched = matched.subquery()
    context = matched.c.entity_context

    def as_array(key):
        value = context[key]
        kind = func.jsonb_typeof(value)
        return sql_case(
            (kind == "array", value),
            (kind == "string", func.jsonb_build_array(value)),
            else_=func.jsonb_build_array(),
        )

    merged = as_array(keys[0])
    for key in keys[1:]:
        merged = merged.op("||", return_type=JSONB)(as_array(key))
    element = func.jsonb_array_elements(merged).table_valued("value").lateral()
    ip = func.btrim(element.c.value.op("#>>", return_type=String)(literal("{}")))
    named = (
        select(matched.c.finding_id, ip.label("ip"))
        .select_from(matched.join(element, true()))
        .where(func.jsonb_typeof(element.c.value) == "string")
        .subquery()
    )
    findings = func.count(distinct(named.c.finding_id))
    rows = session.execute(
        select(named.c.ip, findings, func.count().over())
        .where(named.c.ip != "")
        .group_by(named.c.ip)
        .order_by(findings.desc(), named.c.ip)
        .limit(limit)
    ).all()
    return {row[0]: int(row[1]) for row in rows}, int(rows[0][2]) if rows else 0


def _trail_ingested(session, inserted: Dict[str, int]) -> None:
    """One collapsed trail entry per source for the rows just inserted.

    The last thing in the transaction: ``collapse`` holds the trail lock to
    commit. A trail failure is logged, never the ingest's; the entry is then
    held to be recorded late, if that works.
    """
    from core.audit import trail

    if not inserted:
        return
    try:
        # In a savepoint: a failed check must not abort the ingest's transaction.
        with session.begin_nested():
            if not trail.in_use(session):
                return
    except Exception:  # noqa: BLE001 - the findings stand without the trail
        logger.exception("audit trail check failed; findings ingested unrecorded")
        return
    for source, count in inserted.items():
        payload = {
            trail.ACTION: "findings.ingested",
            trail.ACTOR: trail.SYSTEM,
            "data_source": source,
            "count": count,
        }
        try:
            with session.begin_nested():
                trail.collapse(
                    session,
                    json.dumps(["findings_ingested", source]),
                    payload,
                    amount=count,
                )
        except Exception:  # noqa: BLE001
            logger.exception("audit trail did not record findings from %s", source)
            try:
                with session.begin_nested():
                    trail.hold(session, payload, datetime.now(timezone.utc))
            except Exception:  # noqa: BLE001
                logger.exception("audit entry for findings from %s not held", source)


# How long a write waits for a case another write holds. Set on the row lock
# alone: the trail's advisory lock, taken later in the same transaction, waits
# as it always has.
CASE_LOCK_WAIT = "5s"
_LOCK_NOT_AVAILABLE = "55P03"


# The trail action of a reopen (``case_trail.REOPEN``); storage may not import it.
REOPEN_ACTION = "case.reopen"


# What a write to a case is, for the seal on a closed one (#6967). Told by the
# caller; the gate decides. ``EDIT`` (anything that changes what the case says)
# is refused to the console and to Vigil's agents. ``COMMENT`` and ``DECISION``
# (Agree, or closing again) are a person's in the console, refused to agents.
# ``OPEN`` is never refused: readers, watchers, a reopen, Vigil's notes about
# ending the work, the close's own writes, an action's result, a readback.
EDIT = "edit"
COMMENT = "comment"
DECISION = "decision"
OPEN = "open"


def case_for_write(session, case_id: str, *, wait: bool = False, write: str = EDIT):
    """The one place a case is taken for writing (#6963).

    The row, locked to the end of ``session``'s transaction, when this caller
    may read it; else None. In demo mode the in-memory case dict instead, which
    has no row: a caller that needs one treats anything but a ``Case`` as missing.

    Another write holding the case for more than ``CASE_LOCK_WAIT`` raises
    ``CaseBusy`` and the transaction is spent. ``wait`` drops that limit, for a
    write of Vigil's own that nothing would retry.

    Take the case before the first trail append, and several cases in case-id
    order. Hold no outside call while it is held.

    Loaded without its findings, and locked before any ``case_findings``
    insert: that insert share-locks this row for the foreign key, and the
    later ``updated_at`` write needs it exclusively, so two links of one case
    deadlock if each holds the share and then asks for the exclusive.

    A case closed when this transaction first took it is sealed (#6967):
    ``write`` the seal refuses raises ``CaseClosed`` (a 409, never retried).
    An outside caller's write lands instead, its mark noted for the trail
    entry and the answer (``landed_after_close``).
    """
    # Once per session, before any lock: a nested take must not open a
    # second connection while it holds the row.
    if "case_demo" not in session.info:
        session.info["case_demo"] = is_demo_mode()
    if session.info["case_demo"]:
        from core.platform.demo_data_service import get_demo_data_service

        case = get_demo_data_service().get_case(case_id)
        if case is not None:
            _seal(session, case_id, case.get("status"), write, lambda: case)
        return case
    if not wait:
        # Left to right: the setting as it stood, then this lock's bound.
        prior = session.execute(
            text(
                "SELECT current_setting('lock_timeout'), "
                "set_config('lock_timeout', :wait, true)"
            ),
            {"wait": CASE_LOCK_WAIT},
        ).scalar_one()
    try:
        case = session.scalars(
            select(Case)
            .where(Case.case_id == case_id)
            .options(noload(Case.findings))
            .with_for_update()
        ).first()
    except OperationalError as exc:
        if getattr(exc.orig, "pgcode", None) == _LOCK_NOT_AVAILABLE:
            logger.warning(
                "Case %s busy past %s; nothing written", case_id, CASE_LOCK_WAIT
            )
            raise CaseBusy(case_id) from exc
        raise
    if not wait:
        session.execute(
            text("SELECT set_config('lock_timeout', :prior, true)"), {"prior": prior}
        )
    if not case or not case_read_hook.may_read(case):
        return None
    _seal(
        session,
        case_id,
        case.status,
        write,
        lambda: case_seal_hook.standing_close(session, case_id),
    )
    return case


def _seal(session, case_id: str, status, write: str, standing) -> None:
    """Refuse ``write`` on a sealed case, or note an outside caller's mark.

    Judged on the status this transaction first saw, so a close made in it
    (a status edit, then the close's own record) is not sealed against itself.
    ``standing`` gives the close that stands: ``closed_by``, ``closed_by_kind``
    and ``closed_at`` (a case dict in demo mode, which keeps no closure row).
    """
    first = status
    if session is not None:
        seen = session.info.setdefault("case_status_seen", {})
        txn = session.get_transaction()
        if case_id not in seen or seen[case_id][0] is not txn:
            seen[case_id] = (txn, status)
        first = seen[case_id][1]
    # Closed when first taken and still: a reopen earlier in it unseals it.
    if first != "closed" or status != "closed" or write == OPEN:
        return
    caller = case_seal_hook.seal_caller()
    # API tokens and outside /mcp clients until the next major version (D14).
    if caller == "outside":
        if write != DECISION and session is not None:
            mark = after_close_mark(_parsed(standing().get("closed_at")))
            session.info.setdefault(LANDED_AFTER_CLOSE, {})[case_id] = mark
            # Merged away: the answer names where it went (#7104).
            if home := readable_home(session, merged_home(session, case_id)):
                session.info.setdefault(LANDED_MERGED_INTO, {})[case_id] = home
        return
    if caller == "person" and write == DECISION:
        return
    home = merged_home(session, case_id)
    # A person's comment on a merged-away case is refused, not marked.
    if caller == "person" and write == COMMENT and not home:
        return
    # Refused either way; the answer names the case only to a reader of it.
    raise closed_refusal(case_id, standing(), readable_home(session, home))


def closed_refusal(
    case_id: str, close: Dict[str, Any], merged_into: Optional[str] = None
) -> CaseClosed:
    """The seal's refusal, naming ``close`` (the close that stands) and, for a
    merged-away case, the case it went into."""
    return CaseClosed(
        case_id,
        closed_by=close.get("closed_by") or None,
        closed_by_kind=close.get("closed_by_kind"),
        closer_kind=close.get("closer_kind"),
        closed_at=after_close_mark(_parsed(close.get("closed_at"))),
        merged_into=merged_into,
    )


def merged_home(session, case_id: str) -> Optional[str]:
    """The case a merged-away case's work now lives in: its last merge,
    followed on (``case_merges.homes``). None if never merged, if reopened
    since its last merge (an ordinary case again), or in demo mode."""
    if session is None or session.info.get("case_demo"):
        return None
    merged = session.scalar(
        select(func.max(CaseRelationship.created_at)).where(
            CaseRelationship.case_id == case_id,
            CaseRelationship.relationship_type == case_merges.MERGED_INTO,
        )
    )
    if merged is None:
        return None
    reopened = session.execute(
        text(
            "SELECT max(occurred_at) FROM public.audit_trail"
            " WHERE payload->>'action' = :reopen AND payload->>'case_id' = :case_id"
        ),
        {"reopen": REOPEN_ACTION, "case_id": case_id},
    ).scalar()
    if reopened is not None and case_merges.naive(reopened) > case_merges.naive(merged):
        return None
    return case_merges.homes(case_merges.edges(session)).get(case_id)


def readable_home(session, home: Optional[str]) -> Optional[str]:
    """``home`` if the caller may read that case, else None: a refusal never
    names a case its reader cannot open (Vigil's own work reads them all)."""
    if not home or session is None:
        return home
    case = session.get(Case, home)
    return home if case is not None and case_read_hook.may_read(case) else None


def seal_demo_case(case: Dict[str, Any], write: str = EDIT) -> None:
    """The seal on an in-memory demo case a write reaches without the gate."""
    _seal(None, case.get("case_id") or "", case.get("status"), write, lambda: case)


def _parsed(at: Any) -> Optional[datetime]:
    if isinstance(at, datetime) or not at:
        return at or None
    try:
        return datetime.fromisoformat(str(at).replace("Z", "+00:00"))
    except ValueError:
        return None


# session.info: case id -> the After-close mark of an outside caller's write
# that landed on a closed case, for its trail entry and its answer.
LANDED_AFTER_CLOSE = "landed_after_close"


def landed_after_close(session, case_id: str) -> Optional[str]:
    """The mark an outside caller's write to ``case_id`` landed with, if any."""
    return (session.info.get(LANDED_AFTER_CLOSE) or {}).get(case_id)


# session.info: case id -> the case a merged-away case went into, for an
# outside caller's write that landed on it (#7104).
LANDED_MERGED_INTO = "landed_merged_into"


def landed_merged_into(session, case_id: str) -> Optional[str]:
    """Where a merged-away case went, when an outside caller's write landed on it."""
    return (session.info.get(LANDED_MERGED_INTO) or {}).get(case_id)


def case_held(session, case: Case) -> Case:
    """``case`` as a helper takes it whose caller took it through
    ``case_for_write``: the row's lock is this transaction's already, so this
    answers at once, and the read check stays the caller's (a helper that
    narrows the readers must not lose the case it is writing)."""
    session.execute(
        select(Case.case_id).where(Case.case_id == case.case_id).with_for_update()
    )
    return case


def closed_since(session, case) -> Optional[datetime]:
    """When the close that stands on ``case`` was made, while the case is
    closed; else None. Anything added now carries it as its After-close mark
    (#6965), fixed when written: a reopen leaves the mark as it was."""
    if not isinstance(case, Case) or case.status != "closed":
        return None
    closure = session.get(CaseClosureInfo, case.case_id)
    return closure.closed_at if closure is not None else None


# Activities that record the close itself, written just after it commits (a
# run's close, the MCP close tool): never marked as added after it.
CLOSE_ACTIVITIES = frozenset({"agent_run_closed", "case_closed"})


def after_close_mark(at: Optional[datetime]) -> Optional[str]:
    """The mark as stored on an entry: the close's time, ISO, UTC."""
    return at.isoformat() + ("" if at.tzinfo else "Z") if at else None


def in_database(session):
    """``session``, its gate taking the database row even in demo mode: for
    Vigil's own writers to cases that live in Postgres whatever the toggle
    (#2236), which would otherwise find the demo case, or none."""
    session.info["case_demo"] = False
    return session


# Lists kept in an order of their own rather than the order written: a timeline
# runs by when things happened.
_LIST_ORDER = {"timeline": "timestamp"}


def write_case(session, case: Case, updates: Dict[str, Any]) -> None:
    """Assign ``updates`` to a case taken through ``case_for_write``, with one
    trail entry for the write. Unknown names are ignored."""
    before, after = {}, {}
    for key, value in updates.items():
        if hasattr(case, key):
            before[key], after[key] = getattr(case, key), value
            setattr(case, key, value)
    case.updated_at = utcnow()
    session.flush()
    if writer := case_trail_hook.writer(session):
        writer.append_update(session, case.case_id, before, after)


def append_to_case(
    session,
    case_id: str,
    entries: Dict[str, Any],
    *,
    wait: bool = False,
    once: bool = False,
    write: str = EDIT,
    **updates,
) -> Optional[Case]:
    """Add one entry to each named list column, read and written under the
    case's lock, so an addition made at the same moment is not written away.

    ``updates`` are other columns set in the same write (a title with its
    title-edit entry). One trail entry; an activity or step appended alone
    keeps its own index on it. The case, or None when there is none to write.

    ``once`` skips an entry whose ``activity_type`` and ``details.run_id`` an
    entry already there shares, so a repeated delivery writes nothing twice.
    An activity added to a case closed before this transaction carries
    ``after_close``: the standing close's ``closed_at`` (#6966). ``write`` is
    what the write is, for the seal on a closed case (``case_for_write``).
    """
    case = case_for_write(session, case_id, wait=wait, write=write)
    if not isinstance(case, Case):
        return None
    if once:
        entries = {
            column: entry
            for column, entry in entries.items()
            if not any(_same_run_entry(e, entry) for e in getattr(case, column) or [])
        }
        if not entries and not updates:
            return case
    # An activity added to a closed case says so; not one written with a
    # status change (the close itself, or the reopen), nor a close's own
    # entries written just after it.
    activity = entries.get("activities")
    if (
        "status" not in updates
        and isinstance(activity, dict)
        and activity.get("activity_type") not in CLOSE_ACTIVITIES
        and (closed_at := _closed_before(session, case))
    ):
        entries = {**entries, "activities": {**activity, "after_close": closed_at}}
    for column, entry in entries.items():
        # A new list, so the old one stays as the trail's "before".
        items = [*(getattr(case, column) or []), entry]
        if key := _LIST_ORDER.get(column):
            items.sort(key=lambda e: e.get(key) or "")
        updates[column] = items
    write_case(session, case, updates)
    return case


def _same_run_entry(have: Any, entry: Any) -> bool:
    if not isinstance(have, dict) or not isinstance(entry, dict):
        return False
    run_id = (entry.get("details") or {}).get("run_id")
    return (
        run_id is not None
        and have.get("activity_type") == entry.get("activity_type")
        and (have.get("details") or {}).get("run_id") == run_id
    )


def _closed_before(session, case: Case) -> Optional[str]:
    """The standing close's ``closed_at``, when the case was closed before this
    transaction began: a close's own entries, written with it, are not late."""
    if case.status != "closed":
        return None
    closed_at = session.scalars(
        select(CaseClosureInfo.closed_at).where(
            CaseClosureInfo.case_id == case.case_id,
            CaseClosureInfo.closed_at
            < func.timezone("UTC", func.transaction_timestamp()),
        )
    ).first()
    return closed_at.isoformat() + "Z" if closed_at else None


class DatabaseService:
    """Service layer for database operations."""

    def __init__(self):
        """Initialize the database service."""
        self.db_manager = get_db_manager()

    # ========== Finding Operations ==========

    @default_on_error(None)
    def create_finding(
        self,
        finding_id: str,
        mitre_predictions: dict,
        anomaly_score: Optional[float],
        timestamp: Optional[datetime],
        data_source: str,
        **kwargs,
    ) -> Optional[Finding]:
        """
        Create a new finding.

        Args:
            finding_id: Unique finding ID
            mitre_predictions: MITRE ATT&CK predictions
            anomaly_score: Anomaly score (0-1), or None when the source omitted it
            timestamp: Finding timestamp, or None when the source omitted it
            data_source: Data source type
            **kwargs: Additional fields (title, entity_context, evidence_links, cluster_id, severity)

        Returns:
            Created Finding object or None if failed
        """
        with self.db_manager.session_scope() as session:
            finding = Finding(
                finding_id=finding_id,
                anomaly_score=anomaly_score,
                timestamp=timestamp,
                data_source=data_source,
                external_id=kwargs.get("external_id"),
                title=kwargs.get("title"),
                description=kwargs.get("description"),
                entity_context=kwargs.get("entity_context"),
                evidence_links=kwargs.get("evidence_links"),
                cluster_id=kwargs.get("cluster_id"),
                severity=kwargs.get("severity"),
            )
            _set_mitre_prediction_rows(finding, mitre_predictions)
            session.add(finding)
            session.flush()
            session.refresh(finding)
            _ = finding.mitre_prediction_rows
            _trail_ingested(session, {data_source: 1})
            logger.info(f"Created finding: {finding_id}")
            return finding

    def bulk_create_findings(self, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Dedup + insert many findings in one transaction; per-row create_finding
        doesn't scale to hundred-thousand-row parquet files.

        If the batch transaction fails, it is rolled back and the batch is
        retried one row per transaction, so one bad row (an over-length
        column, a constraint violation) costs only itself and not every
        valid row beside it.
        """
        if not rows:
            return {"imported": 0, "skipped": 0}

        by_id = {r["finding_id"]: r for r in rows}
        # A re-uploaded file repeats (data_source, external_id) pairs under
        # new finding_ids; the pair is unique in the table, so a repeat can
        # never be inserted and is a skip, not an error (#1935).
        deduped: List[Dict[str, Any]] = []
        seen_external: set = set()
        for r in by_id.values():
            key = _external_key(r)
            if key is not None:
                if key in seen_external:
                    continue
                seen_external.add(key)
            deduped.append(r)
        # Rows repeating either key inside the batch are skipped either way.
        in_batch_dupes = len(rows) - len(deduped)
        try:
            imported = self._insert_new_findings(deduped)
            return {"imported": imported, "skipped": len(rows) - imported}
        except Exception as e:
            if _is_connection_error(e):
                logger.error(f"Error bulk-creating findings: {e}")
                return {
                    "imported": 0,
                    "skipped": 0,
                    "errors": len(rows),
                    "first_error": "Database unavailable",
                }
            logger.warning(
                "Bulk insert of %d findings failed (%s); retrying row by row",
                len(deduped),
                e,
            )

        imported = skipped = errors = 0
        first_error = None
        for r in deduped:
            finding_id = r["finding_id"]
            try:
                if self._insert_new_findings([r]):
                    imported += 1
                else:
                    skipped += 1
            except Exception as e:
                logger.error(f"Error creating finding {finding_id!r}: {e}")
                first_error = first_error or (
                    f"Finding {finding_id} could not be saved"
                )
                if _is_connection_error(e):
                    # Count this row and every row not yet tried.
                    errors += len(deduped) - imported - skipped - errors
                    break
                errors += 1
        result = {
            "imported": imported,
            "skipped": skipped + in_batch_dupes,
            "errors": errors,
        }
        if first_error:
            result["first_error"] = first_error
        return result

    def _insert_new_findings(self, rows: List[Dict[str, Any]]) -> int:
        """Insert the rows that are not stored yet, in one transaction.

        "Stored" is checked on both identities: finding_id, and the
        (data_source, external_id) pair the uniq_findings_source_extid
        index makes unique. A re-upload carries new finding_ids for
        alerts whose external ids are already stored; those rows are
        skips, and without this check they would fail the whole insert
        on the index at flush (#1935). Returns how many were inserted;
        raises on failure, and the session scope rolls the whole
        transaction back."""
        ids = [r["finding_id"] for r in rows]
        with self.db_manager.session_scope() as session:
            existing = {
                row_id
                for (row_id,) in session.execute(
                    select(Finding.finding_id).where(Finding.finding_id.in_(ids))
                )
            }
            new_rows = [r for r in rows if r["finding_id"] not in existing]
            keys = {_external_key(r) for r in new_rows} - {None}
            if keys:
                stored_keys = {
                    (data_source, external_id)
                    for (data_source, external_id) in session.execute(
                        select(Finding.data_source, Finding.external_id).where(
                            or_(
                                *(
                                    and_(
                                        Finding.data_source == data_source,
                                        Finding.external_id == external_id,
                                    )
                                    for data_source, external_id in keys
                                )
                            )
                        )
                    )
                }
                kept = []
                seen_keys: set = set()
                for r in new_rows:
                    key = _external_key(r)
                    if key is not None:
                        if key in stored_keys or key in seen_keys:
                            continue
                        seen_keys.add(key)
                    kept.append(r)
                new_rows = kept
            for r in new_rows:
                finding = Finding(
                    finding_id=r["finding_id"],
                    anomaly_score=r.get("anomaly_score"),
                    timestamp=r.get("timestamp"),
                    data_source=r.get("data_source", "imported"),
                    external_id=r.get("external_id"),
                    title=r.get("title"),
                    description=r.get("description"),
                    entity_context=r.get("entity_context"),
                    evidence_links=r.get("evidence_links"),
                    cluster_id=r.get("cluster_id"),
                    severity=r.get("severity"),
                )
                _set_mitre_prediction_rows(finding, r.get("mitre_predictions") or {})
                session.add(finding)
            session.flush()
            inserted: Dict[str, int] = {}
            for r in new_rows:
                source = r.get("data_source", "imported")
                inserted[source] = inserted.get(source, 0) + 1
            _trail_ingested(session, inserted)
            return len(new_rows)

    def get_finding(self, finding_id: str) -> Optional[Finding]:
        """
        Get a finding by ID.

        Args:
            finding_id: Finding ID

        Returns:
            Finding object or None if not found
        """
        with self.db_manager.session_scope() as session:
            finding = session.get(Finding, finding_id, options=_FINDING_READ_OPTIONS)
            if finding:
                # Detach from session to avoid lazy loading issues
                session.expunge(finding)
            return finding

    def get_finding_by_external_id(
        self, data_source: str, external_id: str
    ) -> Optional[Finding]:
        """
        Get a finding by its (data_source, external_id) pair — the second
        identity the uniq_findings_source_extid index makes unique, and
        the one a re-uploaded alert keeps when its finding_id changes.

        Returns:
            Finding object or None if not found
        """
        with self.db_manager.session_scope() as session:
            finding = (
                session.execute(
                    select(Finding)
                    .where(
                        and_(
                            Finding.data_source == data_source,
                            Finding.external_id == external_id,
                        )
                    )
                    .options(*_FINDING_READ_OPTIONS)
                )
                .scalars()
                .first()
            )
            if finding:
                session.expunge(finding)
            return finding

    def get_findings(
        self,
        severity: Optional[str] = None,
        data_source: Optional[str] = None,
        cluster_id: Optional[str] = None,
        min_anomaly_score: Optional[float] = None,
        state: Optional[str] = None,
        search_query: Optional[str] = None,
        limit: int = 1000,
        offset: int = 0,
        sort_by: str = "timestamp",
        sort_order: str = "desc",
        timestamp_start: Optional[datetime] = None,
        timestamp_end: Optional[datetime] = None,
        exclusions: str = "include",
        dated_only: bool = False,
        spanning: bool = False,
        late_until: Optional[datetime] = None,
    ) -> List[Finding]:
        """
        Get findings with optional filters, search, and pagination.

        Args:
            severity: Filter by severity
            data_source: Filter by data source
            cluster_id: Filter by cluster ID
            min_anomaly_score: Minimum anomaly score
            state: ``open``, ``dismissed`` or ``resolved`` (FINDING_STATES); None is all
            search_query: Terms (split on whitespace/commas) that must all match
                finding_id, description or entity_context. A term that is one
                whole IP address matches ip_addresses exactly instead of
                entity_context as text
            limit: Maximum number of results
            offset: Offset for pagination
            sort_by: Column to sort by (timestamp, anomaly_score, severity, created_at)
            sort_order: Sort direction (asc, desc)
            exclusions: ``include`` (default), ``hide`` or ``only`` findings
                naming an analyst-excluded IP (core.findings.exclusions)
            dated_only: leave out findings whose source gave no timestamp
            spanning: also findings timestamped before ``timestamp_start`` whose
                stored end (entity_context.event_end_time) is at or after it
            late_until: instead, only findings timestamped after ``timestamp_end``
                and at or before this whose stored activity window
                (entity_context.first_activity_at / last_activity_at) overlaps
                [timestamp_start, timestamp_end]: an alert created after the
                activity it reports

        Returns:
            List of Finding objects
        """
        with self.db_manager.session_scope() as session:
            query = select(Finding).options(*_FINDING_READ_OPTIONS)

            filters = _finding_filters(
                severity=severity,
                data_source=data_source,
                cluster_id=cluster_id,
                min_anomaly_score=min_anomaly_score,
                state=state,
                search_query=search_query,
                exclusions=exclusions,
            )
            in_window = []
            if timestamp_start is not None:
                in_window.append(Finding.timestamp >= timestamp_start)
            if timestamp_end is not None:
                in_window.append(Finding.timestamp <= timestamp_end)
            if (
                late_until is not None
                and timestamp_start is not None
                and timestamp_end is not None
            ):
                # Overlap is filtered before LIMIT, so unrelated late rows never crowd it.
                frm, to = literal_column(ACTIVITY_FROM), literal_column(ACTIVITY_TO)
                lo, hi = _naive(timestamp_start), _naive(timestamp_end)
                filters.extend(
                    [
                        Finding.timestamp > timestamp_end,
                        Finding.timestamp <= late_until,
                        text(HAS_ACTIVITY),
                        frm <= hi,
                        to >= lo,
                        frm <= to,
                    ]
                )
            elif spanning and timestamp_start is not None:
                # Or began before the window and stores an end at or after its start.
                start = timestamp_start
                if start.tzinfo is None:
                    start = start.replace(tzinfo=timezone.utc)
                filters.append(
                    or_(
                        and_(*in_window),
                        and_(
                            Finding.timestamp < timestamp_start,
                            text(EVENT_END_IS_NUMBER),
                            literal_column(EVENT_END_MS)
                            >= int(start.timestamp() * 1000),
                        ),
                    )
                )
            else:
                filters.extend(in_window)
            if dated_only:
                filters.append(Finding.timestamp.isnot(None))

            if filters:
                query = query.where(and_(*filters))

            sort_column_map = {
                "timestamp": Finding.timestamp,
                "created_at": Finding.created_at,
                "anomaly_score": Finding.anomaly_score,
                "severity": Finding.severity,
                "data_source": Finding.data_source,
            }
            sort_col = sort_column_map.get(sort_by, Finding.timestamp)
            # An empty value is neither high nor low: nulls last in both
            # directions. A page of equals needs a stable order, so newest
            # event time (unless that is already the sort) then finding_id.
            primary = (
                sort_col.asc().nullslast()
                if sort_order == "asc"
                else sort_col.desc().nullslast()
            )
            order = [primary]
            if sort_by != "timestamp":
                order.append(Finding.timestamp.desc().nullslast())
            order.append(Finding.finding_id.asc())
            query = query.order_by(*order)

            query = query.limit(limit).offset(offset)

            findings = session.execute(query).scalars().all()

            for finding in findings:
                session.expunge(finding)

            return findings

    @default_on_error(list)
    def get_findings_missing_enrichment(self, **kwargs) -> List[Dict[str, Any]]:
        """Findings still due triage; see ``findings_missing_enrichment``. A
        failed read comes back as an empty list."""
        return self.findings_missing_enrichment(**kwargs)

    def findings_missing_enrichment(
        self,
        limit: int = 100,
        max_age_hours: Optional[int] = None,
        exclusions: str = "include",
        finding_ids: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Findings the daemon never triaged — ai_enrichment NULL, or holding
        only an on-demand analysis (none of ai_triage, ai_triage_error,
        enriched_at — #2316) — or whose triage failed without a later success
        (ai_triage_error recorded, no ai_triage — #965) once its
        ``triage_retry.next_at`` backoff has passed (#5687), oldest-stored first.
        Returns dicts (FindingSchema.dump inside the session) so callers get
        detached-safe data. ``max_age_hours`` bounds the working set by
        ``created_at`` (when Vigil stored the row), not the event ``timestamp``,
        so replayed or undated findings still get triaged (#2320) while
        un-enrichable ones aren't retried forever. ``exclusions`` is an
        :data:`EXCLUSION_VIEWS` value; ``hide`` still returns known-answer
        probes (#923), which are triaged whatever addresses they name.
        ``finding_ids`` narrows the result to those rows. Raises on a failed
        read, for a caller that must tell it from "none due"."""
        with self.db_manager.session_scope() as session:
            query = (
                select(Finding)
                .options(*_FINDING_READ_OPTIONS)
                .where(
                    or_(
                        Finding.ai_enrichment.is_(None),
                        ~Finding.ai_enrichment.has_any(
                            pg_array(
                                [
                                    "ai_triage",
                                    "ai_triage_error",
                                    "enriched_at",
                                    "ai_triage_skipped",
                                ]
                            )
                        ),
                        and_(
                            Finding.ai_enrichment.has_key("ai_triage_error"),
                            ~Finding.ai_enrichment.has_key("ai_triage"),
                            # Backing-off rows must not take batch slots (#5687).
                            or_(
                                Finding.ai_enrichment[
                                    ("triage_retry", "next_at")
                                ].astext.is_(None),
                                cast(
                                    Finding.ai_enrichment[
                                        ("triage_retry", "next_at")
                                    ].astext,
                                    DateTime,
                                )
                                <= utcnow(),
                            ),
                        ),
                    )
                )
            )
            if finding_ids is not None:
                query = query.where(Finding.finding_id.in_(finding_ids))
            if max_age_hours:
                cutoff = utcnow() - timedelta(hours=max_age_hours)
                query = query.where(Finding.created_at >= cutoff)
            exclusion_filter = backfill_exclusion_filter(exclusions)
            if exclusion_filter is not None:
                # services.daemon.probes.PROBE_DATA_SOURCE; storage can't import it.
                query = query.where(
                    or_(Finding.data_source == "probe", exclusion_filter)
                )
            query = query.order_by(Finding.created_at.asc()).limit(limit)
            return FindingSchema.dump_many(session.execute(query).scalars().all())

    def count_findings(
        self,
        severity: Optional[str] = None,
        data_source: Optional[str] = None,
        cluster_id: Optional[str] = None,
        min_anomaly_score: Optional[float] = None,
        state: Optional[str] = None,
        search_query: Optional[str] = None,
        exclusions: str = "include",
    ) -> int:
        """
        Count findings matching the given filters without loading rows.
        """
        with self.db_manager.session_scope() as session:
            query = select(func.count()).select_from(Finding)
            filters = _finding_filters(
                severity=severity,
                data_source=data_source,
                cluster_id=cluster_id,
                min_anomaly_score=min_anomaly_score,
                state=state,
                search_query=search_query,
                exclusions=exclusions,
            )
            if filters:
                query = query.where(and_(*filters))

            return session.execute(query).scalar() or 0

    @default_on_error(None)
    def summarize_findings(
        self,
        severity: Optional[str] = None,
        data_source: Optional[str] = None,
        cluster_id: Optional[str] = None,
        min_anomaly_score: Optional[float] = None,
        state: Optional[str] = None,
        search_query: Optional[str] = None,
        exclusions: str = "include",
        top_ips: int = 0,
    ) -> Optional[Dict[str, Any]]:
        """``{total, by_severity, by_data_source, by_state}`` over every match.

        Counted and grouped in SQL under the same filters as ``count_findings``,
        so ``total`` agrees with the list total however many rows there are
        (#1438). A null or empty value is bucketed as ``"unknown"``. ``top_ips``
        adds ``by_source_ip``/``by_destination_ip``: the busiest addresses, each
        counted once per finding naming it (#2312). ``None`` means it failed.
        """
        criteria = _finding_filters(
            severity=severity,
            data_source=data_source,
            cluster_id=cluster_id,
            min_anomaly_score=min_anomaly_score,
            state=state,
            search_query=search_query,
            exclusions=exclusions,
        )
        with self.db_manager.session_scope() as session:
            # One statement keeps the total and all three facets on the same
            # snapshot even when new findings arrive during the read.
            rows = (
                select(
                    Finding.severity,
                    Finding.data_source,
                    _state_bucket().label("state"),
                )
                .where(*criteria)
                .subquery()
            )
            facets = ("by_severity", "by_data_source", "by_state")
            stmt = select(*rows.c, func.count()).group_by(*rows.c)
            summary: Dict[str, Any] = {"total": 0, **{name: {} for name in facets}}
            for *values, count in session.execute(stmt):
                summary["total"] += count
                for name, value in zip(facets, values):
                    key = value or "unknown"
                    counts = summary[name]
                    counts[key] = counts.get(key, 0) + count
            for name in facets:
                summary[name] = dict(
                    sorted(summary[name].items(), key=lambda kv: -kv[1])
                )
            if top_ips:
                for facet, keys in IP_FACET_KEYS.items():
                    if not summary["total"]:
                        summary[facet] = {}
                        continue
                    top, distinct = _top_ips(session, criteria, keys, top_ips)
                    summary[facet] = top
                    if distinct > len(top):
                        summary[f"{facet}_omitted"] = distinct - len(top)
            return summary

    @default_on_error(False)
    def update_finding(self, finding_id: str, **updates) -> bool:
        """
        Update a finding.

        Args:
            finding_id: Finding ID
            **updates: Fields to update

        Returns:
            True if successful, False otherwise
        """
        with self.db_manager.session_scope() as session:
            finding = session.get(
                Finding,
                finding_id,
                options=(selectinload(Finding.mitre_prediction_rows),),
            )
            if not finding:
                logger.warning(f"Finding not found: {finding_id}")
                return False

            mitre_predictions = updates.pop("mitre_predictions", _UNSET)

            # Unknown keys are skipped rather than rejected: the S3 sync path
            # passes whole external finding dicts. Say which, or a typo'd column
            # name is a silent no-op that still reports success.
            dropped = [k for k in updates if not hasattr(finding, k)]
            if dropped:
                logger.warning(
                    "update_finding(%s): ignoring unknown field(s) %s",
                    finding_id,
                    ", ".join(sorted(dropped)),
                )
            for key, value in updates.items():
                if hasattr(finding, key):
                    setattr(finding, key, value)

            if mitre_predictions is not _UNSET:
                _set_mitre_prediction_rows(finding, mitre_predictions)

            finding.updated_at = utcnow()
            session.flush()
            logger.info(f"Updated finding: {finding_id}")
            return True

    @default_on_error(False)
    def write_ai_enrichment(
        self,
        finding_id: str,
        ai_enrichment: Dict[str, Any],
        *,
        daemon: bool,
        **updates,
    ) -> bool:
        """Replace one writer's keys in ``ai_enrichment`` and keep the other's.

        ``daemon`` picks the writer: triage owns ``DAEMON_ENRICHMENT_KEYS``, the
        AI analysis owns the rest. Merges against the row locked ``FOR UPDATE``,
        not the caller's (possibly stale) copy, so a concurrent triage and
        Generate don't lose each other's write. ``updates`` are plain column
        sets applied in the same transaction (the daemon's severity).
        ``first_verdict_at`` is set only while that column is null.
        """
        with self.db_manager.session_scope() as session:
            finding = session.execute(
                select(Finding)
                .options(lazyload(Finding.mitre_prediction_rows))
                .where(Finding.finding_id == finding_id)
                .with_for_update()
            ).scalar_one_or_none()
            if not finding:
                logger.warning("Finding not found: %s", finding_id)
                return False
            finding.ai_enrichment = merge_ai_enrichment(
                finding.ai_enrichment, ai_enrichment, daemon=daemon
            )
            if "first_verdict_at" in updates:
                finding.first_verdict_at = keep_first_verdict(
                    finding.first_verdict_at, updates.pop("first_verdict_at")
                )
            for key, value in updates.items():
                setattr(finding, key, value)
            finding.updated_at = utcnow()
            return True

    @default_on_error(False)
    def delete_finding(self, finding_id: str) -> bool:
        """
        Delete a finding.

        Args:
            finding_id: Finding ID

        Returns:
            True if successful, False otherwise
        """
        with self.db_manager.session_scope() as session:
            finding = session.get(Finding, finding_id)
            if not finding:
                logger.warning(f"Finding not found: {finding_id}")
                return False

            # Its calls keep their rows and facts, and lose their bodies.
            clear_finding_bodies(session, [finding_id])
            session.delete(finding)
            logger.info(f"Deleted finding: {finding_id}")
            return True

    def finding_ids_from_source(self, data_source: str) -> set:
        """The ids of the findings that carry this ``data_source``."""
        with self.db_manager.session_scope() as session:
            return set(
                session.scalars(
                    select(Finding.finding_id).where(Finding.data_source == data_source)
                )
            )

    @staticmethod
    def source_cases(session, data_source: str) -> Tuple[List[str], List[str]]:
        """The cases holding only findings with this ``data_source``: those the
        caller may read, and the restricted ones it may not."""
        from_source = select(Finding.finding_id).where(
            Finding.data_source == data_source
        )
        touched = select(case_findings.c.case_id).where(
            case_findings.c.finding_id.in_(from_source)
        )
        mixed = (
            select(case_findings.c.case_id)
            .join(Finding, Finding.finding_id == case_findings.c.finding_id)
            .where(Finding.data_source != data_source)
        )
        only_these = select(Case.case_id).where(
            Case.case_id.in_(touched), Case.case_id.not_in(mixed)
        )
        readable = case_read_hook.read_clause()
        return (
            list(session.scalars(only_these.where(readable))),
            list(session.scalars(only_these.where(~readable))),
        )

    def delete_findings_from_source(
        self,
        data_source: str,
        sweep: Optional[Callable[[Any, List[str], List[str]], Dict[str, int]]] = None,
    ) -> Dict[str, Any]:
        """Delete every finding with this ``data_source``, and the cases that
        held only such findings. A case that also holds another finding keeps
        it and only loses the link. Returns ``{findings, cases, live, kept}``:
        when one of those cases has a live Investigation nothing is deleted and
        ``live`` names the blocking runs, as a single case delete refuses
        (#1001). A restricted case the caller may not read is kept whole, its
        findings too, and counted in ``kept``, not in ``cases``.

        ``sweep(session, case_ids, kept_ids)`` runs in this session before the
        cases go (the sample clear passes its memory sweep); what it returns
        comes back as ``swept``."""
        with self.db_manager.session_scope() as session:
            case_ids, kept_ids = self.source_cases(session, data_source)
            if case_ids:
                live = list(
                    session.scalars(
                        select(Investigation.investigation_id).where(
                            Investigation.case_id.in_(case_ids),
                            Investigation.status.in_(LIVE_INVESTIGATION_STATUSES),
                        )
                    )
                )
                if live:
                    return {
                        "findings": 0,
                        "cases": 0,
                        "live": live,
                        "kept": 0,
                        "swept": {},
                    }
            swept = sweep(session, case_ids, kept_ids) if sweep else {}
            # A kept case keeps what it holds.
            held = select(case_findings.c.finding_id).where(
                case_findings.c.case_id.in_(kept_ids)
            )
            cases = 0
            if case_ids:
                cases = session.execute(
                    delete(Case).where(Case.case_id.in_(case_ids))
                ).rowcount
            doomed = (
                Finding.data_source == data_source,
                Finding.finding_id.not_in(held),
            )
            clear_finding_bodies(
                session,
                list(session.scalars(select(Finding.finding_id).where(*doomed))),
            )
            findings = session.execute(delete(Finding).where(*doomed)).rowcount
            logger.info(
                "Deleted %d finding(s) and %d case(s) from %s",
                findings,
                cases,
                data_source,
            )
            return {
                "findings": findings,
                "cases": cases,
                "live": [],
                "kept": len(kept_ids),
                "swept": swept,
            }

    @default_on_error(list)
    def get_findings_by_technique(
        self,
        technique_id: str,
        limit: Optional[int] = None,
        exclusions: str = "include",
        min_confidence: float = 0.0,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> List[Finding]:
        """Findings predicting ``technique_id``: scored by confidence, then unknowns."""
        with self.db_manager.session_scope() as session:
            rows = session.execute(
                findings_by_technique_stmt(
                    technique_id,
                    min_confidence=min_confidence,
                    start_time=start_time,
                    end_time=end_time,
                    exclusions=exclusions,
                )
            ).all()
            findings = [
                row[0] for row in rank_by_confidence(rows, confidence=lambda r: r[1])
            ][:limit]
            for finding in findings:
                session.expunge(finding)
            return findings

    @default_on_error(list)
    def get_technique_severity_counts(
        self,
        min_confidence: float = 0.0,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        exclusions: str = "include",
    ) -> List[tuple]:
        """(technique_id, severity, count) from the child table."""
        stmt = technique_severity_counts_stmt(
            min_confidence, start_time, end_time, exclusions
        )
        with self.db_manager.session_scope() as session:
            return [
                (tid, severity, int(count))
                for tid, severity, count in session.execute(stmt).all()
            ]

    @default_on_error(int)
    def count_unscored_technique_occurrences(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        exclusions: str = "include",
    ) -> int:
        """Prediction rows with no confidence, which a threshold above 0 excludes."""
        stmt = unscored_technique_occurrences_stmt(start_time, end_time, exclusions)
        with self.db_manager.session_scope() as session:
            return int(session.execute(stmt).scalar() or 0)

    # ========== Case Operations ==========

    @default_on_error(None, passthrough=(*case_trail_hook.RAISED, TeamRefused))
    def create_case(
        self, case_id: str, title: str, finding_ids: List[str], **kwargs
    ) -> Optional[Case]:
        """
        Create a new case.

        Args:
            case_id: Unique case ID
            title: Case title
            finding_ids: List of finding IDs to link
            **kwargs: Additional fields (description, status, priority, assignee, tags, etc.)

        Returns:
            Created Case object or None if failed
        """
        with self.db_manager.session_scope() as session:
            case = insert_case(
                session,
                case_id=case_id,
                title=title,
                finding_ids=finding_ids,
                description=kwargs.get("description", ""),
                status=kwargs.get("status", "new"),
                priority=kwargs.get("priority", "medium"),
                assignee=kwargs.get("assignee"),
                tags=kwargs.get("tags", []),
                notes=kwargs.get("notes", []),
                timeline=kwargs.get("timeline"),
                activities=kwargs.get("activities", []),
                resolution_steps=kwargs.get("resolution_steps", []),
                mitre_techniques=kwargs.get("mitre_techniques"),
                readers=kwargs.get("readers"),
                reader_teams=kwargs.get("reader_teams"),
                recheck_mark=kwargs.get("recheck_mark"),
            )
            session.refresh(case)
            # Touch it while the session is open: the dump runs after it closes.
            if case.team is None:
                logger.warning("case %s has no team row", case_id)
            logger.info(f"Created case: {case_id} with {len(finding_ids)} findings")
            return case

    @default_on_error(None)
    def get_case(self, case_id: str, include_findings: bool = False) -> Optional[Case]:
        """
        Get a case by ID.

        Args:
            case_id: Case ID
            include_findings: If True, include full finding objects

        Returns:
            Case object or None if not found
        """
        with self.db_manager.session_scope() as session:
            options = () if include_findings else (CASE_FINDING_IDS_ONLY,)
            case = session.get(Case, case_id, options=options)
            # A restricted case the caller may not read is not there (#4354).
            if case and not case_read_hook.may_read(case):
                return None
            if case:
                if case.team is None:
                    logger.warning("case %s has no team row", case_id)
                if include_findings:
                    for linked in case.findings:
                        _ = linked.mitre_prediction_rows
                session.expunge(case)
            return case

    def get_cases(
        self,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        assignee: Optional[str] = None,
        limit: int = 1000,
        offset: int = 0,
    ) -> List[Case]:
        """
        Get cases with optional filters.

        Args:
            status: Filter by status
            priority: Filter by priority
            assignee: Filter by assignee
            limit: Maximum number of results
            offset: Offset for pagination

        Returns:
            List of Case objects
        """
        with self.db_manager.session_scope() as session:
            cases = CaseRepository(session).find(
                status=status,
                priority=priority,
                assignee=assignee,
                limit=limit,
                offset=offset,
                order_by="created_at",
            )

            # Detach from session. Read the team first so the dump can use it.
            for case in cases:
                if case.team is None:
                    logger.warning("case %s has no team row", case.case_id)
                session.expunge(case)

            return cases

    @default_on_error(None)
    def summarize_cases(self) -> Optional[Dict[str, Any]]:
        """``{total, by_status, by_priority, restricted_not_counted, open_cases,
        limited_to_teams}`` over every case the caller may read, counted in SQL.

        ``None`` means the query failed.
        """
        with self.db_manager.session_scope() as session:
            repo = CaseRepository(session)
            total, by_status, by_priority, hidden = repo.summary_counts()
            open_cases, limited = repo.open_count()
            return {
                "open_cases": open_cases,
                "limited_to_teams": limited,
                "total": total,
                "by_status": by_status,
                "by_priority": by_priority,
                "restricted_not_counted": hidden,
            }

    def _scope(self, session=None):
        """The caller's session as is, or a new one that commits on exit."""
        return (
            nullcontext(session)
            if session is not None
            else self.db_manager.session_scope()
        )

    @default_on_error(False, passthrough=case_trail_hook.RAISED)
    def update_case(
        self, case_id: str, *, session=None, write: str = EDIT, **updates
    ) -> bool:
        """
        Update a case.

        Args:
            case_id: Case ID
            session: The caller's session, so the write and its follow-on work
                (a close) commit or roll back together; None owns one here.
            **updates: Fields to update

        Returns:
            True if successful, False otherwise
        """
        with self._scope(session) as session:
            case = case_for_write(session, case_id, write=write)
            if not isinstance(case, Case):
                logger.warning(f"Case not found: {case_id}")
                return False

            # Finding links are their own rows (add_finding_to_case), not a
            # column this update can assign.
            updates.pop("finding_ids", None)
            write_case(session, case, updates)
            logger.info(f"Updated case: {case_id}")
            return True

    @default_on_error(False, passthrough=case_trail_hook.RAISED)
    def append_to_case(
        self,
        case_id: str,
        entries: Dict[str, Any],
        *,
        session=None,
        wait: bool = False,
        once: bool = False,
        write: str = EDIT,
        **updates,
    ) -> Optional[bool]:
        """Add one entry to each list in ``entries`` (column -> entry), under
        the case's lock. See the module's ``append_to_case``.

        True when written, None when there is no case to write, False when the
        write failed.
        """
        with self._scope(session) as session:
            if (
                append_to_case(
                    session,
                    case_id,
                    entries,
                    wait=wait,
                    once=once,
                    write=write,
                    **updates,
                )
                is None
            ):
                logger.warning(f"Case not found: {case_id}")
                return None
            return True

    @default_on_error(False, passthrough=case_trail_hook.RAISED)
    def add_case_techniques(
        self, case_id: str, technique_ids: Sequence[str], *, wait: bool = False
    ) -> Optional[Dict[str, List[str]]] | bool:
        """Union ``technique_ids`` into the case's techniques under its lock.

        ``{"added": [...], "all": [...]}``; None when there is no case, False
        when the write failed.
        """
        with self.db_manager.session_scope() as session:
            case = case_for_write(session, case_id, wait=wait)
            if not isinstance(case, Case):
                return None
            before = set(case.mitre_techniques or [])
            combined = sorted(before | set(technique_ids))
            if combined != sorted(before):
                write_case(session, case, {"mitre_techniques": combined})
            return {"added": sorted(set(technique_ids) - before), "all": combined}

    @default_on_error(False, passthrough=case_trail_hook.RAISED)
    def delete_case(self, case_id: str) -> bool:
        """
        Delete a case.

        Args:
            case_id: Case ID

        Returns:
            True if successful, False otherwise
        """
        with self.db_manager.session_scope() as session:
            case = session.get(Case, case_id)
            if not case or not case_read_hook.may_read(case):
                logger.warning(f"Case not found: {case_id}")
                return False

            session.delete(case)
            if writer := case_trail_hook.writer(session):
                writer.append_case(
                    session, writer.DELETE, case_id, operator_text=case.title or None
                )
            logger.info(f"Deleted case: {case_id}")
            return True

    def _note_finding_links(
        self,
        session,
        case: Case,
        *,
        linked: Sequence[str] = (),
        unlinked: Sequence[str] = (),
    ) -> None:
        """Record one link change: the rows, the removal set, and one trail entry.

        The association change and the trail commit together. ``linked`` and
        ``unlinked`` are the ids this call actually inserted or deleted.
        """
        case.updated_at = utcnow()
        _record_removals(
            session, case.case_id, added=set(linked), removed=set(unlinked)
        )
        reconcile_case_safely(session, case.case_id)
        # After the removal is recorded. An activities= write cannot follow:
        # this path does not assign that column, and the note is the send-back.
        if unlinked:
            return_removed_findings(session, case, unlinked)
        session.expire(case, ["findings"])
        if not (writer := case_trail_hook.writer(session)):
            return
        if linked:
            writer.append_case(
                session, writer.FINDINGS_LINK, case.case_id, linked=list(linked)
            )
        elif unlinked:
            writer.append_case(
                session, writer.UNLINK, case.case_id, unlinked=list(unlinked)
            )

    def _insert_finding_links(
        self, session, case_id: str, finding_ids: Sequence[str]
    ) -> List[str]:
        """Insert links that are not already there. Returns the ids this call inserted."""
        if not finding_ids:
            return []
        now = utcnow()
        inserted = session.execute(
            pg_insert(case_findings)
            .values(
                [
                    {"case_id": case_id, "finding_id": fid, "added_at": now}
                    for fid in finding_ids
                ]
            )
            .on_conflict_do_nothing(index_elements=["case_id", "finding_id"])
            .returning(case_findings.c.finding_id)
        ).scalars()
        return list(inserted.all())

    @default_on_error(False, passthrough=case_trail_hook.RAISED)
    def add_finding_to_case(
        self,
        case_id: str,
        finding_id: str,
        *,
        session=None,
        wait: bool = False,
        open_only: bool = False,
    ) -> FindingLinkResult | bool:
        """
        Link one finding to a case.

        One insert, so a link of a different finding that commits at the same
        moment stays. A second insert of the same pair writes nothing.

        Args:
            case_id: Case ID
            finding_id: Finding ID
            session: The caller's session, so the link and the index write
                commit together; None owns one here.
            wait: Wait for the case without a limit (``case_for_write``).
            open_only: Link nothing to a closed case, for intake: a case that
                closed after intake chose it (#6966).

        Returns:
            A ``FindingLinkResult``. False only when the write itself failed.
        """
        with self._scope(session) as session:
            # Intake's link refuses a closed case itself, below; anyone else's
            # is an alert linked by hand, which the seal refuses.
            case = case_for_write(
                session, case_id, wait=wait, write=OPEN if open_only else EDIT
            )
            if not isinstance(case, Case):
                logger.warning(f"Case not found: {case_id}")
                return FindingLinkResult(ok=False, case_missing=True)
            if open_only and case.status == "closed":
                return FindingLinkResult(ok=False, case_closed=True)
            if session.get(Finding, finding_id) is None:
                logger.warning(f"Finding not found: {finding_id}")
                return FindingLinkResult(ok=False, finding_missing=True)

            inserted = self._insert_finding_links(session, case_id, [finding_id])
            if not inserted:
                return FindingLinkResult(ok=True, attached=False)

            self._note_finding_links(session, case, linked=inserted)
            logger.info(f"Added finding {finding_id} to case {case_id}")
            return FindingLinkResult(ok=True, attached=True)

    @default_on_error(False, passthrough=case_trail_hook.RAISED)
    def add_findings_to_case(
        self, case_id: str, finding_ids: Sequence[str], *, session=None
    ) -> Optional[Dict[str, List[str]]] | bool:
        """Link many findings in one transaction and one trail entry.

        ``added`` is the ids this call newly attached, in request order, plus
        any id that names no finding (nothing is written for those). ``failed``
        is the ids already on the case, and later copies of an id in the
        request. None when the case is missing. False when the write failed.
        """
        with self._scope(session) as session:
            case = case_for_write(session, case_id)
            if not isinstance(case, Case):
                logger.warning(f"Case not found: {case_id}")
                return None

            requested = [fid for fid in finding_ids if isinstance(fid, str)]
            real: set = set()
            if requested:
                real = set(
                    session.scalars(
                        select(Finding.finding_id).where(
                            Finding.finding_id.in_(set(requested))
                        )
                    ).all()
                )
            first: List[str] = []
            seen: set = set()
            for fid in requested:
                if fid not in seen:
                    seen.add(fid)
                    if fid in real:
                        first.append(fid)
            inserted = set(self._insert_finding_links(session, case_id, first))

            added: List[str] = []
            failed: List[str] = []
            seen.clear()
            for fid in requested:
                if fid in seen or (fid in real and fid not in inserted):
                    failed.append(fid)
                else:
                    added.append(fid)
                seen.add(fid)

            if inserted:
                self._note_finding_links(session, case, linked=sorted(inserted))
                logger.info(f"Added findings {sorted(inserted)} to case {case_id}")
            return {"added": added, "failed": failed}

    @default_on_error(False, passthrough=case_trail_hook.RAISED)
    def remove_finding_from_case(
        self, case_id: str, finding_id: str, *, session=None
    ) -> FindingUnlinkResult | bool:
        """
        Remove a finding from a case.

        One delete, so a link of a different finding that commits at the same
        moment stays. Deleting a pair that is not linked writes nothing.

        Args:
            case_id: Case ID
            finding_id: Finding ID
            session: The caller's session; None owns one here.

        Returns:
            A ``FindingUnlinkResult``. False only when the write itself failed.
        """
        with self._scope(session) as session:
            case = case_for_write(session, case_id)
            if not isinstance(case, Case):
                logger.warning(f"Case not found: {case_id}")
                return FindingUnlinkResult(ok=False, case_missing=True)
            if session.get(Finding, finding_id) is None:
                logger.warning(f"Finding not found: {finding_id}")
                return FindingUnlinkResult(ok=False, finding_missing=True)

            deleted = session.execute(
                delete(case_findings)
                .where(
                    case_findings.c.case_id == case_id,
                    case_findings.c.finding_id == finding_id,
                )
                .returning(case_findings.c.finding_id)
            ).scalar_one_or_none()
            if deleted is None:
                return FindingUnlinkResult(ok=True, detached=False)

            self._note_finding_links(session, case, unlinked=[finding_id])
            logger.info(f"Removed finding {finding_id} from case {case_id}")
            return FindingUnlinkResult(ok=True, detached=True)
