"""
Case IOC Service - Indicator of Compromise management.

Handles IOC tracking, enrichment, deduplication, and export.
"""

import ipaddress
import json
import logging
import re
import uuid
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from core.auth.hidden_author import hidden_flag
from core.cases import case_trail
from core.cases.case_records_service import case_to_read, case_to_write
from core.cases.linked_entities import LINKED_SOURCE
from core.csv_cell import csv_line
from core.exceptions import NotFoundError
from core.memory.case_distil import flag_mark
from core.memory.entity_keys import entity_key, text_entity_keys
from core.memory.recall_contract import ENTITY_KEY_TYPES
from core.storage.case_indicators import context_indicators, intake_use
from core.storage.defang import defang, trim_edges
from core.storage.models import (
    CaseIOC,
    Finding,
    SharedIOC,
    case_findings,
)
from core.storage.schemas import CaseIOCSchema
from core.storage.shared_ioc_repository import (
    fold_key,
    make_key,
    mark_key,
    marked_keys,
    reconcile_case_safely,
    split_key,
)
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)


def mark_fields(session: Session, case_id: str, ioc_type: str, value: str) -> dict:
    """What a row for this value starts with: the Case's false-positive mark on it, if any.

    The mark covers the value under any spelling or IP role. A value recorded
    again takes the original mark's maker, channel and time; of several marks,
    the newest one, whole.
    """
    key = mark_key(ioc_type, value)
    rows = (
        session.query(CaseIOC)
        .filter(CaseIOC.case_id == case_id, CaseIOC.is_false_positive.is_(True))
        .all()
        if key is not None
        else []
    )
    rows = [r for r in rows if mark_key(r.ioc_type, r.value) == key]
    if not rows:
        return {"is_false_positive": False}
    newest = max(rows, key=lambda r: r.marked_at or datetime.min)
    return {
        "is_false_positive": True,
        "marked_by": newest.marked_by,
        "marked_channel": newest.marked_channel,
        "marked_at": newest.marked_at,
    }


def _marker(session: Session, signed_in: Optional[str]) -> Tuple[Optional[str], str]:
    """``(name, channel)`` of whoever is marking now, by a close's rule.

    The channel is ``cookie`` only for a person on the console; an API token, an
    MCP credential or an agent is ``agent``. No one bound names nobody.
    """
    from core.cases.agent_closure import (
        CALLER_UNAUTHENTICATED,
        actor_identity,
        close_channel,
    )

    _, name = actor_identity(session, signed_in)
    return (None if name == CALLER_UNAUTHENTICATED else name[:100]), close_channel()


# Fixed namespace so a recorded IOC keeps one STIX id across exports.
_STIX_NAMESPACE = uuid.UUID("6f1d3c2a-9b4e-5a7d-8c61-2e0f4b9a7d35")
_STIX_IP_TYPES = frozenset({"ip", "ipv4", "ipv6", "src_ip", "dst_ip"})
_STIX_HASH_TYPES = frozenset({"hash", "md5", "sha1", "sha256"})
_STIX_HASH_PATHS = {
    32: "file:hashes.MD5",
    40: "file:hashes.'SHA-1'",
    64: "file:hashes.'SHA-256'",
}
_HEX = re.compile(r"[0-9a-fA-F]+")
# Dot-separated labels ending in an alphabetic TLD; light, not RFC-complete.
_DOMAIN = re.compile(r"(?=.{1,253}$)(?:[\w-]{1,63}\.)+[A-Za-z][A-Za-z0-9-]*", re.ASCII)
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")

# The entity list names these, not the IOC list.
_ENTITY_TYPES = ("user", "process")

# --- The do-not-share list (#6958) --------------------------------------------

# Runs of name characters inside text, ``_`` counting as a separator (file names).
_NAME_RUN = re.compile(r"[a-z0-9.-]+", re.I)
_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)")
# Fields of an indicator that go out beside its value: emptied, not dropped.
WITHHELD_FIELDS = ("context", "source", "tags", "threat_level")


def _names(text: str) -> Iterable[str]:
    """Dotted names inside text; no TLD check, so an internal name
    (corp.example) counts.

    Each run of name characters gives at most one: its longest prefix of two or
    more non-empty labels whose last label starts with a letter. Split rather
    than one regex, so a long run cannot make the scan backtrack.
    """
    for run in _NAME_RUN.findall(text):
        labels = run.split(".")
        ends = [
            j
            for j in range(1, labels.index("") if "" in labels else len(labels))
            if labels[j][0] not in "-0123456789"
        ]
        if ends:
            yield ".".join(labels[: ends[-1] + 1])


def _runs(name: str) -> List[str]:
    """Every run of labels in a dotted name, so a name's parents and a name
    inside a longer one (``vpn.corp.example.zip``) are both tested."""
    labels = name.strip(".").lower().split(".")
    n = len(labels)
    return [".".join(labels[i:j]) for i in range(n) for j in range(i + 1, n + 1)]


def share_keys(text: Any, ioc_type: Optional[str] = None) -> List[str]:
    """The Entity Keys a value is tested as against the do-not-share list.

    The value itself as its own type, the addresses, URLs, emails and hashes
    in it, each URL's host and email's domain, and every dotted name in it
    with each of its parent domains (any run of its labels).
    """
    raw = defang(trim_edges(str(text or "")))
    if not raw:
        return []
    t = (ioc_type or "").lower()
    keys = list(text_entity_keys(raw))
    # A type with no Entity Key (hostname, other) may still name a host or user.
    types = (t,) if t in ENTITY_KEY_TYPES else ("host", "user")
    keys += [entity_key(kind, raw) for kind in types]
    # The value itself and each URL's host may be a bare address.
    for host in [raw] + [k[4:] for k in keys if k.startswith("url:")]:
        try:
            host = urlsplit(host).hostname or host if "://" in host else host
            keys.append(f"ip:{ipaddress.ip_address(host.strip('[]'))}")
        except ValueError:
            pass
    # Octets as numbers, so 203.0.113.007 is 203.0.113.7.
    keys += [
        "ip:" + ".".join(str(int(o)) for o in m.group(0).split("."))
        for m in _IPV4.finditer(raw)
    ]
    for name in dict.fromkeys(n.lower() for n in _names(raw)):
        keys.append(entity_key("host", name))
        keys += [entity_key("domain", d) for d in _runs(name)]
    return [k for k in dict.fromkeys(keys) if k]


def do_not_share(row: Optional[Dict[str, Any]] = None) -> List[str]:
    """Every selector of the applied site's ``do_not_share`` list; [] with none.

    A fresh read, strict: a site never read raises ``SiteUnreadable`` rather
    than letting everything out.
    """
    from core import site

    row = site.applied_site(fresh=True, strict=True) if row is None else row
    if not site.declared(row):
        return []
    items = (row.get("items") or {}).get("do_not_share") or []
    return [s for item in items for s in item.get("selectors") or []]


def listed_keys(
    selectors: List[str], text: Any, ioc_type: Optional[str] = None
) -> List[str]:
    """The Entity Keys of ``text`` the do-not-share list matches, so a refusal
    can say which value it found."""
    from core.site import selector_matches

    keys = share_keys(text, ioc_type)
    return [k for k in keys if any(selector_matches(s, k) for s in selectors)]


def _listed(selectors: List[str], text: Any, ioc_type: Optional[str] = None) -> bool:
    return bool(listed_keys(selectors, text, ioc_type))


def withhold(
    rows: Iterable[Dict[str, Any]], selectors: Optional[List[str]] = None
) -> Tuple[List[Dict[str, Any]], int]:
    """The rows the do-not-share list lets out, and how many it left out.

    Each row is a dict with ``type`` and ``value``. A row whose value matches a
    selector is left out; a match in one of ``WITHHELD_FIELDS`` empties that
    field (a list field when any of its entries matches) and the row stays.
    The one check every outbound share of case indicators calls.
    """
    selectors = do_not_share() if selectors is None else selectors
    rows = list(rows)
    if not selectors:
        return rows, 0
    kept: List[Dict[str, Any]] = []
    for row in rows:
        if _listed(selectors, row.get("value"), row.get("type")):
            continue
        row = dict(row)
        for field in WITHHELD_FIELDS:
            value = row.get(field)
            parts = value if isinstance(value, list) else [value]
            if any(_listed(selectors, p) for p in parts if p):
                row[field] = [] if isinstance(value, list) else None
        kept.append(row)
    return kept, len(rows) - len(kept)


class CaseIOCService:
    """Service for managing case IOCs."""

    def __init__(self):
        """Initialize the IOC service."""

    def add_ioc(
        self,
        case_id: str,
        ioc_type: str,
        value: str,
        threat_level: Optional[str] = None,
        confidence: Optional[float] = None,
        source: Optional[str] = None,
        first_seen: Optional[datetime] = None,
        last_seen: Optional[datetime] = None,
        tags: Optional[List[str]] = None,
        context: Optional[str] = None,
        session: Optional[Session] = None,
        added_by: Optional[str] = None,
    ) -> Optional[CaseIOC]:
        """
        Add an IOC to a case.

        Args:
            case_id: Case ID
            ioc_type: IOC type (ip, domain, hash, url, email, etc.)
            value: IOC value
            threat_level: Threat level
            confidence: Confidence score (0-1)
            source: Source of IOC
            first_seen: First seen timestamp
            last_seen: Last seen timestamp
            tags: Tags
            context: Additional context
            session: Database session (optional)
            added_by: Signed-in username; unset is the bound caller

        Returns:
            Created CaseIOC or None

        A new IOC is one ``case.ioc`` trail entry in the same transaction; one
        already on the case only moves ``last_seen``. A failed append fails
        the write: an owned session returns None, a joined one raises
        ``TrailWriteError``; ``trail.Paused`` always propagates.
        """
        joined = session is not None
        try:
            with unit_of_work(session) as session:
                case_to_write(session, case_id)
                ioc, created = self._add(
                    session,
                    case_id,
                    ioc_type,
                    value,
                    threat_level=threat_level,
                    confidence=confidence,
                    source=source,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    tags=tags,
                    context=context,
                )
                if created:
                    reconcile_case_safely(session, case_id, [ioc_type])
                    # The type is hashed; the value sits beside it, erasable.
                    case_trail.append_or_legacy(
                        session,
                        action=case_trail.IOC,
                        signed_in=added_by,
                        case_id=case_id,
                        operator_text=value,
                        ids=lambda: {"ioc_id": ioc.ioc_id, "ioc_type": ioc_type},
                    )
                return ioc
        except Exception as exc:
            if isinstance(exc, NotFoundError) or case_trail.propagates(exc, joined):
                raise
            logger.error("Error adding IOC: %s", exc)
            return None

    def set_false_positive(
        self,
        case_id: str,
        ioc_type: str,
        value: str,
        marked: bool,
        session: Optional[Session] = None,
        added_by: Optional[str] = None,
    ) -> Tuple[List[CaseIOC], bool]:
        """Mark or clear a value as a false positive on this Case.

        The mark is by folded value (``mark_key``), so it covers every row the
        Case holds for it, whatever the spelling or IP role (``src_ip``,
        ``dst_ip`` and ``ip`` are one value). Marking a value no row holds
        (one a linked alert names) writes the row, flagged. The trail entry is
        written only when something changed. Returns the rows and whether they
        changed. A value that cannot be keyed is a ``ValueError``.
        """
        key = mark_key(ioc_type, value)
        if key is None:
            raise ValueError("ioc_type and value must be set and not oversized")
        with unit_of_work(session) as session:
            # Before any indicator row is written: that insert share-locks the Case.
            case = case_to_write(session, case_id)
            rows = [
                r
                for r in session.query(CaseIOC).filter(CaseIOC.case_id == case_id)
                if mark_key(r.ioc_type, r.value) == key
            ]
            stale = [r for r in rows if bool(r.is_false_positive) != marked]
            by, channel = _marker(session, added_by) if marked else (None, None)
            now = utcnow()
            for r in stale:
                r.is_false_positive = marked
                # A clear forgets the maker: the closure's own entry comes back.
                r.marked_by, r.marked_channel = by, channel
                r.marked_at = now if marked else None
            if marked and not rows:
                row = CaseIOC(
                    case_id=case_id,
                    ioc_type=ioc_type,
                    value=value,
                    source=LINKED_SOURCE,
                    first_seen=now,
                    last_seen=now,
                    tags=[],
                    is_active=True,
                    is_false_positive=True,
                    marked_by=by,
                    marked_channel=channel,
                    marked_at=now,
                )
                session.add(row)
                rows, stale = [row], [row]
            if stale:
                reconcile_case_safely(session, case_id, [ioc_type])
                flag_mark(session, case)
                case_trail.append_or_legacy(
                    session,
                    action=(
                        case_trail.IOC_FALSE_POSITIVE
                        if marked
                        else case_trail.IOC_FALSE_POSITIVE_CLEAR
                    ),
                    signed_in=added_by,
                    case_id=case_id,
                    operator_text=value,
                    ids=lambda: {
                        "ioc_ids": [r.ioc_id for r in stale],
                        "ioc_type": ioc_type,
                        **hidden_flag(session),
                    },
                )
            return rows, bool(stale)

    def add_iocs(
        self,
        case_id: str,
        iocs: List[Dict],
        session: Session,
        added_by: Optional[str] = None,
    ) -> List[CaseIOC]:
        """Add a batch in the caller's transaction: one ``case.ioc.bulk``
        entry with the count of new IOCs, not one per IOC. Raises on failure."""
        case_to_write(session, case_id)
        added: List[CaseIOC] = []
        created: List[CaseIOC] = []
        for ioc_data in iocs:
            ioc, new = self._add(
                session,
                case_id,
                ioc_data.get("ioc_type", "unknown"),
                ioc_data.get("value", ""),
                threat_level=ioc_data.get("threat_level"),
                confidence=ioc_data.get("confidence"),
                source=ioc_data.get("source"),
                first_seen=ioc_data.get("first_seen"),
                last_seen=ioc_data.get("last_seen"),
                tags=ioc_data.get("tags"),
                context=ioc_data.get("context"),
            )
            added.append(ioc)
            if new:
                created.append(ioc)
        if created:
            reconcile_case_safely(session, case_id, [i.ioc_type for i in created])
            case_trail.append_or_legacy(
                session,
                action=case_trail.IOC_BULK,
                signed_in=added_by,
                case_id=case_id,
                operator_text="\n".join(ioc.value for ioc in created),
                ids=lambda: {
                    "count": len(created),
                    "ioc_ids": [ioc.ioc_id for ioc in created],
                    "ioc_types": sorted({ioc.ioc_type for ioc in created}),
                },
            )
        return added

    def bulk_add_iocs(
        self,
        case_id: str,
        iocs: List[Dict],
        session: Optional[Session] = None,
        added_by: Optional[str] = None,
    ) -> Optional[int]:
        """
        Bulk add IOCs to a case, in one transaction.

        Args:
            case_id: Case ID
            iocs: List of IOC dictionaries
            session: Database session (optional)
            added_by: Signed-in username; unset is the bound caller

        Returns:
            Number of IOCs added, or None when the batch was not written
        """
        joined = session is not None
        try:
            with unit_of_work(session) as session:
                return len(self.add_iocs(case_id, iocs, session, added_by))
        except Exception as exc:
            if isinstance(exc, NotFoundError) or case_trail.propagates(exc, joined):
                raise
            logger.error("Error adding IOCs: %s", exc)
            return None

    def _add(
        self,
        session: Session,
        case_id: str,
        ioc_type: str,
        value: str,
        *,
        threat_level: Optional[str],
        confidence: Optional[float],
        source: Optional[str],
        first_seen: Optional[datetime],
        last_seen: Optional[datetime],
        tags: Optional[List[str]],
        context: Optional[str],
    ) -> Tuple[CaseIOC, bool]:
        """The IOC row, and whether it is new. An existing one is not duplicated."""
        existing = (
            session.query(CaseIOC)
            .filter(
                and_(
                    CaseIOC.case_id == case_id,
                    CaseIOC.ioc_type == ioc_type,
                    CaseIOC.value == value,
                )
            )
            .first()
        )

        if existing:
            # Update last_seen if provided
            if last_seen:
                existing.last_seen = last_seen
            logger.info(f"IOC already exists: {value}")
            return existing, False

        ioc = CaseIOC(
            case_id=case_id,
            ioc_type=ioc_type,
            value=value,
            threat_level=threat_level,
            confidence=confidence,
            source=source,
            first_seen=first_seen or utcnow(),
            last_seen=last_seen or utcnow(),
            tags=tags or [],
            context=context,
            is_active=True,
            # A value a person marked stays marked when it is recorded again.
            **mark_fields(session, case_id, ioc_type, value),
        )

        session.add(ioc)

        logger.info(f"Added IOC {ioc_type}:{value} to case {case_id}")
        return ioc, True

    def get_case_iocs(
        self,
        case_id: str,
        ioc_type: Optional[str] = None,
        active_only: bool = False,
        session: Optional[Session] = None,
    ) -> List[CaseIOC]:
        """
        Get all IOCs for a case.

        Args:
            case_id: Case ID
            ioc_type: Filter by IOC type
            active_only: Only return active IOCs
            session: Database session (optional)

        Returns:
            List of CaseIOC objects
        """
        with unit_of_work(session) as session:
            case_to_read(session, case_id)
            query = session.query(CaseIOC).filter(CaseIOC.case_id == case_id)

            if ioc_type:
                query = query.filter(CaseIOC.ioc_type == ioc_type)

            if active_only:
                query = query.filter(CaseIOC.is_active.is_(True))

            return query.order_by(CaseIOC.threat_level.desc()).all()

    def list_iocs(
        self,
        case_id: str,
        ioc_type: Optional[str] = None,
        session: Optional[Session] = None,
    ) -> List[dict]:
        """The Case's indicators as the API and MCP list them: recorded, then derived.

        Derived rows are what its findings name, from the one extractor, and carry
        no ``ioc_id``. Each row says what intake does with it (``intake``) and,
        when intake can use it, whether the index holds it yet (``linked``);
        a marked one is never "not linked". Computed on read; nothing is stored.
        """
        with unit_of_work(session) as session:
            case_to_read(session, case_id)  # 404 unless the caller may read it
            recorded = self.get_case_iocs(case_id, session=session)
            rows = [(CaseIOCSchema.dump(i), i.ioc_type, i.value) for i in recorded]

            seen = {make_key(t, v) or f"{t}:{v}" for _, t, v in rows}
            findings = session.execute(
                select(Finding.entity_context, Finding.data_source, Finding.title)
                .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
                .where(case_findings.c.case_id == case_id)
                .order_by(Finding.finding_id)
            ).all()
            for context, _, _ in findings:
                for t, v in context_indicators(context):
                    v = v.strip()
                    key = make_key(t, v) or f"{t}:{v}"
                    if t in _ENTITY_TYPES or not v or key in seen:
                        continue
                    seen.add(key)
                    row = {
                        "case_id": case_id,
                        "ioc_type": t,
                        "value": v,
                        "source": LINKED_SOURCE,
                    }
                    rows.append((CaseIOCSchema.dump(row), t, v))

            # matching_cases reads a hostname only against a finding with both.
            has_title = any(src and (title or "").strip() for _, src, title in findings)
            indexed = self._indexed_keys(session, case_id)
            marked = marked_keys(session, [case_id]).get(case_id, set())

            out = []
            for row, t, v in rows:
                if ioc_type and (t or "").lower() != ioc_type.lower():
                    continue
                key = make_key(t, v)
                pair = split_key(key) if key else None
                use = intake_use(pair[0]) if pair else None
                if use == "same_title" and not has_title:
                    use = None
                fk = fold_key(key)
                is_marked = fk in marked
                if is_marked:
                    row["is_false_positive"] = True
                row["intake"] = use or "none"
                row["linked"] = (key in indexed) if use and not is_marked else None
                out.append(row)
            return out

    @staticmethod
    def _indexed_keys(session: Session, case_id: str) -> set:
        """The keys intake reads for a Case: its rows in the shared index."""
        rows = session.execute(
            select(SharedIOC.ioc_type, SharedIOC.value).where(
                SharedIOC.case_id == case_id
            )
        )
        return {f"{t}:{v}" for t, v in rows}

    def _export_rows(
        self, case_id: str, session: Session, selectors: Optional[List[str]] = None
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Each recorded IOC as a plain row with its false-positive mark (any
        spelling or IP role), after the do-not-share list; and how many it left out."""
        iocs = self.get_case_iocs(case_id, session=session)
        marked = marked_keys(session, [case_id]).get(case_id, set())
        iso = lambda d: d.isoformat() if d else None  # noqa: E731
        return withhold(
            (
                {
                    "ioc_id": i.ioc_id,
                    "type": i.ioc_type,
                    "value": i.value,
                    "threat_level": i.threat_level,
                    "confidence": i.confidence,
                    "source": i.source,
                    "first_seen": iso(i.first_seen),
                    "last_seen": iso(i.last_seen),
                    "tags": i.tags,
                    "context": i.context,
                    "is_false_positive": mark_key(i.ioc_type, i.value) in marked,
                    "created_at": iso(i.created_at),
                    "updated_at": iso(i.updated_at),
                }
                for i in iocs
            ),
            selectors,
        )

    def export_iocs_json(
        self, case_id: str, session: Optional[Session] = None
    ) -> Tuple[str, int]:
        """Case IOCs as JSON, each with its false-positive mark; and how many
        the do-not-share list left out."""
        with unit_of_work(session) as session:
            rows, withheld = self._export_rows(case_id, session)
            out = [
                {k: r[k] for k in r if k not in ("ioc_id", "created_at", "updated_at")}
                for r in rows
            ]
            # Not ASCII-escaped: a hidden export reads this string for names by pattern.
            return json.dumps(out, indent=2, ensure_ascii=False), withheld

    def export_iocs_csv(
        self, case_id: str, session: Optional[Session] = None, quote_all: bool = False
    ) -> Tuple[str, int]:
        """Case IOCs as CSV (the mark last, so earlier positions hold); and how
        many the do-not-share list left out. ``quote_all`` for a hidden export:
        a pseudonym holds commas the reply edge writes in after the cells are cut."""
        with unit_of_work(session) as session:
            rows, withheld = self._export_rows(case_id, session)
            lines = [
                "type,value,threat_level,confidence,source,first_seen,last_seen,"
                "is_false_positive"
            ]
            for r in rows:
                lines.append(
                    csv_line(
                        [
                            r["type"],
                            r["value"],
                            r["threat_level"] or "",
                            r["confidence"] or "",
                            r["source"] or "",
                            r["first_seen"] or "",
                            r["last_seen"] or "",
                            str(r["is_false_positive"]).lower(),
                        ],
                        quote_all,
                    )
                )
            return "\n".join(lines), withheld

    def export_iocs_stix(
        self,
        case_id: str,
        session: Optional[Session] = None,
        names_identity: Optional[Callable[[str], bool]] = None,
    ) -> Tuple[Dict, Dict[str, int]]:
        """Case IOCs as a STIX 2.1 bundle, and what it left out: ``withheld`` by
        the do-not-share list, ``false_positives``, and ``skipped`` for having
        no valid STIX pattern, or (a hidden export) a pattern that
        ``names_identity`` says the reply edge would rewrite into a non-pattern."""
        with unit_of_work(session) as session:
            bundle = {
                "type": "bundle",
                "id": f"bundle--{uuid.uuid5(_STIX_NAMESPACE, f'case:{case_id}')}",
                "objects": [],
            }
            rows, withheld = self._export_rows(case_id, session)
            left = {"withheld": withheld, "false_positives": 0, "skipped": 0}
            for r in rows:
                if r["is_false_positive"]:
                    left["false_positives"] += 1
                    continue
                pattern = self._map_ioc_to_stix_type(r["type"], r["value"])
                if pattern is None or (names_identity and names_identity(pattern)):
                    left["skipped"] += 1
                    continue
                sid = uuid.uuid5(_STIX_NAMESPACE, f"ioc:{r['ioc_id']}")
                # Naive UTC timestamps, so "Z" is the right suffix.
                stix_obj = {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{sid}",
                    "created": r["created_at"] + "Z",
                    "modified": r["updated_at"] + "Z",
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "valid_from": (r["first_seen"] or utcnow().isoformat()) + "Z",
                }
                if r["threat_level"]:
                    stix_obj["labels"] = [r["threat_level"]]
                bundle["objects"].append(stix_obj)
            return bundle, left

    @staticmethod
    def _map_ioc_to_stix_type(ioc_type: str, value: str) -> Optional[str]:
        """The STIX pattern for one IOC, or None when its type or value has none."""
        t = (ioc_type or "").lower()
        v = defang(trim_edges(str(value or "")))
        if not v:
            return None
        if t in _STIX_IP_TYPES:
            try:
                addr = ipaddress.ip_address(v)
            except ValueError:
                return None
            path = f"ipv{addr.version}-addr:value"
            v = str(addr)
        elif t in _STIX_HASH_TYPES:
            path = _STIX_HASH_PATHS.get(len(v)) if _HEX.fullmatch(v) else None
            v = v.lower()
        elif t == "domain":
            path = "domain-name:value" if _DOMAIN.fullmatch(v) else None
        elif t == "url":
            try:
                parts = urlsplit(v)
            except ValueError:  # e.g. an unbalanced IPv6 bracket
                return None
            path = "url:value" if parts.scheme and parts.netloc else None
        elif t == "email":
            path = "email-addr:value" if _EMAIL.fullmatch(v) else None
        elif t == "file_name":
            path = "file:name"
        else:
            path = None
        if path is None:
            return None
        # STIX string literals escape backslash and single quote.
        literal = v.replace("\\", "\\\\").replace("'", "\\'")
        return f"[{path} = '{literal}']"
