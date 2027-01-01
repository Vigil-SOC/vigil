"""Analyst exclusions: which findings the console queue hides, which a hunt or
investigation may not start from, and which the daemon stores but does not
triage or open a detection for.

An exclusion never touches a finding. It matches a conjunction of canonical
Entity Keys (either a single ``ip:`` address or 2-8 distinct keys from the 13
types extracted from ``findings.entity_context``), with an optional naive-UTC
``expires_at``. Rows and SQL predicates live in
``core.storage.ip_exclusion_repository``.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from sqlalchemy import Text, event, func, literal, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session

from core.audit import trail
from core.auth import trail_events
from core.auth.permissions import case_read_clause
from core.cases.closure import REAL_CATEGORIES, person_concluded
from core.memory.entity_keys import entity_key
from core.storage import ip_exclusion_repository as repo
from core.storage.defang import trim_edges
from core.storage.entity_context import CONTEXT_LISTS, CONTEXT_SCALARS
from core.storage.ip_address import FINDING_IP_KEYS, normalize_ip
from core.storage.ip_exclusion_repository import EXCLUSION_VIEWS
from core.storage.models import (
    Case,
    CaseClosureInfo,
    Finding,
    IpExclusion,
    case_findings,
)
from core.storage.models.exclusion import EXCLUSION_ORIGINS
from core.storage.schemas.base import _iso_utc
from core.time import utcnow

__all__ = [
    "ALLOWED_ENTITY_TYPES",
    "EXCLUSION_VIEWS",
    "FINDING_IP_KEYS",
    "MAX_ENTITY_KEYS",
    "ActiveExclusion",
    "ExclusionConflict",
    "ExclusionError",
    "cached_active_exclusions",
    "cached_active_ips",
    "create_exclusion",
    "current_active_exclusions",
    "current_active_ips",
    "excluded_ips_of",
    "finding_entity_keys_of",
    "finding_ips",
    "invalidate_cache",
    "list_exclusions_with_total",
    "matching_exclusions",
    "normalize_exclusion_keys",
    "normalize_ip",
    "preview_exclusion",
    "remove_exclusion",
]

logger = logging.getLogger(__name__)

MAX_REASON_LENGTH = 2000
MAX_ENTITY_KEYS = 8
PREVIEW_DEFAULT_DAYS = 30
PREVIEW_MIN_DAYS = 1
PREVIEW_MAX_DAYS = 90
PREVIEW_CASE_SAMPLE_LIMIT = 5

# Exactly the 13 entity types extracted from findings.entity_context
# (excludes aws_key, which findings do not carry).
ALLOWED_ENTITY_TYPES: FrozenSet[str] = frozenset(
    {
        "ip",
        "host",
        "user",
        "domain",
        "process",
        "hash",
        "url",
        "email",
        "agent",
        "arn",
        "gcp_resource",
        "azure_resource",
        "workload",
    }
)

_NON_IP_CONTEXT_FIELDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = tuple(
    (kind, names) for kind, names, _ in CONTEXT_LISTS if kind != "ip"
) + tuple((kind, (name,)) for kind, name, _ in CONTEXT_SCALARS if kind != "ip")

_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ExclusionError(ValueError):
    """A request the exclusion store refuses; the message is user-facing."""


class ExclusionConflict(ExclusionError):
    """An active exclusion already exists for the same entity keys."""


@dataclass(frozen=True)
class ActiveExclusion:
    exclusion_id: str
    entity_keys: Tuple[str, ...]
    expires_at: Optional[datetime] = None

    @property
    def single_ip(self) -> Optional[str]:
        if len(self.entity_keys) == 1 and self.entity_keys[0].startswith("ip:"):
            return self.entity_keys[0][3:]
        return None


def finding_ips(entity_context: Any) -> FrozenSet[str]:
    """Every normalized address a finding names in its entity IP fields."""
    if not isinstance(entity_context, Mapping):
        return frozenset()
    found = set()
    for key in FINDING_IP_KEYS:
        value = entity_context.get(key)
        for item in value if isinstance(value, (list, tuple)) else [value]:
            ip = normalize_ip(item)
            if ip:
                found.add(ip)
    return frozenset(found)


def finding_entity_keys_of(entity_context: Any) -> FrozenSet[str]:
    """Every Entity Key a finding carries, mirroring SQL ``public.finding_entity_keys``.

    Takes the union across all ``FINDING_IP_KEYS`` and all non-IP fields in
    ``CONTEXT_LISTS`` / ``CONTEXT_SCALARS`` (including aliases).
    """
    if not isinstance(entity_context, Mapping):
        return frozenset()
    found = set()
    for key in FINDING_IP_KEYS:
        value = entity_context.get(key)
        items = value if isinstance(value, (list, tuple)) else [value]
        for item in items:
            if isinstance(item, str):
                minted = entity_key("ip", item)
                if minted:
                    canon = normalize_ip(minted[3:])
                    found.add(f"ip:{canon}" if canon else minted)
    for kind, names in _NON_IP_CONTEXT_FIELDS:
        for name in names:
            value = entity_context.get(name)
            items = value if isinstance(value, (list, tuple)) else [value]
            for item in items:
                if isinstance(item, str):
                    minted = entity_key(kind, item)
                    if minted:
                        found.add(minted)
    return frozenset(found)


def normalize_exclusion_keys(raw_keys: Any) -> List[str]:
    """Validate, normalize, deduplicate, and sort exclusion Entity Keys.

    Requires either 1 ``ip:`` key or 2 to ``MAX_ENTITY_KEYS`` distinct keys.
    Refuses any single non-IP key (including duplicates collapsing to one key).
    """
    if not isinstance(raw_keys, Sequence) or isinstance(raw_keys, (str, bytes)):
        raise ExclusionError("entity_keys must be a list of type:value strings")
    if not raw_keys:
        raise ExclusionError("At least one entity key is required")
    normalized = set()
    for raw in raw_keys:
        if not isinstance(raw, str):
            raise ExclusionError(f"{raw!r} is not a type:value entity key")
        cleaned = trim_edges(raw)
        kind_raw, sep, val_raw = cleaned.partition(":")
        if not sep:
            raise ExclusionError(f"{raw!r} must use type:value format")
        kind = trim_edges(kind_raw).lower()
        if kind not in ALLOWED_ENTITY_TYPES:
            raise ExclusionError(
                f"Entity key type {kind!r} is not supported; allowed: "
                f"{', '.join(sorted(ALLOWED_ENTITY_TYPES))}"
            )
        if kind == "ip":
            ip = normalize_ip(trim_edges(val_raw))
            if ip is None:
                raise ExclusionError(
                    f"{val_raw!r} is not a single IPv4 or IPv6 address"
                )
            normalized.add(f"ip:{ip}")
        else:
            minted = entity_key(kind, val_raw)
            if not minted:
                raise ExclusionError(f"{raw!r} has an empty value after normalization")
            normalized.add(minted)
    result = sorted(normalized)
    if len(result) > MAX_ENTITY_KEYS:
        raise ExclusionError(
            f"An exclusion may name at most {MAX_ENTITY_KEYS} distinct entity keys"
        )
    if len(result) == 1 and not result[0].startswith("ip:"):
        raise ExclusionError(
            "A single non-IP entity key is not allowed; include at least two distinct keys"
        )
    return result


def _resolve_keys(
    *, entity_keys: Any = None, ip: Any = None
) -> List[str]:
    has_keys = entity_keys is not None
    has_ip = ip is not None
    if has_keys and has_ip:
        raise ExclusionError("Provide either entity_keys or ip, not both")
    if not has_keys and not has_ip:
        raise ExclusionError("Provide either entity_keys or ip")
    if has_ip:
        normalized = normalize_ip(ip)
        if normalized is None:
            raise ExclusionError(f"{ip!r} is not a single IPv4 or IPv6 address")
        return [f"ip:{normalized}"]
    return normalize_exclusion_keys(entity_keys)


def _parse_expires_at(value: Any, *, now: datetime) -> Optional[datetime]:
    """Parse optional end date (ISO-8601 datetime or ``YYYY-MM-DD``) to naive UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = (
            value.astimezone(timezone.utc).replace(tzinfo=None)
            if value.tzinfo is not None
            else value
        )
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if _DATE_ONLY.match(text):
            try:
                day = date.fromisoformat(text)
            except ValueError as e:
                raise ExclusionError(f"Invalid expires_at date: {value!r}") from e
            parsed = datetime(day.year, day.month, day.day, 23, 59, 59)
        else:
            iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
            try:
                dt = datetime.fromisoformat(iso)
            except ValueError as e:
                raise ExclusionError(f"Invalid expires_at timestamp: {value!r}") from e
            parsed = (
                dt.astimezone(timezone.utc).replace(tzinfo=None)
                if dt.tzinfo is not None
                else dt
            )
    else:
        raise ExclusionError(f"Invalid expires_at value: {value!r}")
    if parsed <= now:
        raise ExclusionError("expires_at must be in the future")
    return parsed


def _is_live(entry: ActiveExclusion, now: datetime) -> bool:
    return entry.expires_at is None or entry.expires_at > now


def matching_exclusions(
    finding: Mapping[str, Any],
    active: Iterable[ActiveExclusion],
    *,
    now: Optional[datetime] = None,
) -> List[ActiveExclusion]:
    """Live exclusions whose ``entity_keys`` are all present on ``finding``."""
    current = now or utcnow()
    keys = finding_entity_keys_of(finding.get("entity_context"))
    if not keys:
        return []
    matched = [
        entry
        for entry in active
        if _is_live(entry, current) and all(k in keys for k in entry.entity_keys)
    ]
    matched.sort(key=lambda e: (e.entity_keys, e.exclusion_id))
    return matched


def excluded_ips_of(
    finding: Mapping[str, Any],
    active: Iterable[ActiveExclusion | str],
    *,
    now: Optional[datetime] = None,
) -> List[str]:
    """Bare IPs matched by active single-IP exclusions, sorted."""
    current = now or utcnow()
    active_ips = set()
    for item in active:
        if isinstance(item, ActiveExclusion):
            if _is_live(item, current) and item.single_ip is not None:
                active_ips.add(item.single_ip)
        elif isinstance(item, str):
            active_ips.add(item)
    if not active_ips:
        return []
    return sorted(finding_ips(finding.get("entity_context")) & active_ips)


def serialize(
    row: IpExclusion,
    hidden_findings: Optional[int] = None,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    current = now or utcnow()
    expired = (
        row.removed_at is None
        and row.expires_at is not None
        and row.expires_at <= current
    )
    active = row.removed_at is None and not expired
    data: Dict[str, Any] = {
        "exclusion_id": row.exclusion_id,
        "entity_keys": list(row.entity_keys),
        "ip": row.ip,
        "reason": row.reason,
        "origin": row.origin,
        "origin_ref": row.origin_ref,
        "created_by": row.created_by,
        "created_at": _iso_utc(row.created_at) if row.created_at else None,
        "expires_at": _iso_utc(row.expires_at) if row.expires_at else None,
        "removed_at": _iso_utc(row.removed_at) if row.removed_at else None,
        "removed_by": row.removed_by,
        "removal_reason": row.removal_reason,
        "expired": expired,
        "active": active,
    }
    if hidden_findings is not None:
        data["hidden_findings"] = hidden_findings
    return data


def list_exclusions_with_total(
    session: Session, *, include_removed: bool = False
) -> Tuple[List[Dict[str, Any]], int]:
    """Active and ended rows newest first (plus removed when requested), and the
    distinct findings hidden by active exclusions."""
    now = utcnow()
    per_id, total = repo.count_findings_per_active_exclusion(session)
    rows = []
    for row in repo.list_rows(session, include_removed=include_removed):
        is_active = row.removed_at is None and (
            row.expires_at is None or row.expires_at > now
        )
        rows.append(
            serialize(
                row,
                per_id.get(row.exclusion_id, 0) if is_active else None,
                now=now,
            )
        )
    return rows, total


def _clean_reason(reason: Any, *, required: bool) -> Optional[str]:
    text = reason.strip() if isinstance(reason, str) else ""
    if not text:
        if required:
            raise ExclusionError("A reason is required")
        return None
    if len(text) > MAX_REASON_LENGTH:
        raise ExclusionError(f"Reason must be at most {MAX_REASON_LENGTH} characters")
    return text


def create_exclusion(
    session: Session,
    *,
    entity_keys: Any = None,
    ip: Any = None,
    reason: Any,
    created_by: str,
    actor: Optional[str] = None,
    origin: str = "ad_hoc",
    origin_ref: Optional[str] = None,
    expires_at: Any = None,
) -> Dict[str, Any]:
    keys = _resolve_keys(entity_keys=entity_keys, ip=ip)
    if origin not in EXCLUSION_ORIGINS:
        raise ExclusionError(f"origin must be one of {', '.join(EXCLUSION_ORIGINS)}")
    clean_reason = _clean_reason(reason, required=True)
    now = utcnow()
    end_at = _parse_expires_at(expires_at, now=now)

    # Postgres forbids now() in partial unique indexes, so serialize duplicates
    # transactionally under a namespaced advisory lock keyed on sorted keys.
    repo.acquire_key_lock(session, keys)
    if repo.active_row_for_keys(session, keys) is not None:
        raise ExclusionConflict(f"{', '.join(keys)} is already excluded")

    single_ip = keys[0][3:] if len(keys) == 1 and keys[0].startswith("ip:") else None
    row = IpExclusion(
        exclusion_id=f"excl-{uuid.uuid4().hex[:16]}",
        entity_keys=keys,
        ip=single_ip,
        reason=clean_reason,
        origin=origin,
        origin_ref=str(origin_ref)[:100] if origin_ref else None,
        created_by=created_by,
        created_at=now,
        expires_at=end_at,
    )
    session.add(row)
    session.flush()
    trail_events.record(
        session,
        trail.ACTION_FINDING_EXCLUSION_CREATED,
        actor=actor or created_by,
        exclusion_id=row.exclusion_id,
        entity_keys=list(row.entity_keys),
        reason=row.reason,
        origin=row.origin,
        origin_ref=row.origin_ref,
        case_id=row.origin_ref if row.origin == "case" else None,
        expires_at=_iso_utc(row.expires_at) if row.expires_at else None,
    )
    _invalidate_on_commit(session)
    logger.info(
        "Exclusion %s added for %s by %s",
        row.exclusion_id,
        ", ".join(keys),
        created_by,
    )
    return serialize(row, now=now)


def remove_exclusion(
    session: Session,
    exclusion_id: str,
    *,
    removed_by: str,
    actor: Optional[str] = None,
    reason: Any = None,
) -> Optional[Dict[str, Any]]:
    """Mark an active exclusion removed; ``None`` when there is no such row.

    Already-removed and already-expired rows are returned unchanged with no
    audit entry, so ``removed_at`` strictly records manual removal.
    """
    row = session.get(IpExclusion, exclusion_id, with_for_update=True)
    if row is None:
        return None
    now = utcnow()
    is_expired = row.expires_at is not None and row.expires_at <= now
    if row.removed_at is None and not is_expired:
        row.removed_at = now
        row.removed_by = removed_by
        row.removal_reason = _clean_reason(reason, required=False)
        session.flush()
        trail_events.record(
            session,
            trail.ACTION_FINDING_EXCLUSION_REMOVED,
            actor=actor or removed_by,
            exclusion_id=row.exclusion_id,
            entity_keys=list(row.entity_keys),
            case_id=row.origin_ref if row.origin == "case" else None,
            removal_reason=row.removal_reason,
        )
        _invalidate_on_commit(session)
        logger.info(
            "Exclusion %s for %s removed by %s",
            exclusion_id,
            ", ".join(row.entity_keys),
            removed_by,
        )
    return serialize(row, now=now)


def preview_exclusion(
    session: Session,
    *,
    entity_keys: Any = None,
    ip: Any = None,
    days: int = PREVIEW_DEFAULT_DAYS,
) -> Dict[str, Any]:
    """Count stored findings and readable person-closed confirmed-attack cases
    an exclusion would have matched over the last ``days`` days."""
    keys = _resolve_keys(entity_keys=entity_keys, ip=ip)
    if not isinstance(days, int) or days < PREVIEW_MIN_DAYS or days > PREVIEW_MAX_DAYS:
        raise ExclusionError(
            f"days must be between {PREVIEW_MIN_DAYS} and {PREVIEW_MAX_DAYS}"
        )
    cutoff = utcnow() - timedelta(days=days)
    keys_param = literal(keys, ARRAY(Text))

    # Bare @> so Postgres uses idx_finding_entity_keys.
    matching_findings = (
        session.execute(
            select(func.count(Finding.finding_id)).where(
                Finding.created_at >= cutoff,
                Finding.entity_keys.op("@>")(keys_param),
            )
        ).scalar()
        or 0
    )

    matching_case_ids = (
        select(case_findings.c.case_id)
        .join(Finding, Finding.finding_id == case_findings.c.finding_id)
        .where(
            Finding.created_at >= cutoff,
            Finding.entity_keys.op("@>")(keys_param),
        )
        .distinct()
        .subquery()
    )
    rows = session.execute(
        select(Case.case_id, Case.title, CaseClosureInfo)
        .join(matching_case_ids, matching_case_ids.c.case_id == Case.case_id)
        .join(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
        .where(
            Case.status == "closed",
            case_read_clause(),
            CaseClosureInfo.closure_category.in_(REAL_CATEGORIES),
        )
        .order_by(CaseClosureInfo.concluded_at.desc(), Case.case_id.asc())
    ).all()

    seen: set[str] = set()
    confirmed: List[Dict[str, Any]] = []
    for case_id, title, closure in rows:
        if case_id in seen or not person_concluded(session, closure):
            continue
        seen.add(case_id)
        confirmed.append(
            {
                "case_id": case_id,
                "title": title or case_id,
                "closure_category": closure.closure_category,
            }
        )

    return {
        "entity_keys": keys,
        "days": days,
        "matching_findings": int(matching_findings),
        "confirmed_attack_case_count": len(confirmed),
        "confirmed_attack_cases": confirmed[:PREVIEW_CASE_SAMPLE_LIMIT],
    }


# Agent seed selection asks per run; a short TTL keeps that from being a query
# per finding while a change still lands within seconds. Expiry is re-checked
# at read/match time so timed exclusions stop matching immediately.
_CACHE_TTL_SECONDS = 15.0
_cache_lock = threading.Lock()
_cache: Optional[Tuple[ActiveExclusion, ...]] = None
_cache_at = 0.0


def invalidate_cache() -> None:
    global _cache
    with _cache_lock:
        _cache = None


def _invalidate_on_commit(session: Session) -> None:
    invalidate_cache()
    event.listen(session, "after_commit", lambda _s: invalidate_cache(), once=True)


def _read_active_exclusions() -> Tuple[ActiveExclusion, ...]:
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        return tuple(
            ActiveExclusion(
                exclusion_id=eid,
                entity_keys=tuple(keys),
                expires_at=expires_at,
            )
            for eid, keys, expires_at in repo.active_exclusions(session)
        )


def _filter_live(
    entries: Tuple[ActiveExclusion, ...],
) -> Tuple[ActiveExclusion, ...]:
    now = utcnow()
    return tuple(entry for entry in entries if _is_live(entry, now))


def _fail_open(e: Exception) -> Tuple[ActiveExclusion, ...]:
    logger.warning("Could not read exclusions; treating none as active: %s", e)
    return ()


def current_active_exclusions() -> Tuple[ActiveExclusion, ...]:
    """Uncached live exclusions for API responses that must match live SQL."""
    try:
        return _filter_live(_read_active_exclusions())
    except Exception as e:  # noqa: BLE001
        return _fail_open(e)


def cached_active_exclusions() -> Tuple[ActiveExclusion, ...]:
    """:func:`current_active_exclusions` behind a short TTL; expiry is enforced
    immediately on return rather than waiting out the TTL."""
    global _cache, _cache_at
    with _cache_lock:
        if _cache is not None and time.monotonic() - _cache_at < _CACHE_TTL_SECONDS:
            return _filter_live(_cache)
    try:
        value = _read_active_exclusions()
    except Exception as e:  # noqa: BLE001
        return _fail_open(e)
    with _cache_lock:
        _cache, _cache_at = value, time.monotonic()
    return _filter_live(value)


def current_active_ips() -> FrozenSet[str]:
    return frozenset(
        ip for entry in current_active_exclusions() if (ip := entry.single_ip)
    )


def cached_active_ips() -> FrozenSet[str]:
    return frozenset(
        ip for entry in cached_active_exclusions() if (ip := entry.single_ip)
    )
