"""Repository for ``ip_exclusions`` and the SQL predicate that applies them to
``findings``.

The predicate lives here, in the storage tier, because the findings queries in
``core.storage.service`` apply it and storage may not import a capability
domain. Validation and the rules about *when* an exclusion applies are in
``core.findings.exclusions``. Operates on a caller-provided ``Session``; it
never opens, commits or closes one.
"""

import hashlib
from collections.abc import Sequence
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from sqlalchemy import (
    ColumnElement,
    Text,
    and_,
    case,
    cast,
    distinct,
    exists,
    false,
    func,
    or_,
    select,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session, aliased

from core.storage.models import Finding, IpExclusion

# How a findings query treats findings that match an active exclusion.
EXCLUSION_VIEWS = ("include", "hide", "only")

# Two-argument advisory lock namespace ("vEXC") so exclusion creation cannot
# collide with single-argument 64-bit locks (trail._LOCK, upgrade.LOCK_KEY).
_EXCLUSION_LOCK_NS = 0x7645_5843


def _utc_now():
    return func.timezone("UTC", func.now())


def active_clause() -> ColumnElement[bool]:
    """SQL: unremoved and not yet expired (naive UTC)."""
    return and_(
        IpExclusion.removed_at.is_(None),
        or_(
            IpExclusion.expires_at.is_(None),
            IpExclusion.expires_at > _utc_now(),
        ),
    )


def expired_clause() -> ColumnElement[bool]:
    """SQL: unremoved row whose end date has passed (naive UTC)."""
    return and_(
        IpExclusion.removed_at.is_(None),
        IpExclusion.expires_at.is_not(None),
        IpExclusion.expires_at <= _utc_now(),
    )


def active_single_keys_subquery():
    """``text[]`` of every active single-key exclusion, evaluated once per query."""
    return (
        select(
            func.coalesce(
                func.array_agg(IpExclusion.entity_keys[1]),
                cast([], ARRAY(Text)),
            )
        )
        .where(active_clause(), func.cardinality(IpExclusion.entity_keys) == 1)
        .scalar_subquery()
    )


def has_active_compound_subquery() -> ColumnElement[bool]:
    """SQL: whether any active exclusion names two or more entity keys."""
    return exists(
        select(1).where(
            active_clause(),
            func.cardinality(IpExclusion.entity_keys) > 1,
        )
    )


def exclusion_view_filter(view: str) -> Optional[ColumnElement[bool]]:
    """WHERE clause for one of :data:`EXCLUSION_VIEWS`; ``None`` means no filter."""
    if view not in EXCLUSION_VIEWS:
        raise ValueError(f"exclusions must be one of {EXCLUSION_VIEWS}; got {view!r}")
    if view == "include":
        return None
    if view == "only":
        # Join in a subquery so Postgres drives idx_finding_entity_keys instead
        # of semi-joining every finding against every active exclusion.
        finding_alias = aliased(Finding)
        return Finding.finding_id.in_(
            select(finding_alias.finding_id)
            .join(
                IpExclusion,
                finding_alias.entity_keys.op("@>")(IpExclusion.entity_keys),
            )
            .where(active_clause())
        )
    # CASE short-circuits avoid touching findings when no exclusion of that
    # shape is active; single-key rows stay on array overlap to preserve #3494's plan.
    single_keys = active_single_keys_subquery()
    single_ok = case(
        (func.cardinality(single_keys) == 0, true()),
        else_=~func.coalesce(Finding.entity_keys.op("&&")(single_keys), false()),
    )
    compound_ok = case(
        (~has_active_compound_subquery(), true()),
        else_=~exists(
            select(1).where(
                active_clause(),
                func.cardinality(IpExclusion.entity_keys) > 1,
                Finding.entity_keys.op("@>")(IpExclusion.entity_keys),
            )
        ),
    )
    return and_(single_ok, compound_ok)


def backfill_exclusion_filter(view: str) -> Optional[ColumnElement[bool]]:
    """Exclusion filter for backfill sweeps.

    When ``view == "hide"``, also skips findings created during an unremoved
    expired exclusion's ``[created_at, expires_at]`` window so expiry never
    triggers a backfill surge. Manually removed exclusions still backfill.
    """
    base = exclusion_view_filter(view)
    if view != "hide":
        return base
    expired_exists = exists(select(1).where(expired_clause()))
    expired_ok = case(
        (~expired_exists, true()),
        else_=~exists(
            select(1).where(
                expired_clause(),
                IpExclusion.created_at <= Finding.created_at,
                Finding.created_at <= IpExclusion.expires_at,
                Finding.entity_keys.op("@>")(IpExclusion.entity_keys),
            )
        ),
    )
    return and_(base, expired_ok)


def count_findings_per_active_exclusion(
    session: Session,
) -> Tuple[Dict[str, int], int]:
    """``({exclusion_id: matching findings}, distinct findings matching any)``.

    Uses bare ``@>`` so ``idx_finding_entity_keys`` serves each active row.
    ROLLUP adds the total as the row whose ``exclusion_id`` is NULL.
    """
    if (
        session.execute(
            select(IpExclusion.exclusion_id).where(active_clause()).limit(1)
        ).first()
        is None
    ):
        return {}, 0
    active = (
        select(
            IpExclusion.exclusion_id.label("exclusion_id"),
            IpExclusion.entity_keys.label("entity_keys"),
        )
        .where(active_clause())
        .subquery()
    )
    rows = session.execute(
        select(active.c.exclusion_id, func.count(distinct(Finding.finding_id)))
        .select_from(
            active.join(
                Finding,
                Finding.entity_keys.op("@>")(active.c.entity_keys),
            )
        )
        .group_by(func.rollup(active.c.exclusion_id))
    ).all()
    per_id = {eid: count for eid, count in rows if eid is not None}
    total = next((count for eid, count in rows if eid is None), 0)
    return per_id, total


def acquire_key_lock(session: Session, canonical_keys: Sequence[str]) -> None:
    """Serialize active-duplicate checks for the same canonical sorted key set."""
    digest = hashlib.sha256(
        b"\x00".join(k.encode("utf-8") for k in canonical_keys)
    ).digest()
    key = int.from_bytes(digest[:4], "big", signed=True)
    session.execute(
        text("SELECT pg_advisory_xact_lock(:ns, :key)"),
        {"ns": _EXCLUSION_LOCK_NS, "key": key},
    )


def list_rows(session: Session, *, include_removed: bool = False) -> List[IpExclusion]:
    """Active and ended rows by default; ``include_removed`` adds manual removals."""
    query = select(IpExclusion).order_by(IpExclusion.created_at.desc())
    if not include_removed:
        query = query.where(IpExclusion.removed_at.is_(None))
    return list(session.execute(query).scalars().all())


def active_row_for_keys(
    session: Session, entity_keys: List[str]
) -> Optional[IpExclusion]:
    return session.execute(
        select(IpExclusion).where(
            IpExclusion.entity_keys == entity_keys,
            active_clause(),
        )
    ).scalar_one_or_none()


def active_exclusions(
    session: Session,
) -> List[Tuple[str, List[str], Optional[datetime]]]:
    return [
        (eid, list(keys), expires_at)
        for eid, keys, expires_at in session.execute(
            select(
                IpExclusion.exclusion_id,
                IpExclusion.entity_keys,
                IpExclusion.expires_at,
            ).where(active_clause())
        ).all()
    ]
