"""Keep each confirmed indicator's sighting in OpenCTI equal to Vigil's totals (#7247).

One function, ``reconcile``, run on the daemon scheduler: the only path that
writes a sighting (epic #6953, decision 7). With ``write_as`` blank or OpenCTI
unset it does nothing. Otherwise it reads ``figures()`` for every STIX id that
is confirmed on a case or already has a row, and acts only on an id whose
figures differ from what was last written, or whose last attempt failed. A tick
with nothing changed makes no OpenCTI call.

Acting finds the indicator, then the sighting from it to the ``write_as``
organization (both ends fixed: no other sighting is read or touched), creates
it when missing and patches it to the totals, which also corrects a merge
OpenCTI made or an answer that was lost. A count of 0 deletes it. Each create,
patch and delete is an intent then an outcome on the trail; with no intent, no
call. A failure is stored on the row as its kind and retried next tick.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, Optional

from sqlalchemy import select

from core.audit import outside, trail
from core.federation.error_kind import kind_of
from core.storage.models import CaseIndicatorConfirmation, OpenCTISighting
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

# Daemon writers with no signed-in caller (as elastic_alert_sync builds it).
ACTOR = (None, "system", None)
# Row errors beside kind_of()'s kinds.
MISSING = "missing"  # the configured server lacks the indicator
UNRECORDED = "unrecorded"  # the trail would not take the intent


def _iso(value: Optional[str]) -> Optional[str]:
    # figures() answers naive UTC; OpenCTI wants a zone.
    return value and (value if value.endswith("Z") or "+" in value else value + "Z")


def _store(stix_id: str, **fields: Any) -> None:
    with unit_of_work() as session:
        row = session.get(OpenCTISighting, stix_id) or OpenCTISighting(stix_id=stix_id)
        for key, value in fields.items():
            setattr(row, key, value)
        session.add(row)


def _drop(stix_id: str) -> None:
    with unit_of_work() as session:
        if row := session.get(OpenCTISighting, stix_id):
            session.delete(row)


async def _effect(op: str, stix_id: str, org: str, count: int, call) -> Any:
    """One intent, the call, one outcome. Raises when the call does, or
    ``_Unrecorded`` when no intent was committed (and no call made)."""
    try:
        seq = outside.commit_intent(
            ACTOR,
            outside.OPENCTI_SIGHTING_INTENT,
            op=op,
            stix_id=stix_id,
            organization=org,
            count=count,
        )
    except Exception as exc:
        logger.warning("OpenCTI sighting %s of %s not attempted: %s", op, stix_id, exc)
        raise _Unrecorded() from exc
    result, outcome = None, trail.OUTCOME_DONE
    try:
        result = await call()
    except BaseException as exc:  # a cancelled call is not done
        outcome = (
            outside.REFUSED_REMOTELY if kind_of(exc) == "auth" else trail.OUTCOME_FAILED
        )
        raise
    finally:
        if seq is not None:
            outside.commit_outcome(
                ACTOR,
                outside.OPENCTI_SIGHTING_OUTCOME,
                intent=seq,
                outcome=outcome,
                op=op,
                stix_id=stix_id,
                organization=org,
                count=count,
            )
    return result


class _Unrecorded(Exception):
    pass


def _due(row: Optional[OpenCTISighting], org: str, f: Dict[str, Any]) -> bool:
    """Whether the id needs acting on: never a stale-organization row's figures."""
    if row is None or row.organization != org:
        return f["count"] > 0
    if row.error:
        return True
    return (row.count, row.first_seen, row.last_seen) != (
        f["count"],
        f["first_seen"],
        f["last_seen"],
    )


async def _one(service, org: str, org_ids: Dict[str, Optional[str]], stix_id, row, f):
    count, first, last = f["count"], _iso(f["first_seen"]), _iso(f["last_seen"])
    mine = row is not None and row.organization == org
    if count == 0 and not (mine and row.sighting_id):
        _drop(stix_id)  # nothing Vigil knows it wrote: no call
        return
    written = dict(
        organization=org,
        count=f["count"],
        first_seen=f["first_seen"],
        last_seen=f["last_seen"],
    )
    try:
        indicator = await service.indicator_id(stix_id)
        if indicator is None:
            if count == 0:
                _drop(stix_id)
            else:
                _store(stix_id, organization=org, error=MISSING, **_kept(row, mine))
            return
        # Looked up, never created, until a sighting has to be made.
        if "id" not in org_ids:
            org_ids["id"] = await service.organization_id(org)
        org_id = org_ids["id"]
        sighting = await service.sighting(indicator, org_id) if org_id else None
        if count == 0:
            if sighting:
                await _effect(
                    "delete",
                    stix_id,
                    org,
                    0,
                    lambda: service.delete_sighting(sighting),
                )
            _drop(stix_id)
            return
        if sighting is None:

            async def create():
                org_ids["id"] = org_ids["id"] or await service.organization(org)
                return await service.add_sighting(
                    indicator, org_ids["id"], count, first, last
                )

            sighting, carried = await _effect("create", stix_id, org, count, create)
            # OpenCTI merged it into one it holds (a lost answer, say): set it right.
            if carried != count:
                await _patch(service, sighting, stix_id, org, count, first, last)
        else:
            await _patch(service, sighting, stix_id, org, count, first, last)
    except _Unrecorded:
        _store(stix_id, organization=org, error=UNRECORDED, **_kept(row, mine))
        return
    except Exception as exc:
        logger.warning("OpenCTI sighting of %s not written: %s", stix_id, exc)
        _store(stix_id, organization=org, error=kind_of(exc), **_kept(row, mine))
        return
    _store(stix_id, sighting_id=sighting, written_at=utcnow(), error=None, **written)


async def _patch(service, sighting, stix_id, org, count, first, last) -> None:
    await _effect(
        "patch",
        stix_id,
        org,
        count,
        lambda: service.patch_sighting(sighting, count, first, last),
    )


def _kept(row: Optional[OpenCTISighting], mine: bool) -> Dict[str, Any]:
    """On a failure, the last written state stays; a stale organization's is cleared."""
    if mine:
        return {}
    return dict(
        sighting_id=None, count=None, first_seen=None, last_seen=None, written_at=None
    )


async def _reconcile() -> int:
    from core.cases.indicator_confirmations import figures
    from core.cases.opencti_send import write_as
    from core.integrations.opencti.client import configured_service

    org = write_as()
    if not org:
        return 0
    service, _ = configured_service()
    if service is None:
        return 0
    with unit_of_work() as session:
        rows = {
            r.stix_id: r for r in session.execute(select(OpenCTISighting)).scalars()
        }
        for r in rows.values():
            session.expunge(r)
        confirmed = set(
            session.execute(
                select(CaseIndicatorConfirmation.stix_id).distinct()
            ).scalars()
        )
    totals = figures(confirmed | set(rows))
    due = [s for s, f in totals.items() if _due(rows.get(s), org, f)]
    # A stale-organization row with nothing to write: forgotten, its sighting left.
    for s, f in totals.items():
        row = rows.get(s)
        if row is not None and row.organization != org and f["count"] == 0:
            _drop(s)
    org_ids: Dict[str, Optional[str]] = {}
    try:
        for stix_id in due:
            await _one(
                service, org, org_ids, stix_id, rows.get(stix_id), totals[stix_id]
            )
    finally:
        await service.close()
    return len(due)


def reconcile() -> int:
    """One tick; how many indicators it acted on. Sync, for ``asyncio.to_thread``."""
    return asyncio.run(_reconcile())
