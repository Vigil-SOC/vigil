"""Feed indicators confirmed as really seen on a case, and their figures (#6969).

A confirmation is one explicit act on one indicator in one case, by a person
on the case page or an agent through ``confirm_case_indicator``: never a
case's outcome. Only the OpenCTI feed's indicators are offered, as only it
will have a writer. ``figures`` is the one place the totals are worked out;
the case page reads it, and so does the sighting writer
(``core/cases/opencti_sightings.py``), so it takes no request or console
arguments.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from core.auth.hidden_identities import hidden_flag
from core.cases import case_trail
from core.cases.case_records_service import case_to_read, case_to_write
from core.cases.opencti_send import write_as
from core.memory.offered import _RESTRICTED_CASE
from core.storage.models import (
    Case,
    CaseIndicatorConfirmation,
    Finding,
    OpenCTISighting,
    case_findings,
)
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

# The OpenCTI feed's label on threat_indicators.source (its integration id).
OPENCTI_SOURCE = "opencti"
PERSON, AGENT = "person", "agent"
CONFIRM = "case.indicator.confirm"
WITHDRAW = "case.indicator.withdraw"


class NotOffered(ValueError):
    """The indicator is not among the case's matches."""


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def restricted(case: Case) -> bool:
    """Whether the case names any reader: it is then left out of every figure."""
    return bool(case.reader_principal_ids) or bool(case.reader_team_ids)


def offered(case_id: str, session: Optional[Session] = None) -> List[Dict[str, Any]]:
    """The OpenCTI indicators the case's findings matched, one per STIX id.

    Read from each finding's stored hit ``feeds``, captured at match time; a
    finding enriched before ``feeds`` existed offers nothing.
    """
    with unit_of_work(session) as session:
        stored = session.execute(
            select(Finding.ai_enrichment)
            .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
            .where(case_findings.c.case_id == case_id)
        ).scalars()
        out: Dict[str, Dict[str, Any]] = {}
        for enrichment in stored:
            hits = ((enrichment or {}).get("enrichment") or {}).get("threat_indicators")
            for hit in hits.values() if isinstance(hits, dict) else ():
                feeds = hit.get("feeds") if isinstance(hit, dict) else None
                for feed in feeds if isinstance(feeds, list) else ():
                    if (
                        not isinstance(feed, dict)
                        or feed.get("source") != OPENCTI_SOURCE
                    ):
                        continue
                    if not (stix_id := feed.get("stix_id")):
                        continue
                    out.setdefault(
                        stix_id,
                        {
                            "stix_id": stix_id,
                            "source": OPENCTI_SOURCE,
                            "pattern": feed.get("pattern"),
                            "indicator_type": hit.get("indicator_type"),
                            "value": hit.get("indicator_value"),
                        },
                    )
        return sorted(out.values(), key=lambda i: (str(i["value"]), i["stix_id"]))


def move_confirmations(session: Session, source_id: str, target_id: str) -> None:
    """A merge carries the source's confirmations to the target with its
    findings; one the target already holds is dropped, not duplicated."""
    rows = (
        session.execute(
            select(CaseIndicatorConfirmation).where(
                CaseIndicatorConfirmation.case_id.in_([source_id, target_id])
            )
        )
        .scalars()
        .all()
    )
    held = {r.stix_id for r in rows if r.case_id == target_id}
    for r in rows:
        if r.case_id != source_id:
            continue
        if r.stix_id in held:
            session.delete(r)
        else:
            r.case_id = target_id


def _held(session: Session, case_id: str, stix_id: str):
    return session.execute(
        select(CaseIndicatorConfirmation).where(
            CaseIndicatorConfirmation.case_id == case_id,
            CaseIndicatorConfirmation.stix_id == stix_id,
        )
    ).scalar_one_or_none()


def _trail(session, action: str, row: CaseIndicatorConfirmation, by: str) -> None:
    case_trail.append_or_legacy(
        session,
        action=action,
        signed_in=by,
        case_id=row.case_id,
        operator_text=row.value,
        ids=lambda: {
            "stix_id": row.stix_id,
            "source": row.source,
            "indicator_type": row.indicator_type,
            "by_kind": row.confirmed_by_kind,
            **hidden_flag(session),
        },
    )


def confirm(
    session: Session, case_id: str, stix_id: str, *, by: str, kind: str
) -> tuple[CaseIndicatorConfirmation, bool]:
    """Record that the case's match on ``stix_id`` was really seen.

    Returns the row and whether it is new; confirming twice changes nothing.
    A STIX id the case did not match is ``NotOffered``. The case is taken
    through the gate (#6963), so two confirms of one indicator queue; another
    write holding it past its wait raises ``CaseBusy``.
    """
    case_to_write(session, case_id)
    if (row := _held(session, case_id, stix_id)) is not None:
        return row, False
    match = next(
        (i for i in offered(case_id, session) if i["stix_id"] == stix_id), None
    )
    if match is None:
        raise NotOffered(f"{stix_id} is not an OpenCTI indicator this case matched")
    row = CaseIndicatorConfirmation(
        case_id=case_id,
        source=match["source"],
        stix_id=stix_id,
        pattern=match["pattern"],
        indicator_type=match["indicator_type"] or "unknown",
        value=match["value"] or "",
        confirmed_by=by,
        confirmed_by_kind=kind,
        confirmed_at=utcnow(),
    )
    session.add(row)
    session.flush()
    _trail(session, CONFIRM, row, by)
    return row, True


def withdraw(session: Session, case_id: str, stix_id: str, *, by: str) -> bool:
    """Delete the confirmation; whether there was one.

    Refuses a STIX id the case neither matched nor holds a confirmation for: one
    whose finding has since left the case can still be withdrawn.
    """
    case_to_write(session, case_id)
    row = _held(session, case_id, stix_id)
    if row is None:
        if not any(i["stix_id"] == stix_id for i in offered(case_id, session)):
            raise NotOffered(f"{stix_id} is not an OpenCTI indicator this case matched")
        return False
    _trail(session, WITHDRAW, row, by)
    session.delete(row)
    session.flush()
    return True


# Each confirmed (stix_id, finding) whose stored hit names the indicator, on a
# case that is not restricted. A finding also in any restricted case is left
# out (that covers a confirmation on a restricted case: its findings are in it).
_COUNTED = f"""
SELECT DISTINCT c.stix_id, f.finding_id, f.timestamp
FROM case_indicator_confirmations AS c
JOIN case_findings AS cf ON cf.case_id = c.case_id
JOIN findings AS f ON f.finding_id = cf.finding_id
WHERE c.stix_id = ANY(:ids)
  AND NOT EXISTS (
      SELECT 1 FROM case_findings AS rcf
      JOIN cases AS rc ON rc.case_id = rcf.case_id
      WHERE rcf.finding_id = f.finding_id AND {_RESTRICTED_CASE})
  AND EXISTS (
      SELECT 1
      FROM jsonb_each(
               CASE WHEN jsonb_typeof(f.ai_enrichment->'enrichment'->'threat_indicators') = 'object'
                    THEN f.ai_enrichment->'enrichment'->'threat_indicators'
                    ELSE '{{}}'::jsonb END) AS h,
           jsonb_array_elements(
               CASE WHEN jsonb_typeof(h.value->'feeds') = 'array'
                    THEN h.value->'feeds' ELSE '[]'::jsonb END) AS fe
      WHERE fe->>'stix_id' = c.stix_id AND fe->>'source' = c.source)
"""


def figures(
    stix_ids: Iterable[str], session: Optional[Session] = None
) -> Dict[str, Dict[str, Any]]:
    """The totals Vigil holds for each confirmed indicator (epic #6953, decision 6).

    ``count``: distinct findings with a ``timestamp`` across every unrestricted
    case confirming it whose stored hit carries the STIX id; a finding in two
    cases counts once. ``first_seen``/``last_seen``: the earliest and latest of
    those timestamps. ``no_time``: findings left out for having none. An id
    with nothing counted answers count 0 and no dates.
    """
    ids = sorted({s for s in stix_ids if s})
    out = {
        s: {"count": 0, "first_seen": None, "last_seen": None, "no_time": 0}
        for s in ids
    }
    if not ids:
        return out
    with unit_of_work(session) as session:
        rows = session.execute(text(_COUNTED), {"ids": ids}).all()
    times: Dict[str, List[datetime]] = {}
    for stix_id, _finding_id, ts in rows:
        if ts is None:
            out[stix_id]["no_time"] += 1
        else:
            times.setdefault(stix_id, []).append(ts)
    for stix_id, seen in times.items():
        out[stix_id].update(
            count=len(seen), first_seen=_iso(min(seen)), last_seen=_iso(max(seen))
        )
    return out


# Why a sighting was not written, by the error kind its row stores (#7247).
# The one place they are worded; upstream text is never shown.
NOT_WRITTEN = {
    "auth": "OpenCTI refused the write: the token's role needs Create / Update "
    "knowledge (KNOWLEDGE_KNUPDATE), and Delete knowledge "
    "(KNOWLEDGE_KNUPDATE_KNDELETE) to remove one",
    "network": "OpenCTI did not answer",
    "upstream": "OpenCTI failed while writing it",
    "quota": "OpenCTI asked Vigil to slow down",
    "config": "the OpenCTI connection is not set up correctly",
    "missing": "not on the configured server",
    "unrecorded": "the audit trail would not take the entry, so nothing was sent",
}


def _sighting(
    row: Optional[OpenCTISighting], org: str, counted: Optional[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    """The sighting state the case page shows; None when there is nothing to say."""
    if row is not None and row.organization == org:
        if row.error:
            reason = NOT_WRITTEN.get(row.error, "OpenCTI did not take the write")
            return {"state": "not_written", "reason": reason}
        if row.sighting_id:
            return {
                "state": "written",
                "count": row.count,
                "written_at": _iso(row.written_at),
            }
    if counted and counted["count"] > 0:
        return {"state": "pending"}
    return None


def listing(session: Session, case_id: str) -> Dict[str, Any]:
    """What the case page and close dialog show: each offered indicator, plus any
    confirmation whose match has left the case, with its state and figures."""
    case = case_to_read(session, case_id)
    held = {
        r.stix_id: r
        for r in session.execute(
            select(CaseIndicatorConfirmation).where(
                CaseIndicatorConfirmation.case_id == case_id
            )
        ).scalars()
    }
    items = {i["stix_id"]: {**i, "offered": True} for i in offered(case_id, session)}
    for stix_id, r in held.items():
        items.setdefault(
            stix_id,
            {
                "stix_id": stix_id,
                "source": r.source,
                "pattern": r.pattern,
                "indicator_type": r.indicator_type,
                "value": r.value,
                "offered": False,
            },
        )
    counted = figures(held, session)
    # Shown only while Vigil writes: blank write_as, nothing.
    org = write_as()
    rows = (
        {
            r.stix_id: r
            for r in session.execute(
                select(OpenCTISighting).where(OpenCTISighting.stix_id.in_(list(items)))
            ).scalars()
        }
        if org and items
        else {}
    )
    for stix_id, item in items.items():
        r = held.get(stix_id)
        item.update(
            confirmed=r is not None,
            confirmed_by=r.confirmed_by if r else None,
            confirmed_by_kind=r.confirmed_by_kind if r else None,
            confirmed_at=_iso(r.confirmed_at) if r else None,
            figures=counted.get(stix_id),
            sighting=(
                _sighting(rows.get(stix_id), org, counted.get(stix_id))
                if org and (r is not None or stix_id in rows)
                else None
            ),
        )
    return {
        "restricted": restricted(case),
        "indicators": sorted(
            items.values(), key=lambda i: (str(i["value"]), i["stix_id"])
        ),
    }
