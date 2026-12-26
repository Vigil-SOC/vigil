"""Other cases and findings holding one entity (#7127, epic #6988 decision 7).

A person who reads pseudonyms clicks one to see where "the same user again" shows
up. The pseudonym is resolved against the record it was seen in
(``Resolver.entity``), so nothing is indexed install-wide: the matches are found
with the indexes findings and cases already have, then checked against each
record's own entity context so a substring hit is not a match. Only what the
caller may read comes back, and the real value never does.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from sqlalchemy import exists, select

from core.auth.permissions import case_read_clause
from core.cases.case_brief import linked_values
from core.memory.entity_keys import entity_key
from core.storage.connection import get_db_manager
from core.storage.defang import defang
from core.storage.entity_context import context_candidates
from core.storage.models import Case, Finding, SharedIOC, case_findings
from core.storage.service import _finding_filters
from core.storage.shared_ioc_repository import (
    fold_key,
    make_key,
    marked_keys,
    split_key,
)

PIVOT_CAP = 10
_CHUNK = 200  # rows read per step while looking for matches
_STEPS = 5
# shared_iocs types an entity is indexed under; users and emails are not in it
_INDEXED = {"ip": ("src_ip", "dst_ip", "ip"), "host": ("hostname",)}
# The entity fields hide() knows a real value by.
_FIELD = {"user": "usernames", "host": "hostnames", "email": "emails", "ip": "src_ips"}


def _holds(context: Any, kind: str, key: str) -> bool:
    return any(
        k == kind and entity_key(k, v) == key
        for k, v, _ in context_candidates({"entity_context": context})
    )


def _needle(kind: str, real: str) -> str:
    # DOMAIN\user is stored JSON-escaped: its account part is what text search finds
    return real.rsplit("\\", 1)[-1] if kind == "user" else real


def _scan(session, query, matches, need: int) -> List[Tuple]:
    """Rows of ``query`` whose entity context (last column) passes ``matches``,
    read in steps until ``need`` of them are in hand or the rows run out."""
    out: List[Tuple] = []
    for step in range(_STEPS):
        rows = session.execute(query.offset(step * _CHUNK).limit(_CHUNK)).all()
        out += [r for r in rows if matches(r[-1])]
        if len(rows) < _CHUNK or len(out) >= need:
            break
    return out


def pivot(
    kind: str,
    real: str,
    key: str,
    case_id: str = "",
    finding_id: str = "",
) -> Tuple[Dict[str, Any], List[Any]]:
    """``(body, known)``: the other cases and findings holding the entity ``key``
    (of ``kind``, written ``real``), apart from the record asked about, and the
    values the reply edge must hide in them."""
    real = defang(real).strip()  # a title may spell the address as 10[.]20[.]3[.]4
    filters = _finding_filters(search_query=_needle(kind, real))
    held = lambda ec: _holds(ec, kind, key)  # noqa: E731
    context = Finding.entity_context.op("-")("source_evidence")
    # A finding on a case the caller may not read is not theirs to be pointed at.
    walled = exists(
        select(1)
        .select_from(case_findings.join(Case, Case.case_id == case_findings.c.case_id))
        .where(case_findings.c.finding_id == Finding.finding_id, ~case_read_clause())
    )
    # Nothing of the record asked about: a case's own alerts, an alert's own cases.
    own_findings = select(case_findings.c.finding_id).where(
        case_findings.c.case_id == case_id
    )
    own_cases = select(case_findings.c.case_id).where(
        case_findings.c.finding_id == finding_id
    )
    with get_db_manager().session_scope() as session:
        found = select(
            Finding.finding_id,
            Finding.title,
            Finding.severity,
            Finding.timestamp,
            context,
        ).where(
            *filters,
            Finding.finding_id != finding_id,
            Finding.finding_id.not_in(own_findings),
            ~walled,
        )
        findings = _scan(
            session,
            found.order_by(Finding.timestamp.desc().nullslast(), Finding.finding_id),
            held,
            PIVOT_CAP + 1,
        )
        cases: Dict[str, Tuple] = {}
        via_findings = (
            select(
                Case.case_id,
                Case.title,
                Case.status,
                Case.priority,
                Case.updated_at,
                context,
            )
            .join(case_findings, case_findings.c.case_id == Case.case_id)
            .join(Finding, Finding.finding_id == case_findings.c.finding_id)
            .where(
                *filters,
                case_read_clause(),
                Case.case_id != case_id,
                Case.case_id.not_in(own_cases),
            )
            .order_by(Case.updated_at.desc(), Case.case_id)
        )
        for row in _scan(session, via_findings, held, 10 * PIVOT_CAP):
            cases.setdefault(row[0], row[:5])
        # An address or host a case holds as an indicator, in no alert of it.
        pairs = [
            split_key(k) for t in _INDEXED.get(kind, ()) if (k := make_key(t, real))
        ]
        if pairs:
            by_indicator = (
                select(
                    Case.case_id,
                    Case.title,
                    Case.status,
                    Case.priority,
                    Case.updated_at,
                    SharedIOC.ioc_type,
                    SharedIOC.value,
                )
                .join(SharedIOC, SharedIOC.case_id == Case.case_id)
                .where(
                    SharedIOC.value.in_({v for _, v in pairs}),
                    SharedIOC.ioc_type.in_({t for t, _ in pairs}),
                    case_read_clause(),
                    Case.case_id != case_id,
                    Case.case_id.not_in(own_cases),
                )
                .order_by(Case.updated_at.desc(), Case.case_id)
                .limit(_CHUNK)
            )
            rows = session.execute(by_indicator).all()
            marked = marked_keys(session, {r[0] for r in rows})
            for row in rows:
                if fold_key(f"{row[5]}:{row[6]}") not in marked.get(row[0], set()):
                    cases.setdefault(row[0], row[:5])
        ordered = sorted(
            cases.values(), key=lambda r: (r[4] is None, r[4]), reverse=True
        )

    def stamp(value: Any):
        return value.isoformat() if value is not None else None

    body = {
        "cases": [
            {
                "case_id": r[0],
                "title": r[1],
                "status": r[2],
                "priority": r[3],
                "updated_at": stamp(r[4]),
            }
            for r in ordered[:PIVOT_CAP]
        ],
        "findings": [
            {
                "finding_id": r[0],
                "title": r[1],
                "severity": r[2],
                "timestamp": stamp(r[3]),
            }
            for r in findings[:PIVOT_CAP]
        ],
        "has_more": len(ordered) > PIVOT_CAP or len(findings) > PIVOT_CAP,
    }
    # Known to the reply edge: the entity itself, each finding's own values, and the
    # alerts of each case listed, so a title that names them in prose is hidden.
    known: List[Any] = [{_FIELD.get(kind, "usernames"): [real]}]
    known += [r[4] for r in findings[:PIVOT_CAP]]
    known += linked_values([r["case_id"] for r in body["cases"]])
    return body, known
