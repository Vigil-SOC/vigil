"""The one rule that follows case merges (#7076).

A merge is a ``merged_into`` ``CaseRelationship`` row (source case, target case,
``created_at``). Its ``case.merge`` audit entry is read only when one of the two
cases is deleted, which takes the row with it; the ``case_merged`` activity is never read. A
person cannot write the row by hand (``add_relationship`` reserves the type), so
every edge here is a merge Vigil made.

Edges are ``{source: [(when, target)]}`` in date order. The callers ask three
things of them: where a run ends up (``follow``), every case merged into one
(``merged_into``), and each merged case's survivor (``homes``).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

from sqlalchemy import text
from sqlalchemy.orm import Session

from core.storage.models import Case, CaseRelationship

MERGED_INTO = "merged_into"
# The trail action ``merge_cases`` writes (``case_trail.MERGE``), defined here so
# storage need not import core.cases.
MERGE_ACTION = "case.merge"

Edges = Dict[str, List[Tuple[datetime, str]]]
# One merge a run followed: (case it was on, when it got there, when the merge left it).
Hop = Tuple[str, datetime, datetime]


def naive(value: Optional[datetime]) -> Optional[datetime]:
    """Naive UTC, so dates from the rows and the audit trail compare."""
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def edges(session: Session) -> Edges:
    """Every merge: the ``merged_into`` rows, and the audit entry of one whose row a deletion took."""
    found: Set[Tuple[str, str, datetime]] = set()
    for source, target, created in session.query(
        CaseRelationship.case_id,
        CaseRelationship.related_case_id,
        CaseRelationship.created_at,
    ).filter(CaseRelationship.relationship_type == MERGED_INTO):
        if (when := naive(created)) is not None:
            found.add((source, target, when))
    logged = [
        (source, target, naive(occurred))
        for source, target, occurred in session.execute(
            text(
                "SELECT payload->>'source_case_id', payload->>'case_id', occurred_at"
                " FROM public.audit_trail WHERE payload->>'action' = :merge"
            ),
            {"merge": MERGE_ACTION},
        )
        if source and target and occurred is not None
    ]
    if logged:
        # The row goes with either case (both ends cascade), so an entry stands in
        # when either end is gone: A into D, D into B, then D deleted loses A's row too.
        alive = {
            case_id
            for (case_id,) in session.query(Case.case_id).filter(
                Case.case_id.in_({end for one in logged for end in one[:2]})
            )
        }
        found.update(one for one in logged if not {one[0], one[1]} <= alive)
    by_source: Edges = {}
    for source, target, when in sorted(found, key=lambda one: one[2]):
        if source != target:
            by_source.setdefault(source, []).append((when, target))
    return by_source


def follow(merges: Edges, case_id: str, started: datetime) -> Tuple[List[Hop], str]:
    """``(hops, home)``: a run goes with the first merge of its case made after it
    started, then with each later merge of the case it is on."""
    hops: List[Hop] = []
    current, start = case_id, started
    while current:
        move = next((m for m in merges.get(current, ()) if m[0] > start), None)
        if move is None:
            break
        hops.append((current, start, move[0]))
        current, start = move[1], move[0]
    return hops, current


def merged_into(merges: Edges, case_id: str) -> Set[str]:
    """Every case merged into this one, through later merges, by any date. The
    cases whose runs can end up here, and whose files it holds."""
    incoming: Dict[str, Set[str]] = {}
    for source, moves in merges.items():
        for _when, target in moves:
            incoming.setdefault(target, set()).add(source)
    found: Set[str] = set()
    stack = [case_id]
    while stack:
        for source in incoming.get(stack.pop(), ()):
            if source not in found and source != case_id:
                found.add(source)
                stack.append(source)
    return found


def homes(merges: Edges) -> Dict[str, str]:
    """Each merged case's surviving case: its last merge's target, followed on."""
    found: Dict[str, str] = {}
    for source in merges:
        current, seen = source, {source}
        while current in merges and (to := merges[current][-1][1]) not in seen:
            seen.add(to)
            current = to
        found[source] = current
    return found
