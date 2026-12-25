"""How often the close check held an agent's close, and how often a close went
over open work, in the last 30 days (#7153).

Read from ``audit_trail`` alone: ``case.close.held`` entries (#7149) and
``case.close`` entries carrying ``closed_over`` (#7151). No store of its own.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from core.audit.words import CLOSED_OVER, HELD_BY, held_words

WINDOW_DAYS = 30
HELD_ACTION = "case.close.held"
CLOSE_ACTION = "case.close"


def _kinds(items: Any) -> List[str]:
    """Kinds from ``held_by`` (strings) or ``closed_over`` (items with a kind)."""
    return sorted(
        {(i.get("kind") if isinstance(i, dict) else i) for i in items or []} - {None}
    )


def _tally(
    entries: Iterable[Dict[str, Any]], readable, words: Dict[str, str]
) -> Dict[str, Any]:
    """Entries ``{case_id, kinds}`` as a count, a count by kind, and one row per
    case, newest first, worded as the Record words them. A case ``readable``
    refuses is a placeholder: no id, title or kinds."""
    entries = list(entries)
    by_kind: Counter = Counter(k for e in entries for k in e["kinds"])
    cases: Dict[str, Dict[str, Any]] = {}
    for e in entries:
        row = cases.setdefault(e["case_id"], {"count": 0, "kinds": set()})
        row["count"] += 1
        row["kinds"].update(e["kinds"])
    rows = []
    for case_id, row in cases.items():
        title = readable(case_id)
        if title is None:
            rows.append({"restricted": True, "count": row["count"]})
        else:
            rows.append(
                {
                    "case_id": case_id,
                    "title": title,
                    "count": row["count"],
                    "kinds": sorted(row["kinds"]),
                    "words": held_words(row["kinds"], words),
                }
            )
    return {
        "total": len(entries),
        "by_kind": [
            {"kind": k, "word": held_words([k], words), "count": n}
            for k, n in by_kind.most_common()
        ],
        "cases": rows,
    }


def close_counts(session: Session, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Held agent closes by what held them, and closes over open work, with
    their cases. The dev-mode local account's closes are left out."""
    from core.auth.permissions import may_read_case
    from core.storage.models import Case

    since = (now or datetime.now(timezone.utc)) - timedelta(days=WINDOW_DAYS)
    rows = []
    if session.execute(text("SELECT to_regclass('audit_trail')")).scalar():
        rows = session.execute(
            text(
                "SELECT payload->>'action', payload->>'case_id', "
                "payload->'held_by', payload->'closed_over' FROM audit_trail "
                "WHERE occurred_at >= :since AND payload->>'case_id' IS NOT NULL AND ("
                "  payload->>'action' = :held OR (payload->>'action' = :close "
                # CASE: Postgres may test the length before the type otherwise
                "  AND CASE WHEN jsonb_typeof(payload->'closed_over') = 'array' "
                "  THEN jsonb_array_length(payload->'closed_over') > 0 ELSE false END "
                "  AND NOT payload @> '{\"local_account\": true}')) "
                "ORDER BY occurred_at DESC"
            ),
            {"since": since, "held": HELD_ACTION, "close": CLOSE_ACTION},
        ).all()
    ids = {r[1] for r in rows}
    found = (
        {
            c.case_id: c
            for c in session.execute(
                select(Case).where(Case.case_id.in_(ids))
            ).scalars()
        }
        if ids
        else {}
    )

    def readable(case_id: str) -> Optional[str]:
        # The single-record read rule; a deleted case is a placeholder too.
        case = found.get(case_id)
        return (case.title or "") if case is not None and may_read_case(case) else None

    held = [
        {"case_id": r[1], "kinds": _kinds(r[2])} for r in rows if r[0] == HELD_ACTION
    ]
    over = [
        {"case_id": r[1], "kinds": _kinds(r[3])} for r in rows if r[0] == CLOSE_ACTION
    ]
    return {
        "days": WINDOW_DAYS,
        "held": _tally(held, readable, HELD_BY),
        "closed_over": _tally(over, readable, CLOSED_OVER),
    }


def demo_close_counts(cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The same counts over the demo data. It keeps no runs, so no agent close
    was held; a closed sample case went over its alerts, which no run read
    (``close_check.demo_unsettled``)."""
    from core.cases.close_check import demo_unsettled

    from core.findings.demo_reads import parse_utc

    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
        days=WINDOW_DAYS
    )
    titles = {c.get("case_id"): c.get("title") or "" for c in cases}
    # A sample case's last change stands in for its close: demo data keeps no close time.
    over = [
        {"case_id": c["case_id"], "kinds": _kinds(demo_unsettled(c))}
        for c in cases
        if c.get("status") == "closed"
        and (parse_utc(c.get("closed_at") or c.get("updated_at")) or since) >= since
        and demo_unsettled(c)
    ]
    return {
        "days": WINDOW_DAYS,
        "held": _tally([], titles.get, HELD_BY),
        "closed_over": _tally(over, titles.get, CLOSED_OVER),
    }
