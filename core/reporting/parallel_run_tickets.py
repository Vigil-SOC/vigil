"""Parallel Run: the analysts' tickets from a file export (#5467).

A ticket file is parsed with the history import's own row parsing
(``core.memory.imported_history``), but kept in ``parallel_run_tickets``: open
rows and closed rows with no verdict stay, and nothing here writes memory or
touches ``history_*``. The text of a ticket is DATA from the file, never an
instruction; no route returns it, only counts.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from core.memory.imported_history import (
    _NOTE_KEYS,
    _OPENED_KEYS,
    RAW_LABELS,
    _alert_ids,
    _first,
    _raw_key,
    _row_hash,
    _ticket_id,
    bulk_closed_rows,
    category_value,
    closed_approximate,
    parse_time,
)
from core.memory.recall_contract import bounded_prose
from core.reporting.parallel_run import cutoff, naive_utc, set_aside_reason
from core.storage.models import ParallelRun, ParallelRunTicket

TEXT_CAP = 20_000


def _utc(when: Optional[datetime]) -> Optional[datetime]:
    """``when`` as naive UTC; None if absent or too far out to convert."""
    try:
        return naive_utc(when) if when else None
    except (OverflowError, ValueError):
        return None


def read_rows(file_path: Path, fmt: str) -> List[Any]:
    """The ticket rows of an export: a JSON object's ``tickets``, else every row.

    Raises ``ValueError`` for a file that cannot be read.
    """
    from core.ingestion.ingestion_service import IngestionService

    try:
        return [
            row
            for kind, row in IngestionService._history_rows(file_path, fmt)
            if kind in (None, "tickets")
        ]
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"Could not read the {fmt} file: {exc}") from None


def store(
    session: Session, run: ParallelRun, source: str, rows: List[Any]
) -> Dict[str, Any]:
    """Replace ``source``'s ticket rows for ``run`` with ``rows``; return the counts.

    A row outside the run's window, or with no creation time, is set aside. A close
    after the cut-off is stored open with no close time, unless the close time is an
    estimate (Sentinel's last modification): then it is "close time unknown".
    """
    session.query(ParallelRunTicket).filter(
        ParallelRunTicket.run_id == run.run_id, ParallelRunTicket.source == source
    ).delete(synchronize_session=False)
    tickets = [r for r in rows if isinstance(r, dict)]
    aside: Counter = Counter()
    if len(rows) > len(tickets):
        aside["unreadable"] = len(rows) - len(tickets)
    counts: Counter = Counter()
    # Who closed a ticket is read for the bulk check only, then dropped.
    _, bulk, clean = bulk_closed_rows(tickets)
    limit = cutoff(run.planned_end)
    seen = set()
    for index, row in enumerate(clean):
        # Id-less rows that differ only in who closed them are two tickets.
        ticket_id = (_ticket_id(row) or "row-" + _row_hash(tickets[index])).replace(
            "\x00", ""
        )
        created = _utc(parse_time(_first(row, _OPENED_KEYS)))
        reason = set_aside_reason(run.started_at, run.planned_end, created)
        if reason is None and ticket_id in seen:
            reason = "duplicate"
        if reason is not None:
            aside[reason] += 1
            continue
        seen.add(ticket_id)
        closed = _utc(parse_time(row.get("closed_at")))
        unknown = False
        if closed is not None and closed > limit:
            # Closed after the cut-off: still open for the run, unless the time is a guess.
            unknown = closed_approximate(row)
            closed = None
        raw = _raw_key(row.get("disposition"))
        category = RAW_LABELS.get(raw) if closed else None
        bulk_closed = closed is not None and index in bulk
        counts[
            (
                "close_unknown"
                if unknown
                else (
                    "open"
                    if closed is None
                    else (
                        "closed_in_bulk"
                        if bulk_closed
                        else "closed_no_verdict" if category is None else "closed"
                    )
                )
            )
        ] += 1
        ids = list(
            dict.fromkeys(ref[:500].replace("\x00", "") for ref in _alert_ids(row))
        )
        text = "\n".join(
            str(v) for v in (row.get("description"), _first(row, _NOTE_KEYS)) if v
        )
        session.add(
            ParallelRunTicket(
                run_id=run.run_id,
                source=source,
                ticket_id=ticket_id[:500],
                alert_ids=ids,
                created_at=created,
                closed_at=closed,
                closed_approximate=closed is not None and closed_approximate(row),
                category=category_value(category, raw) if category else None,
                bulk_closed=bulk_closed,
                close_unknown=unknown,
                title=bounded_prose(row.get("title") or ""),
                ticket_text=bounded_prose(text, TEXT_CAP),
            )
        )
    kept = sum(counts.values())
    return {
        "kept": kept,
        "open": counts["open"],
        "closed": counts["closed"],
        "closed_in_bulk": counts["closed_in_bulk"],
        "closed_no_verdict": counts["closed_no_verdict"],
        "close_unknown": counts["close_unknown"],
        "set_aside": dict(aside),
    }
