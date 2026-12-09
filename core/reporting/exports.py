"""CSV exports and previews of Vigil's own records: findings, evidence, cases.

Every dataset is read in keyset pages of ``PAGE_SIZE`` rows, each page in its
own short session, so an export has no row cap and holds no transaction open
while the reader downloads. Cells follow one set of rules:

* a float is written with ``repr``, so every digit survives a round trip;
* a time is ISO 8601 in UTC with a ``Z`` (naive columns are UTC already);
* a list of plain values is joined with ``;``, anything nested is JSON;
* text a spreadsheet would run as a formula (a leading ``=``, ``+``, ``-``,
  ``@``, tab or carriage return) gets a leading space, unless it is a number.

Evidence columns come from the normalized evidence records themselves
(core.findings.source_evidence), so a source's own field names lead the
columns, whatever the source is. Nothing here names a product.
"""

from __future__ import annotations

import csv
import io
import itertools
import json
import logging
import math
import re
import threading
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence

from sqlalchemy import and_
from sqlalchemy import case as sql_case
from sqlalchemy import func, or_, select, tuple_

from core.auth.permissions import CaseReader, case_read_clause
from core.cases.case_status import CLOSED
from core.cases.close_time import closed_at, first_activity_at, seconds_since_created
from core.findings.source_evidence import normalize_source_evidence
from core.storage.connection import get_db_manager
from core.storage.ip_exclusion_repository import exclusion_view_filter
from core.storage.models import (
    Case,
    CaseClosureInfo,
    Finding,
    FindingMitrePrediction,
    case_findings,
)
from core.storage.service import finding_state_bucket, finding_state_predicate

logger = logging.getLogger(__name__)

PAGE_SIZE = 1000
PREVIEW_DEFAULT = 50
PREVIEW_MAX = 10_000
START_MAX = 1_000_000_000
# Exports and previews running at once. The rest are told to come back, so a
# few large exports cannot take every request thread or database connection.
EXPORT_SLOTS = 4
BUSY_RETRY_SECONDS = 15
FINDING_STATES = ("open", "dismissed", "resolved")
BOM = "﻿"

# --- Cells -------------------------------------------------------------------

_NUMBER = re.compile(r"[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$")
_FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")


def iso_utc(value: datetime) -> str:
    """ISO 8601 in UTC with a ``Z``; a naive time is taken as UTC already."""
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.isoformat() + "Z"


def _plain(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, Decimal))


def format_value(value: Any) -> str:
    """A value as cell text, before formula defusing (the preview's JSON rows)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value) if math.isfinite(value) else ""
    if isinstance(value, Decimal):
        return str(value) if value.is_finite() else ""
    if isinstance(value, datetime):
        return iso_utc(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (list, tuple)) and all(_plain(item) for item in value):
        return ";".join(format_value(item) for item in value)
    if isinstance(value, (list, tuple, Mapping)):
        return json.dumps(value, default=str, ensure_ascii=False)
    return str(value)


def defuse(text: str) -> str:
    """``text`` that a spreadsheet will show, never run: a formula lead gets a space."""
    if text[:1] in _FORMULA_LEADS and not _NUMBER.match(text):
        return " " + text
    return text


def csv_cell(value: Any) -> str:
    return defuse(format_value(value))


# --- Filters -----------------------------------------------------------------


def score_range(
    min_score: Optional[float], max_score: Optional[float], include_unscored: bool
):
    """The anomaly-score clause, or None. Unscored findings stay unless
    ``include_unscored`` is false, which asks for scored findings only."""
    score = Finding.anomaly_score
    bounds = []
    if min_score is not None:
        bounds.append(score >= min_score)
    if max_score is not None:
        bounds.append(score <= max_score)
    if bounds:
        scored = and_(*bounds)
        return or_(score.is_(None), scored) if include_unscored else scored
    return None if include_unscored else score.isnot(None)


def _naive(value: Optional[datetime]) -> Optional[datetime]:
    if value is None or value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _audit_value(value: Any) -> Any:
    return iso_utc(value) if isinstance(value, datetime) else value


@dataclass(frozen=True)
class FindingFilters:
    """``start``/``end`` bound ``created_at`` as ``[start, end)``."""

    data_source: Optional[str] = None
    severity: Optional[str] = None
    state: Optional[str] = None
    min_anomaly_score: Optional[float] = None
    max_anomaly_score: Optional[float] = None
    include_unscored: bool = True
    start: Optional[datetime] = None
    end: Optional[datetime] = None
    # findings naming an analyst-excluded IP: include, hide or only, as the
    # findings list reads them (core.findings.exclusions)
    exclusions: str = "include"

    def criteria(self) -> list:
        criteria = []
        excluded = exclusion_view_filter(self.exclusions)
        if excluded is not None:
            criteria.append(excluded)
        if self.data_source:
            criteria.append(Finding.data_source == self.data_source)
        if self.severity:
            criteria.append(Finding.severity == self.severity)
        if self.state:
            criteria.append(finding_state_predicate(self.state))
        scores = score_range(
            self.min_anomaly_score, self.max_anomaly_score, self.include_unscored
        )
        if scores is not None:
            criteria.append(scores)
        if self.start is not None:
            criteria.append(Finding.created_at >= _naive(self.start))
        if self.end is not None:
            criteria.append(Finding.created_at < _naive(self.end))
        return criteria

    def audit(self) -> Dict[str, Any]:
        fields = {k: _audit_value(v) for k, v in vars(self).items() if v is not None}
        fields["include_unscored"] = self.include_unscored
        return fields


@dataclass(frozen=True)
class CaseFilters:
    """``start``/``end`` bound ``created_at`` as ``[start, end)``. ``reader`` is
    whose read rule applies: a restricted case the reader may not read is never
    exported."""

    status: Optional[str] = None
    priority: Optional[str] = None
    start: Optional[datetime] = None
    end: Optional[datetime] = None
    reader: Optional[CaseReader] = None

    def criteria(self) -> list:
        criteria = [case_read_clause(self.reader)]
        if self.status:
            criteria.append(Case.status == self.status)
        if self.priority:
            criteria.append(Case.priority == self.priority)
        if self.start is not None:
            criteria.append(Case.created_at >= _naive(self.start))
        if self.end is not None:
            criteria.append(Case.created_at < _naive(self.end))
        return criteria

    def audit(self) -> Dict[str, Any]:
        return {
            k: _audit_value(v)
            for k, v in vars(self).items()
            if v is not None and k != "reader"
        }


# --- Keyset paging -----------------------------------------------------------


def keyset_pages(
    fetch: Callable[[Optional[tuple], int, int], Sequence[Any]],
    key: Callable[[Any], tuple],
    offset: int = 0,
    page_size: int = PAGE_SIZE,
) -> Iterator[Sequence[Any]]:
    """Pages from ``fetch(after, limit, offset)`` until one comes back short.

    ``offset`` applies to the first page only; after it each page starts past
    the previous page's last key, so a long export never re-reads skipped rows.
    """
    after: Optional[tuple] = None
    while True:
        rows = fetch(after, page_size, offset if after is None else 0)
        if not rows:
            return
        yield rows
        if len(rows) < page_size:
            return
        after = key(rows[-1])


def _session():
    return get_db_manager().session_scope()


# --- Findings ----------------------------------------------------------------

FINDING_COLUMNS = (
    "finding_id",
    "created_at",
    "timestamp",
    "data_source",
    "severity",
    "state",
    "anomaly_score",
    "title",
    "description",
    "external_id",
    "cluster_id",
    "src_ip",
    "dst_ip",
    "ip_addresses",
    "hostnames",
    "usernames",
    "mitre_techniques",
    "noise_reason",
)


def _context(*keys: str):
    """The first of ``keys`` present in ``entity_context``, as stored JSON."""
    values = [Finding.entity_context[key] for key in keys]
    return values[0] if len(values) == 1 else func.coalesce(*values)


def _finding_select():
    return select(
        Finding.finding_id,
        Finding.created_at,
        Finding.timestamp,
        Finding.data_source,
        Finding.severity,
        finding_state_bucket().label("state"),
        Finding.anomaly_score,
        Finding.title,
        Finding.description,
        Finding.external_id,
        Finding.cluster_id,
        _context("src_ip").label("src_ip"),
        _context("dst_ip", "dest_ip").label("dst_ip"),
        Finding.ip_addresses,
        _context("hostnames", "hostname", "host").label("hostnames"),
        _context("usernames", "username", "user").label("usernames"),
        Finding.noise_reason,
    )


def _techniques(session, finding_ids: List[str]) -> Dict[str, List[str]]:
    rows = session.execute(
        select(FindingMitrePrediction.finding_id, FindingMitrePrediction.technique_id)
        .where(FindingMitrePrediction.finding_id.in_(finding_ids))
        .order_by(
            FindingMitrePrediction.finding_id,
            FindingMitrePrediction.confidence.desc().nullslast(),
            FindingMitrePrediction.technique_id,
        )
    ).all()
    found: Dict[str, List[str]] = {}
    for finding_id, technique in rows:
        found.setdefault(finding_id, []).append(technique)
    return found


def fetch_findings(filters: FindingFilters):
    criteria = filters.criteria()

    def fetch(after: Optional[tuple], limit: int, offset: int) -> List[Dict[str, Any]]:
        stmt = _finding_select().where(*criteria)
        if after is not None:
            stmt = stmt.where(tuple_(Finding.created_at, Finding.finding_id) > after)
        stmt = stmt.order_by(Finding.created_at, Finding.finding_id).limit(limit)
        if offset:
            stmt = stmt.offset(offset)
        with _session() as session:
            rows = [dict(row._mapping) for row in session.execute(stmt).all()]
            techniques = (
                _techniques(session, [r["finding_id"] for r in rows]) if rows else {}
            )
        for row in rows:
            row["mitre_techniques"] = techniques.get(row["finding_id"], [])
        return rows

    return fetch


def finding_rows(filters: FindingFilters, offset: int = 0) -> Iterator[List[Any]]:
    pages = keyset_pages(
        fetch_findings(filters),
        key=lambda row: (row["created_at"], row["finding_id"]),
        offset=offset,
    )
    for page in pages:
        for row in page:
            yield [row.get(column) for column in FINDING_COLUMNS]


# --- Evidence ----------------------------------------------------------------

EVIDENCE_BASE_COLUMNS = (
    "finding_id",
    "data_source",
    "finding_created_at",
    "telemetry_kind",
    "schema_id",
    "record_index",
)


def evidence_records(stored: Any) -> List[Dict[str, Any]]:
    """The normalized records of one stored envelope; raw text alone is one record."""
    envelope = normalize_source_evidence(stored)
    if envelope.get("status") != "available":
        return []
    records = envelope.get("records") or []
    if not records and envelope.get("raw_text"):
        records = [{"raw_text": envelope["raw_text"]}]
    return [
        {
            "_kind": envelope["telemetry_kind"],
            "_schema": envelope["schema_id"],
            "_record": record,
        }
        for record in records
    ]


def fetch_evidence(filters: FindingFilters):
    criteria = [
        *filters.criteria(),
        Finding.entity_context["source_evidence"].isnot(None),
    ]

    def fetch(after: Optional[tuple], limit: int, offset: int) -> List[Dict[str, Any]]:
        stmt = select(
            Finding.finding_id,
            Finding.data_source,
            Finding.created_at,
            Finding.entity_context["source_evidence"].label("evidence"),
        ).where(*criteria)
        if after is not None:
            stmt = stmt.where(tuple_(Finding.created_at, Finding.finding_id) > after)
        stmt = stmt.order_by(Finding.created_at, Finding.finding_id).limit(limit)
        if offset:
            stmt = stmt.offset(offset)
        with _session() as session:
            return [dict(row._mapping) for row in session.execute(stmt).all()]

    return fetch


def _evidence_items(fetch) -> Iterator[Dict[str, Any]]:
    pages = keyset_pages(fetch, key=lambda row: (row["created_at"], row["finding_id"]))
    for page in pages:
        for finding in page:
            for index, item in enumerate(evidence_records(finding["evidence"])):
                yield {
                    "finding_id": finding["finding_id"],
                    "data_source": finding["data_source"],
                    "finding_created_at": finding["created_at"],
                    "telemetry_kind": item["_kind"],
                    "schema_id": item["_schema"],
                    "record_index": index,
                    "record": item["_record"],
                }


def _record_column(key: str) -> str:
    return f"record.{key}" if key in EVIDENCE_BASE_COLUMNS else key


def evidence_columns(items: Iterator[Dict[str, Any]]) -> List[str]:
    """The base columns, then every record field in the order first seen."""
    seen: Dict[str, None] = {}
    for item in items:
        for key in item["record"]:
            seen.setdefault(_record_column(str(key)), None)
    return [*EVIDENCE_BASE_COLUMNS, *seen]


def evidence_row(item: Mapping[str, Any], columns: Sequence[str]) -> List[Any]:
    record = {_record_column(str(k)): v for k, v in item["record"].items()}
    return [
        item[column] if column in EVIDENCE_BASE_COLUMNS else record.get(column)
        for column in columns
    ]


# --- Cases -------------------------------------------------------------------

CASE_COLUMNS = (
    "case_id",
    "title",
    "status",
    "priority",
    "assignee",
    "created_at",
    "updated_at",
    "closed_at",
    "finding_count",
    "mitre_techniques",
    "tags",
)

CASE_METRIC_COLUMNS = (
    "case_id",
    "priority",
    "status",
    "created_at",
    "first_activity_at",
    "closed_at",
    "time_to_detect_seconds",
    "time_to_resolve_seconds",
)


def _closed_at_if_closed():
    return sql_case((Case.status == CLOSED, closed_at()), else_=None)


def _finding_count():
    return (
        select(func.count())
        .select_from(case_findings)
        .where(case_findings.c.case_id == Case.case_id)
        .scalar_subquery()
    )


def _case_select():
    return select(
        Case.case_id,
        Case.title,
        Case.status,
        Case.priority,
        Case.assignee,
        Case.created_at,
        Case.updated_at,
        _closed_at_if_closed().label("closed_at"),
        _finding_count().label("finding_count"),
        Case.mitre_techniques,
        Case.tags,
    ).outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)


def _case_metric_select():
    is_closed = Case.status == CLOSED
    return select(
        Case.case_id,
        Case.priority,
        Case.status,
        Case.created_at,
        first_activity_at().label("first_activity_at"),
        _closed_at_if_closed().label("closed_at"),
        seconds_since_created(first_activity_at()).label("time_to_detect_seconds"),
        sql_case((is_closed, seconds_since_created(closed_at())), else_=None).label(
            "time_to_resolve_seconds"
        ),
    ).outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)


def fetch_cases(filters: CaseFilters, base: Callable[[], Any]):
    criteria = filters.criteria()

    def fetch(after: Optional[tuple], limit: int, offset: int) -> List[Dict[str, Any]]:
        stmt = base().where(*criteria)
        if after is not None:
            stmt = stmt.where(tuple_(Case.created_at, Case.case_id) > after)
        stmt = stmt.order_by(Case.created_at, Case.case_id).limit(limit)
        if offset:
            stmt = stmt.offset(offset)
        with _session() as session:
            return [dict(row._mapping) for row in session.execute(stmt).all()]

    return fetch


def _case_rows(
    filters: CaseFilters, base, columns: Sequence[str], offset: int
) -> Iterator[List[Any]]:
    pages = keyset_pages(
        fetch_cases(filters, base),
        key=lambda row: (row["created_at"], row["case_id"]),
        offset=offset,
    )
    for page in pages:
        for row in page:
            yield [row.get(column) for column in columns]


def case_rows(filters: CaseFilters, offset: int = 0) -> Iterator[List[Any]]:
    return _case_rows(filters, _case_select, CASE_COLUMNS, offset)


def case_metric_rows(filters: CaseFilters, offset: int = 0) -> Iterator[List[Any]]:
    return _case_rows(filters, _case_metric_select, CASE_METRIC_COLUMNS, offset)


# --- Datasets ----------------------------------------------------------------


@dataclass(frozen=True)
class Table:
    """A dataset ready to write: its header and a row iterator over raw values."""

    columns: List[str]
    rows: Iterator[List[Any]]


def findings_table(filters: FindingFilters, offset: int = 0) -> Table:
    return Table(list(FINDING_COLUMNS), finding_rows(filters, offset))


def cases_table(filters: CaseFilters, offset: int = 0) -> Table:
    return Table(list(CASE_COLUMNS), case_rows(filters, offset))


def case_metrics_table(filters: CaseFilters, offset: int = 0) -> Table:
    return Table(list(CASE_METRIC_COLUMNS), case_metric_rows(filters, offset))


def evidence_table(filters: FindingFilters) -> Table:
    """Two passes: the first finds every record field, so the header is whole."""
    columns = evidence_columns(_evidence_items(fetch_evidence(filters)))
    rows = (
        evidence_row(item, columns) for item in _evidence_items(fetch_evidence(filters))
    )
    return Table(columns, rows)


def evidence_preview_table(
    filters: FindingFilters,
    start: int,
    rows: int,
    columns: Optional[List[str]] = None,
) -> Table:
    """The records ``start`` … ``start + rows`` (one more, for ``has_more``).
    When ``columns`` is given (from page 1 of a Copy-for-Excel session), every
    row is projected onto that exact fixed header so later pages stay aligned
    even if new evidence kinds arrive between requests."""
    if columns is not None:
        fixed = list(columns)
        projected = (
            evidence_row(item, fixed)
            for item in _evidence_items(fetch_evidence(filters))
        )
        return Table(fixed, itertools.islice(projected, start, start + rows + 1))
    table = evidence_table(filters)
    return Table(table.columns, itertools.islice(table.rows, start, start + rows + 1))


# --- Writing -----------------------------------------------------------------


def csv_chunks(table: Table, bom: bool = False, rows_per_chunk: int = 500):
    """``(bytes, rows_in_chunk)`` pieces of the CSV: the header first."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    if bom:
        buffer.write(BOM)
    writer.writerow([defuse(column) for column in table.columns])
    pending = 0
    for row in table.rows:
        writer.writerow([csv_cell(value) for value in row])
        pending += 1
        if pending >= rows_per_chunk:
            yield buffer.getvalue().encode("utf-8"), pending
            buffer.seek(0)
            buffer.truncate()
            pending = 0
    yield buffer.getvalue().encode("utf-8"), pending


def preview(dataset: str, table: Table, start: int, rows: int) -> Dict[str, Any]:
    """``{dataset, columns, rows, start, returned, has_more}``. Cells are the
    CSV's text before formula defusing: a client that copies them as
    tab-separated text applies its own spreadsheet rules."""
    taken: List[List[str]] = []
    has_more = False
    for row in table.rows:
        if len(taken) == rows:
            has_more = True
            break
        taken.append([format_value(value) for value in row])
    return {
        "dataset": dataset,
        "columns": table.columns,
        "rows": taken,
        "start": start,
        "returned": len(taken),
        "has_more": has_more,
    }


# --- Audit -------------------------------------------------------------------

EXPORT_ACTION = "data.export"


def record_export(
    *,
    actor: Optional[str],
    dataset: str,
    kind: str,
    rows: int,
    outcome: str,
    filters: Mapping[str, Any],
) -> None:
    """One trail entry per export or copied preview: what, how much, how it ended.

    ``outcome`` is ``done``, ``cancelled`` (the reader went away) or ``failed``.
    The export has already happened, so a trail that cannot take the entry
    holds it to record late, or logs it; it never fails the export.
    """
    logger.info(
        "export dataset=%s kind=%s rows=%d outcome=%s", dataset, kind, rows, outcome
    )
    try:
        from core.auth import trail_events

        trail_events.safety(
            EXPORT_ACTION,
            actor=actor,
            object=dataset,
            kind=kind,
            rows=rows,
            outcome=outcome,
            filters=dict(filters),
        )
    except Exception:  # noqa: BLE001 - the export stands without its entry
        logger.exception("audit trail did not record the %s export", dataset)


# --- Concurrency -------------------------------------------------------------


class ExportSlots:
    """A non-blocking cap on exports and previews running at once."""

    def __init__(self, size: int = EXPORT_SLOTS):
        self._semaphore = threading.BoundedSemaphore(size)

    def try_acquire(self) -> bool:
        return self._semaphore.acquire(blocking=False)

    def release(self) -> None:
        self._semaphore.release()


SLOTS = ExportSlots()
