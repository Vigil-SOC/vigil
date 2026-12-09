"""Generate the dashboard CSV over a consistent, streamed Findings read."""

import csv
import json
import math
import sys
from contextlib import closing
from datetime import datetime
from decimal import Decimal
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryFile
from threading import Event, Lock
from typing import Callable, Literal, Optional

from pydantic import BaseModel, Field
from sqlalchemy import and_, case, func, select, text
from sqlalchemy.exc import OperationalError

from core.findings.alert_outcomes import alert_group, finding_states, unreadable_cases
from core.findings.demo_reads import parse_utc
from core.findings.exclusions import current_active_ips, excluded_ips_of
from core.platform.demo_data_service import DemoDataService
from core.response.approval_service import needs_you_case_ids
from core.storage.models import Case, Finding, FindingMitrePrediction, case_findings
from core.storage.service import _finding_filters
from core.storage.technique_confidence import is_score, rank_by_confidence
from core.storage.unit_of_work import unit_of_work

BATCH_SIZE = 250
EXPORT_STATEMENT_TIMEOUT_MS = 60_000
DASH = "—"
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
STATUS_RANK = {
    "waiting": 0,
    "scoring": 1,
    "working": 2,
    "case_idle": 2,
    "needs_you": 2,
    "resolved_auto": 3,
    "resolved_person": 3,
    "dismissed": 4,
    "excluded": 4,
}
COLUMNS = (
    "finding_id",
    "severity",
    "mitre_technique",
    "confidence_percent",
    "tactic",
    "source",
    "host",
    "user",
    "timestamp",
    "anomaly_score",
    "status",
)


class ExportFilters(BaseModel):
    severity: Optional[str] = None
    data_source: Optional[str] = None
    state: Optional[Literal["open", "dismissed", "resolved"]] = None
    exclusions: Literal["include", "hide", "only"] = "hide"
    search: Optional[str] = Field(
        None, description="Text in a searchable Findings table column."
    )
    start_date: Optional[datetime] = Field(
        None, description="Inclusive finding creation time (UTC)."
    )
    end_date: Optional[datetime] = Field(
        None, description="Exclusive finding creation time (UTC)."
    )
    min_anomaly_score: Optional[float] = None
    bom: bool = False
    sort_by: Literal["timestamp", "severity", "status"] = "timestamp"
    sort_order: Literal["asc", "desc"] = "desc"


class ExportCancelled(Exception):
    """The client left before generation finished."""


class ExportCancel:
    """Thread-safe disconnect flag that also cancels an in-flight DB query."""

    def __init__(self) -> None:
        self._event = Event()
        self._lock = Lock()
        self._cancel_db: Optional[Callable[[], None]] = None

    def is_set(self) -> bool:
        return self._event.is_set()

    def bind_connection(self, raw_conn) -> None:
        cancel = getattr(raw_conn, "cancel", None)
        with self._lock:
            if self._event.is_set():
                raise ExportCancelled
            self._cancel_db = cancel

    def unbind_connection(self) -> None:
        with self._lock:
            self._cancel_db = None

    def mark_cancelled(self) -> None:
        self._event.set()

    def cancel_query(self) -> None:
        # Hold the lock across cancel() so unbind_connection() cannot return the
        # pooled connection to another request while cancellation is in flight.
        with self._lock:
            self._event.set()
            cancel = self._cancel_db
            if cancel is not None:
                try:
                    cancel()
                except Exception:
                    pass

    def set(self) -> None:
        self.cancel_query()


def _check_cancelled(cancel_event):
    if cancel_event.is_set():
        raise ExportCancelled


def _sort_expression(sort_by, needs_you):
    if sort_by == "timestamp":
        return Finding.timestamp
    if sort_by == "severity":
        return case(SEVERITY_RANK, value=func.lower(Finding.severity), else_=0)
    # Match finding_states: the newest linked case wins, and a case needing a
    # person is active even if closed. All active states have the same board rank.
    case_rank = (
        select(
            case(
                (and_(Case.status == "closed", Case.case_id.not_in(needs_you)), 3),
                else_=2,
            )
        )
        .select_from(case_findings.join(Case, Case.case_id == case_findings.c.case_id))
        .where(case_findings.c.finding_id == Finding.finding_id)
        .order_by(Case.updated_at.desc(), Case.case_id.desc())
        .limit(1)
        .correlate(Finding)
        .scalar_subquery()
    )
    return case(
        {
            "on_case": case_rank,
            **{
                s: STATUS_RANK[s]
                for s in ("waiting", "scoring", "dismissed", "excluded")
            },
        },
        value=alert_group(),
    )


def _stored_rows(filters, cancel_event):
    criteria = _finding_filters(
        data_source=filters.data_source,
        state=filters.state,
        exclusions=filters.exclusions,
        min_anomaly_score=filters.min_anomaly_score,
    )
    if filters.severity:
        criteria.append(func.lower(Finding.severity) == filters.severity.lower())
    if filters.start_date:
        criteria.append(Finding.created_at >= parse_utc(filters.start_date))
    if filters.end_date:
        criteria.append(Finding.created_at < parse_utc(filters.end_date))
    query = select(
        Finding.finding_id,
        Finding.timestamp,
        Finding.data_source,
        Finding.severity,
        Finding.anomaly_score,
        alert_group().label("alert_group"),
        case(
            (
                func.jsonb_typeof(Finding.entity_context) == "object",
                Finding.entity_context.op("-")("source_evidence"),
            ),
            else_=Finding.entity_context,
        ).label("entity_context"),
    ).where(*criteria)
    _check_cancelled(cancel_event)
    with unit_of_work() as session:
        conn = session.connection(
            execution_options={"isolation_level": "REPEATABLE READ"}
        )
        raw_conn = getattr(conn.connection, "driver_connection", None) or getattr(
            conn.connection, "dbapi_connection", None
        )
        if hasattr(cancel_event, "bind_connection"):
            cancel_event.bind_connection(raw_conn)
        try:
            _check_cancelled(cancel_event)
            session.execute(text("SET TRANSACTION READ ONLY"))
            current_ms = int(
                session.execute(
                    text(
                        "SELECT setting::bigint FROM pg_settings "
                        "WHERE name = 'statement_timeout'"
                    )
                ).scalar_one()
                or 0
            )
            effective_ms = (
                min(EXPORT_STATEMENT_TIMEOUT_MS, current_ms)
                if current_ms > 0
                else EXPORT_STATEMENT_TIMEOUT_MS
            )
            session.execute(
                text("SELECT set_config('statement_timeout', :ms, true)"),
                {"ms": str(effective_ms)},
            )
            _check_cancelled(cancel_event)
            needs_you = needs_you_case_ids(session=session)
            sort_key = _sort_expression(filters.sort_by, needs_you)
            ascending = filters.sort_order == "asc"
            direction = sort_key.asc() if ascending else sort_key.desc()
            id_key = Finding.finding_id.collate("C")
            query = query.order_by(direction.nulls_last(), id_key).execution_options(
                stream_results=True, max_row_buffer=BATCH_SIZE, yield_per=BATCH_SIZE
            )
            _check_cancelled(cancel_event)
            with closing(session.execute(query)) as result:
                for rows in result.mappings().partitions(BATCH_SIZE):
                    _check_cancelled(cancel_event)
                    groups = {row["finding_id"]: row["alert_group"] for row in rows}
                    ids = list(groups)
                    states = finding_states(
                        ids,
                        session=session,
                        needs_you_ids=needs_you,
                        known_groups=groups,
                    )
                    hidden = unreadable_cases(
                        (cid for _, cid in states.values()), session
                    )
                    predictions = {fid: {} for fid in ids}
                    for fid, technique, confidence in session.execute(
                        select(
                            FindingMitrePrediction.finding_id,
                            FindingMitrePrediction.technique_id,
                            FindingMitrePrediction.confidence,
                        )
                        .where(FindingMitrePrediction.finding_id.in_(ids))
                        .order_by(FindingMitrePrediction.technique_id.asc())
                    ):
                        predictions[fid][technique] = confidence
                    for row in rows:
                        fid = row["finding_id"]
                        state, cid = states[fid]
                        yield {
                            **row,
                            "terminal_state": state,
                            "case_restricted": cid in hidden,
                            "case_id": None if cid in hidden else cid,
                            "mitre_predictions": predictions[fid],
                        }
                    _check_cancelled(cancel_event)
        except OperationalError as exc:
            if getattr(exc.orig, "pgcode", None) == "57014" and cancel_event.is_set():
                raise ExportCancelled from exc
            raise
        finally:
            if hasattr(cancel_event, "unbind_connection"):
                cancel_event.unbind_connection()


def _demo_rows(filters, cancel_event):
    service = DemoDataService()
    closed = {
        fid
        for case in service.get_cases(sys.maxsize)
        if case.get("status") == "closed"
        for fid in case.get("finding_ids", [])
    }
    active = current_active_ips() if filters.exclusions != "include" else ()
    start, end = parse_utc(filters.start_date), parse_utc(filters.end_date)

    def sort_key(row):
        if filters.sort_by == "timestamp":
            value = parse_utc(row.get("timestamp"))
        elif filters.sort_by == "severity":
            value = SEVERITY_RANK.get((row.get("severity") or "").lower(), 0)
        else:
            value = STATUS_RANK.get(row.get("terminal_state"))
        # Stable sort keeps finding_id ascending within ties, including nulls.
        return (
            value is None if filters.sort_order == "asc" else value is not None,
            value,
        )

    rows = sorted(service.get_findings(sys.maxsize), key=lambda row: row["finding_id"])
    for row in sorted(rows, key=sort_key, reverse=filters.sort_order == "desc"):
        _check_cancelled(cancel_event)
        state = "resolved" if row["finding_id"] in closed else "open"
        if row.get("noise_marked_at") or row.get("noise_marked"):
            state = "dismissed"
        score = row.get("anomaly_score")
        when = parse_utc(row.get("created_at") or row.get("timestamp"))
        if (
            (
                filters.severity
                and filters.severity.lower() != (row.get("severity") or "").lower()
            )
            or (filters.data_source and filters.data_source != row.get("data_source"))
            or (filters.state and filters.state != state)
            or (
                filters.min_anomaly_score is not None
                and (score is None or score < filters.min_anomaly_score)
            )
            or (start and (when is None or when < start))
            or (end and (when is None or when >= end))
        ):
            continue
        if filters.exclusions != "include" and bool(excluded_ips_of(row, active)) != (
            filters.exclusions == "only"
        ):
            continue
        yield row


def _csv_cell(value):
    if isinstance(value, str) and (
        value.startswith(("\t", "\r"))
        or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    if isinstance(value, float):
        return _number_text(value)
    return value


def _number_text(value):
    """Dashboard Number.toString() uses fixed notation for 1e-6 through 1e21 exclusive."""
    if not math.isfinite(value):
        return ""
    if value == 0:
        return "0"
    mantissa, _, exponent = repr(value).partition("e")
    if not exponent:
        return mantissa.removesuffix(".0")
    power = int(exponent)
    if -6 <= power < 21:
        return format(Decimal(repr(value)), "f")
    return f"{mantissa}e{power:+d}"


def _status(row):
    state = row.get("terminal_state")
    if state in ("working", "case_idle", "needs_you"):
        case_id = row.get("case_id")
        if case_id:
            return case_id if case_id.startswith("case-") else f"Case {case_id}"
        return "In a restricted case" if row.get("case_restricted") else "In a case"
    return {
        "waiting": "New",
        "scoring": "Waiting for triage",
        "resolved_auto": "Resolved",
        "resolved_person": "Resolved",
        "dismissed": "Dropped",
        "excluded": "Excluded",
    }.get(state, DASH if state else "")


@lru_cache(maxsize=1)
def _dashboard_techniques():
    return json.loads(
        Path(__file__)
        .with_name("dashboard_techniques.json")
        .read_text(encoding="utf-8")
    )


def _entity_text(value):
    # The dashboard renders JSON scalars with String() and arrays with join().
    if isinstance(value, list):
        return ",".join(_entity_text(item) for item in value)
    if isinstance(value, dict):
        return "[object Object]"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return _number_text(value)
    return "" if value is None else str(value)


def _first_entity(context, key):
    values = context.get(key)
    if isinstance(values, (str, list)) and values and values[0]:
        return (
            _entity_text(values[0])
            if isinstance(values[0], (dict, list))
            else values[0]
        )
    return DASH


def _csv_row(row, needle):
    context = row.get("entity_context")
    if isinstance(context, str):
        # Object.entries indexes strings by UTF-16 code unit. A browser Blob
        # encodes a lone surrogate in its own CSV cell as U+FFFD.
        units = context.encode("utf-16-le", errors="surrogatepass")
        context = [
            units[i : i + 2].decode("utf-16-le", errors="surrogatepass")
            for i in range(0, len(units), 2)
        ]
    if isinstance(context, list):
        context = {str(index): value for index, value in enumerate(context)}
    elif not isinstance(context, dict):
        context = {}
    extra = {}
    for key, value in context.items():
        if (
            key in ("hostnames", "usernames", "__proto__")
            or value is None
            or isinstance(value, dict)
        ):
            continue
        cell = (
            ", ".join(
                _entity_text(item)
                for item in value
                if item or isinstance(item, (list, dict))
            )
            if isinstance(value, list)
            else _entity_text(value)
        )
        if cell:
            extra[key] = cell
    host = _first_entity(context, "hostnames")
    user = _first_entity(context, "usernames")
    predictions = row.get("mitre_predictions") or {}
    ordered_keys = sorted(predictions, key=lambda key: key.encode("utf-16-be"))
    ranked = rank_by_confidence(ordered_keys, predictions.get)
    tech = ranked[0] if ranked else DASH
    source = row.get("data_source") or DASH
    if needle and not any(
        needle in str(value).lower()
        for value in (row["finding_id"], tech, source, host, user, *extra.values())
    ):
        return None
    confidence = predictions.get(tech)
    if isinstance(row.get("entity_context"), str):
        extra = {
            key: value.encode("utf-16-le", errors="surrogatepass").decode(
                "utf-16-le", errors="replace"
            )
            for key, value in extra.items()
        }
    percent = confidence * 100 if is_score(confidence) else None
    metadata = _dashboard_techniques()
    tactic = (metadata.get(tech) or metadata.get(tech.split(".")[0]) or {}).get(
        "tactic", DASH
    )
    severity = (row.get("severity") or "").lower()
    when = parse_utc(row.get("timestamp"))
    return (
        [
            row["finding_id"],
            (
                severity.capitalize()
                if severity in ("critical", "high", "medium", "low")
                else "Unrated"
            ),
            tech,
            (
                math.floor(percent + 0.5)
                if percent is not None and math.isfinite(percent)
                else None
            ),
            tactic,
            source,
            host,
            user,
            when.isoformat(timespec="milliseconds") + "Z" if when else "",
            row.get("anomaly_score"),
            _status(row),
        ],
        extra,
    )


def write_findings_csv(
    output, filters: ExportFilters, demo: bool, cancel_event: ExportCancel
) -> int:
    """Spool matching rows once to discover the sorted union of entity columns."""
    _check_cancelled(cancel_event)
    rows = (
        _demo_rows(filters, cancel_event)
        if demo
        else _stored_rows(filters, cancel_event)
    )
    needle = (filters.search or "").strip().lower()
    keys = set()
    count = 0
    with TemporaryFile(mode="w+", encoding="utf-8") as staged:
        with closing(rows):
            for row in rows:
                _check_cancelled(cancel_event)
                record = _csv_row(row, needle)
                if record is not None:
                    keys.update(record[1])
                    staged.write(json.dumps(record, ensure_ascii=False) + "\n")
        staged.seek(0)
        # JavaScript sorts strings by UTF-16 code unit.
        extra_keys = sorted(keys, key=lambda key: key.encode("utf-16-be"))
        if filters.bom:
            output.write("\ufeff")
        writer = csv.writer(output)
        writer.writerow([*COLUMNS, *map(_csv_cell, extra_keys)])
        for line in staged:
            _check_cancelled(cancel_event)
            fixed, extra = json.loads(line)
            writer.writerow(
                map(_csv_cell, [*fixed, *(extra.get(key) for key in extra_keys)])
            )
            count += 1
        output.flush()
    return count
