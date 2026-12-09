"""Bounded CSV batches for the Findings screen, over live or demo rows."""

import csv
import io
import json
import math
import sys
from datetime import datetime
from itertools import islice
from typing import Literal, Optional

from pydantic import BaseModel, Field
from sqlalchemy import case, func, select, true

from core.findings.demo_reads import parse_utc
from core.findings.exclusions import current_active_ips, excluded_ips_of
from core.platform.demo_data_service import DemoDataService
from core.storage.models import Finding, FindingMitrePrediction
from core.storage.service import _finding_filters, _state_bucket
from core.storage.technique_confidence import is_score, rank_by_confidence
from core.storage.unit_of_work import unit_of_work
from core.threat_intel.mitre_lookup import technique_tactics

BATCH_SIZE = 250
COLUMNS = (
    "finding_id",
    "timestamp",
    "data_source",
    "severity",
    "state",
    "anomaly_score",
    "title",
    "description",
    "mitre_technique",
    "confidence_percent",
    "tactic",
    "host",
    "user",
    "entities",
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


def _stored_rows(filters):
    criteria = _finding_filters(
        severity=filters.severity,
        data_source=filters.data_source,
        state=filters.state,
        exclusions=filters.exclusions,
        min_anomaly_score=filters.min_anomaly_score,
    )
    if filters.start_date:
        criteria.append(Finding.created_at >= parse_utc(filters.start_date))
    if filters.end_date:
        criteria.append(Finding.created_at < parse_utc(filters.end_date))

    # One top technique, in the same scored-first order as the dashboard.
    top = (
        select(FindingMitrePrediction.technique_id, FindingMitrePrediction.confidence)
        .where(FindingMitrePrediction.finding_id == Finding.finding_id)
        .order_by(
            FindingMitrePrediction.confidence.desc().nullslast(),
            FindingMitrePrediction.technique_id,
        )
        .limit(1)
        .lateral()
    )
    query = (
        select(
            Finding.finding_id,
            Finding.timestamp,
            Finding.data_source,
            Finding.severity,
            _state_bucket().label("state"),
            Finding.anomaly_score,
            Finding.title,
            Finding.description,
            case(
                (
                    func.jsonb_typeof(Finding.entity_context) == "object",
                    Finding.entity_context.op("-")("source_evidence"),
                ),
            ).label("entity_context"),
            top.c.technique_id.label("mitre_technique"),
            top.c.confidence,
        )
        .select_from(Finding)
        .outerjoin(top, true())
        .where(*criteria)
        .order_by(Finding.finding_id)
        .limit(BATCH_SIZE)
    )
    after = None
    while True:
        page = query if after is None else query.where(Finding.finding_id > after)
        with unit_of_work() as session:
            rows = session.execute(page).mappings().all()
        yield from rows
        if len(rows) < BATCH_SIZE:
            return
        after = rows[-1]["finding_id"]


def _demo_rows(filters):
    service = DemoDataService()
    closed = {
        fid
        for case in service.get_cases(sys.maxsize)
        if case.get("status") == "closed"
        for fid in case.get("finding_ids", [])
    }
    active = current_active_ips() if filters.exclusions != "include" else ()
    start, end = parse_utc(filters.start_date), parse_utc(filters.end_date)
    for row in service.get_findings(sys.maxsize):
        state = "resolved" if row["finding_id"] in closed else "open"
        if row.get("noise_marked_at") or row.get("noise_marked"):
            state = "dismissed"
        score = row.get("anomaly_score")
        when = parse_utc(row.get("created_at") or row.get("timestamp"))
        if (
            (filters.severity and filters.severity != row.get("severity"))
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
        predictions = row.get("mitre_predictions") or {}
        ranked = rank_by_confidence(predictions, predictions.get)
        tech = ranked[0] if ranked else None
        yield {
            **row,
            "state": state,
            "mitre_technique": tech,
            "confidence": predictions.get(tech),
        }


def _csv_cell(value):
    if isinstance(value, str) and (
        value.startswith(("\t", "\r"))
        or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, datetime):
        return value.isoformat() + "Z"
    return value


def _csv_rows(rows, needle):
    for row in rows:
        context = row.get("entity_context")
        entities = {}
        if isinstance(context, dict):
            for key, value in context.items():
                if isinstance(value, list):
                    entities[key] = ", ".join(str(v) for v in value if v)
                elif value is not None and not isinstance(value, dict):
                    entities[key] = str(value)
        host = entities.pop("hostnames", "").split(", ", 1)[0]
        user = entities.pop("usernames", "").split(", ", 1)[0]
        if needle and not any(
            needle in str(v or "").lower()
            for v in (
                row["finding_id"],
                row.get("data_source"),
                row.get("mitre_technique"),
                host,
                user,
                *entities.values(),
            )
        ):
            continue
        confidence = row.get("confidence")
        percent = 100 * confidence if is_score(confidence) else None
        tactics = (
            technique_tactics(row["mitre_technique"])
            if row.get("mitre_technique")
            else []
        )
        record = {
            **row,
            "host": host,
            "user": user,
            "confidence_percent": (
                math.floor(percent + 0.5)
                if percent is not None and math.isfinite(percent)
                else None
            ),
            "tactic": tactics[0] if tactics else None,
            "entities": json.dumps(entities, ensure_ascii=False) if entities else None,
        }
        yield [_csv_cell(record.get(key)) for key in COLUMNS]


def csv_batches(filters: ExportFilters, demo: bool):
    """Yield the CSV and row count per batch. Even an empty export has a header."""
    rows = _demo_rows(filters) if demo else _stored_rows(filters)
    needle = (filters.search or "").strip().lower()
    with io.StringIO(newline="") as buf:
        if filters.bom:
            buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow(COLUMNS)
        while True:
            batch = list(islice(rows, BATCH_SIZE))
            matched = list(_csv_rows(batch, needle))
            writer.writerows(matched)
            yield buf.getvalue(), len(matched)
            if len(batch) < BATCH_SIZE:
                return
            buf.seek(0)
            buf.truncate()
