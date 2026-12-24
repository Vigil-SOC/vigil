"""
Data Ingestion Service for Vigil SOC

Handles ingestion of findings and cases from various formats:
- JSON files
- CSV files
- JSONL (JSON Lines) files
- Parquet files (DeepTempo LogLM embeddings)
- Direct JSON data
"""

import csv
import hashlib
import itertools
import json
import logging
import math
import numbers
import re
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

import ijson

from core.audit import trail
from core.auth.permissions import builtin_reader
from core.cases.agent_closure import record_close
from core.cases.assignee import AssigneeRefused, resolve_assignee
from core.cases.closure import CHANNEL_AGENT
from core.findings import netflow_describe
from core.findings.source_evidence import (
    loglm_row_evidence,
    normalize_finding_source_evidence,
)
from core.ingestion.triage_signal import MAX_IDS
from core.storage.score import optional_float as _optional_float
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

# LogLM mitre_classifier class order (10 classes). Source: DeepTempo/CyberRange
# dataset/deeptempo_join/contract.py MITRE_TACTICS (class-index update 2026-08-02).
MITRE_TACTIC_MAP = {
    0: "Impact",
    1: "Credential Access",
    2: "Execution",
    3: "Reconnaissance",
    4: "Initial Access",
    5: "Persistence",
    6: "Command and Control",
    7: "Discovery",
    8: "Exfiltration",
    9: "Lateral Movement",
}


def _parse_mitre_cell(raw: Any) -> Dict[str, Any]:
    """A ``mitre_predictions`` text cell as ``{name: score or None}``.

    JSON object passes through. A JSON list of ids, or a comma cell, keeps every
    technique: a missing or non-numeric score is null and the loop continues.
    ``T1071.001:0.85,T1059`` keeps the score and the bare id.
    """
    if not raw or not isinstance(raw, str):
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        predictions: Dict[str, Any] = {}
        for pair in raw.split(","):
            piece = pair.strip()
            if not piece:
                continue
            technique, sep, score = piece.partition(":")
            technique = technique.strip()
            if not technique:
                continue
            if not sep:
                predictions[technique] = None
                continue
            try:
                predictions[technique] = float(score.strip())
            except (ValueError, OverflowError):
                predictions[technique] = None
        return predictions
    if isinstance(parsed, dict):
        return parsed
    if isinstance(parsed, list):
        return {
            item.strip(): None
            for item in parsed
            if isinstance(item, str) and item.strip()
        }
    return {}


# 64 bits. The old 8 chars gave 32, where a 200k-row file is near-certain to
# collide and every collision is silently reported as a duplicate.
ID_HASH_WIDTH = 16

# Columns identifying a row when the source carries no id of its own, ordered
# most to least selective.
PARQUET_IDENTITY_COLUMNS = (
    "embedding",
    "event_start_time",
    "event_end_time",
    "focal_ip",
    "engaged_ip",
)
TEMPO_CSV_IDENTITY_COLUMNS = (
    "event_start",
    "event_end",
    "IP1",
    "IP2",
    "mitre_tactic",
    "created_at",
)

# Column-name aliases for entity_context on schemas ingest doesn't recognize.
# First match wins; raw row is always kept in raw_features regardless.
ENTITY_FIELD_ALIASES = {
    "src_ip": ("src_ip", "source_ip", "srcip", "ip1", "saddr"),
    "dst_ip": ("dest_ip", "dst_ip", "destination_ip", "dstip", "ip2", "daddr"),
    "src_port": ("src_port", "source_port", "sport", "srcport"),
    "dst_port": ("dest_port", "dst_port", "destination_port", "dport", "dstport"),
    "proto": ("proto", "protocol", "ip_proto"),
    "timestamp": ("timestamp", "ts", "event_time", "time", "created_at"),
}


def _first_present(row: Dict[str, Any], aliases: tuple) -> Any:
    """First non-null value among a row's aliases for one logical field."""
    for alias in aliases:
        if row.get(alias) is not None:
            return row[alias]
    return None


def _is_exact_zero_pred(value: Any) -> bool:
    """True only for an unambiguous class-0 prediction (not bool or fractional)."""
    if isinstance(value, bool):
        return False
    if isinstance(value, numbers.Real):
        return math.isfinite(float(value)) and float(value) == 0.0
    if isinstance(value, str):
        return value.strip() == "0"
    return False


def _is_binary_numeric_logits(value: Any) -> bool:
    """True when ``value`` holds exactly two finite numeric scalar logits."""
    if (
        value is None
        or isinstance(value, (str, bytes, bytearray, dict))
        or not hasattr(value, "__len__")
    ):
        return False
    try:
        if len(value) != 2:
            return False
        items = list(value)
    except TypeError:
        return False
    return len(items) == 2 and all(
        not isinstance(item, bool)
        and isinstance(item, numbers.Real)
        and math.isfinite(float(item))
        for item in items
    )


def _blank(value: Any) -> bool:
    return value is None or value == "" or value == {}


def _flat_row_title(flat: Dict[str, Any]) -> Optional[str]:
    """Title a row that names a source and destination pair, as the netflow
    path titles its findings. None when the row names no pair."""
    src = _first_present(flat, ENTITY_FIELD_ALIASES["src_ip"])
    dst = _first_present(flat, ENTITY_FIELD_ALIASES["dst_ip"])
    if not src or not dst:
        return None
    return f"{src} → {dst}"


_NEWLINE = re.compile(rb"\r\n?")
_LINE = re.compile(rb"[^\n]*\n|[^\n]+")

# A line-oriented record is parsed whole and a findings batch is held whole, so
# both are bounded in bytes as well as rows; a record can parse to many times its size.
MAX_RECORD_BYTES = 1024 * 1024
MAX_BATCH_BYTES = 8 * 1024 * 1024
BATCH_ROWS = 1000


def _utf8_lines(path: Path, max_line: int = MAX_RECORD_BYTES):
    """Yield each line as text, decoded as UTF-8, with universal newlines.

    A text-mode read fills an 8KiB chunk and raises UnicodeDecodeError for a
    bad byte before it yields any line from that chunk, so a short file drops
    every row that was already well formed. Decoding one line at a time keeps
    those rows. UTF-8 never uses the bytes ``\\r`` or ``\\n`` inside a
    character, so splitting on them first is safe. The file is read in blocks,
    and a line longer than ``max_line`` raises ValueError before it is held whole.
    """
    with open(path, "rb") as raw:
        buf = b""
        while block := raw.read(64 * 1024):
            buf += block
            # A trailing \r may be the first half of a \r\n split across blocks.
            held = b"\r" if buf.endswith(b"\r") else b""
            body = _NEWLINE.sub(b"\n", buf[: len(buf) - len(held)])
            end = body.rfind(b"\n") + 1
            for line in _LINE.findall(body[:end]):
                if len(line) > max_line + 1:
                    raise ValueError(f"a line is longer than {max_line} bytes")
                yield line.decode("utf-8")
            buf = body[end:] + held
            if len(buf) > max_line + 1:
                raise ValueError(f"a line is longer than {max_line} bytes")
        if buf:
            yield _NEWLINE.sub(b"\n", buf).decode("utf-8")


class _RowBudget:
    """Lines for csv.DictReader that refuse a row (quoted fields may span
    lines) longer than ``limit`` characters; ``used`` is reset per row."""

    def __init__(self, lines: Iterable[str], limit: int = MAX_RECORD_BYTES):
        self.lines, self.limit, self.used = iter(lines), limit, 0

    def __iter__(self):
        return self

    def __next__(self) -> str:
        line = next(self.lines)
        self.used += len(line)
        if self.used > self.limit:
            raise ValueError(f"a CSV row is longer than {self.limit} bytes")
        return line


def _csv_rows(lines: Iterable[str]):
    """Yield (row, size) for each CSV row, each row bounded by MAX_RECORD_BYTES."""
    budget = _RowBudget(lines)
    reader = csv.DictReader(budget)
    if reader.fieldnames is None:  # reads the header before rows are counted
        return
    budget.used = 0
    for row in reader:
        size, budget.used = budget.used, 0
        yield row, size


def _in_memory_cap() -> int:
    from core.config import get_settings

    return get_settings().max_in_memory_import_mb * 1024 * 1024


def _file_digest(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1024 * 1024):
            h.update(block)
    return h.hexdigest()


def _json_object(value: Any) -> Any:
    """A JSON-encoded object/array string is parsed; anything else is returned as-is."""
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        try:
            return json.loads(value)
        except ValueError:
            pass
    return value


def to_internal_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Map the common alert keys onto Vigil's internal finding shape.

    id -> finding_id, source -> data_source, iocs -> entity_context,
    raw_data -> entity_context.source_evidence, mitre_techniques ->
    mitre_predictions. A key already present under its internal name wins.
    Returns a new dict; the caller's is not mutated.
    """
    out = dict(finding)
    for common, internal in (("id", "finding_id"), ("source", "data_source")):
        if common in out:
            value = out.pop(common)
            if _blank(out.get(internal)) and not _blank(value):
                out[internal] = value
    if "data_source" in out and out["data_source"] is not None:
        out["data_source"] = str(out["data_source"])[:50]  # String(50) column

    context = _json_object(out.get("entity_context"))
    context = dict(context) if isinstance(context, dict) else {}
    iocs = _json_object(out.pop("iocs", None))
    if not _blank(iocs):
        iocs = iocs if isinstance(iocs, dict) else {"iocs": iocs}
        context = {**iocs, **context}

    raw = _json_object(out.pop("raw_data", None))
    if not _blank(raw) and "source_evidence" not in context:
        evidence = {
            "version": 1,
            "telemetry_kind": "generic_log",
            "status": "available",
            "provenance": "embedded",
        }
        if isinstance(raw, dict):
            evidence["records"] = [raw]
        else:
            evidence["raw_text"] = raw if isinstance(raw, str) else json.dumps(raw)
        context["source_evidence"] = evidence
    if context:
        out["entity_context"] = context

    techniques = _json_object(out.pop("mitre_techniques", None))
    if not _blank(techniques) and not out.get("mitre_predictions"):
        if isinstance(techniques, str):
            techniques = [t.strip() for t in techniques.split(",")]
        if isinstance(techniques, (list, tuple)):
            # Named in the file, with no score on the technique.
            techniques = {str(t): None for t in techniques if t}
        if isinstance(techniques, dict):
            out["mitre_predictions"] = techniques
    return out


def _content_finding_id(unique_key: str, event_ts: Optional[datetime] = None) -> str:
    """Stable f-prefixed id. Omit the date segment when source time is absent
    so a later reimport does not mint a new id from the ingest clock."""
    id_hash = hashlib.sha256(unique_key.encode()).hexdigest()[:ID_HASH_WIDTH]
    if event_ts is None:
        return f"f-{id_hash}"
    return f"f-{event_ts.strftime('%Y%m%d')}-{id_hash}"


def row_identity_key(row: Dict[str, Any], columns: tuple) -> str:
    """Content-derived id key for rows with no id column: re-ingest still dedupes."""
    parts = []
    for column in columns:
        value = row.get(column)
        if isinstance(value, (list, tuple)):
            value = hashlib.sha256(
                ",".join(repr(v) for v in value).encode()
            ).hexdigest()
        parts.append(f"{column}={value!r}")
    return "|".join(parts)


class IngestionService:
    """Service for ingesting data from various formats into the database."""

    def __init__(self):
        """Initialize the ingestion service."""
        # Import here to avoid circular dependencies
        try:
            from core.storage.connection import get_db_manager
            from core.storage.service import DatabaseService

            db_manager = get_db_manager()
            if db_manager.health_check():
                self.db_service = DatabaseService()
                self.use_database = True
                logger.info("Ingestion service using PostgreSQL database")
            else:
                self.db_service = None
                self.use_database = False
                logger.warning("Database unavailable")
        except Exception as e:
            logger.warning(f"Database not available: {e}")
            self.db_service = None
            self.use_database = False

        # Statistics for reporting
        self.stats = {
            "findings_total": 0,
            "findings_imported": 0,
            "findings_skipped": 0,
            "findings_errors": 0,
            "cases_total": 0,
            "cases_imported": 0,
            "cases_skipped": 0,
            "cases_errors": 0,
        }
        self._identity_warned: set = set()
        # Reason the first row failed; a str, so it stays out of the int-only stats.
        self.first_error: Optional[str] = None
        # Ids stored by this service (bounded), for the API's triage signal.
        self.stored_ids: List[str] = []

    def _note_stored(self, *finding_ids: str) -> None:
        room = MAX_IDS - len(self.stored_ids)
        if room > 0:
            self.stored_ids.extend(finding_ids[:room])

    def _record_error(self, message: str) -> None:
        if self.first_error is None:
            self.first_error = message

    def _file_failed(
        self, kind: str, exc: Exception, data_type: str = "finding"
    ) -> None:
        logger.error("Error ingesting %s file: %s", kind, exc)
        self._record_error(f"Could not read the {kind} file: {exc}")
        self.stats[f"{data_type}s_errors"] += 1

    def _identity_fallback(
        self, row: Dict[str, Any], columns: tuple, missing_column: str
    ) -> str:
        """Content-derived id key for a row whose id column is absent."""
        if missing_column not in self._identity_warned:
            self._identity_warned.add(missing_column)
            logger.warning(
                "No '%s' column in this source; deriving finding ids from row "
                "content (%s). Rows identical across those columns will dedupe.",
                missing_column,
                ", ".join(columns),
            )
        return row_identity_key(row, columns)

    def reset_stats(self):
        """Reset ingestion statistics."""
        for key in self.stats:
            self.stats[key] = 0
        self.first_error = None
        self.stored_ids = []

    def parse_timestamp(self, timestamp_value: Any) -> Optional[datetime]:
        """
        Parse various timestamp formats to datetime.

        Missing or unparseable values stay None — a synthesized ingest-time
        clock is not source time and would break reimport identity.
        """
        if isinstance(timestamp_value, datetime):
            return self._to_naive_utc(timestamp_value)

        if timestamp_value is None or timestamp_value == "":
            return None

        # If it's a Unix timestamp (int or float)
        if isinstance(timestamp_value, (int, float)):
            if isinstance(timestamp_value, float) and math.isnan(timestamp_value):
                return None
            try:
                # Pin to UTC so the result does not follow the host clock
                return datetime.fromtimestamp(timestamp_value, tz=timezone.utc).replace(
                    tzinfo=None
                )
            except (ValueError, OSError, OverflowError):
                pass

        timestamp_str = str(timestamp_value).strip()
        if not timestamp_str:
            return None

        # Handles Z and any ±HH:MM offset; offsets are converted, not dropped
        try:
            return self._to_naive_utc(datetime.fromisoformat(timestamp_str))
        except ValueError:
            pass

        formats = [
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d",
        ]

        for fmt in formats:
            try:
                ts_str = timestamp_str.replace("+00:00", "").replace("Z", "")
                return datetime.strptime(ts_str, fmt.replace("Z", "").replace("%z", ""))
            except ValueError:
                continue

        logger.warning(f"Could not parse timestamp: {timestamp_value}, leaving unset")
        return None

    @staticmethod
    def _to_naive_utc(value: datetime) -> datetime:
        """Aware -> converted to UTC then made naive; naive is kept as-is."""
        if value.tzinfo is None:
            return value
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    def ingest_finding(self, finding_data: Dict[str, Any]) -> bool:
        """
        Ingest a single finding into the database.

        Args:
            finding_data: Finding dictionary

        Returns:
            True if successful, False otherwise
        """
        finding_data = to_internal_finding(finding_data)
        finding_id = finding_data.get("finding_id")
        if not finding_id:
            logger.error("Finding missing finding_id")
            self._record_error("Finding missing id/finding_id")
            self.stats["findings_errors"] += 1
            return False

        finding_data = normalize_finding_source_evidence(finding_data)

        try:
            if self.use_database and self.db_service:
                # Check if finding already exists
                existing = self.db_service.get_finding(finding_id)
                if existing:
                    logger.debug(f"Finding {finding_id} already exists, skipping")
                    self.stats["findings_skipped"] += 1
                    return True

                # A re-upload may give the alert a new finding_id while its
                # external id is already stored for this source. That is the
                # same duplicate, counted the same way; without this check
                # the insert fails on the unique (source, external_id) index
                # and the row is reported as an error (#1935).
                external_id = finding_data.get("external_id")
                if external_id:
                    lookup = getattr(
                        self.db_service, "get_finding_by_external_id", None
                    )
                    if lookup is not None and lookup(
                        finding_data.get("data_source", "imported"), external_id
                    ):
                        logger.debug(
                            "Finding with external_id %s already exists for "
                            "this source, skipping",
                            external_id,
                        )
                        self.stats["findings_skipped"] += 1
                        return True

                timestamp = self.parse_timestamp(finding_data.get("timestamp"))

                # Create finding in database
                finding = self.db_service.create_finding(
                    finding_id=finding_id,
                    mitre_predictions=finding_data.get("mitre_predictions", {}),
                    anomaly_score=_optional_float(finding_data.get("anomaly_score")),
                    timestamp=timestamp,
                    data_source=finding_data.get("data_source", "imported"),
                    external_id=finding_data.get("external_id"),
                    title=finding_data.get("title"),
                    description=finding_data.get("description"),
                    entity_context=finding_data.get("entity_context"),
                    evidence_links=finding_data.get("evidence_links"),
                    cluster_id=finding_data.get("cluster_id"),
                    severity=finding_data.get("severity"),
                )

                if finding:
                    self.stats["findings_imported"] += 1
                    self._note_stored(finding_id)
                    logger.debug(f"Imported finding: {finding_id}")
                    return True
                else:
                    self._record_error(f"Failed to create finding {finding_id}")
                    self.stats["findings_errors"] += 1
                    logger.error(f"Failed to create finding: {finding_id}")
                    return False
            self._record_error("Database unavailable")
            self.stats["findings_errors"] += 1
            logger.error("Database unavailable, cannot ingest finding %s", finding_id)
            return False

        except Exception as e:
            # The recorded error is what the console shows, so it stays a
            # plain sentence; the driver detail is in the log only (#1935).
            self._record_error(f"Finding {finding_id} could not be saved")
            self.stats["findings_errors"] += 1
            logger.error(f"Error ingesting finding {finding_id}: {e}")
            return False

    def _ingest_finding_batch(self, finding_dicts: List[Dict[str, Any]]) -> None:
        """Bulk-dedup and insert a batch in one DB round trip, vs. per-row ingest_finding."""
        if not finding_dicts:
            return

        if not self.use_database or not self.db_service:
            self._record_error("Database unavailable")
            self.stats["findings_errors"] += len(finding_dicts)
            return

        valid = []
        for finding_data in finding_dicts:
            finding_data = to_internal_finding(finding_data)
            if not finding_data.get("finding_id"):
                logger.error("Finding missing finding_id")
                self._record_error("Finding missing id/finding_id")
                self.stats["findings_errors"] += 1
                continue
            try:
                finding_data = normalize_finding_source_evidence(finding_data)
                finding_data["timestamp"] = self.parse_timestamp(
                    finding_data.get("timestamp")
                )
                finding_data["anomaly_score"] = _optional_float(
                    finding_data.get("anomaly_score")
                )
            except Exception as e:
                logger.error(
                    f"Error preparing finding {finding_data.get('finding_id')}: {e}"
                )
                self._record_error(f"Finding {finding_data.get('finding_id')}: {e}")
                self.stats["findings_errors"] += 1
                continue
            valid.append(finding_data)

        if not valid:
            return

        try:
            result = self.db_service.bulk_create_findings(valid)
            self.stats["findings_imported"] += result["imported"]
            if result["imported"]:
                # Counts only: duplicates ride along; the daemon skips triaged ones.
                self._note_stored(*(f["finding_id"] for f in valid))
            self.stats["findings_skipped"] += result["skipped"]
            self.stats["findings_errors"] += result.get("errors", 0)
            if result.get("first_error"):
                self._record_error(result["first_error"])
        except Exception as e:
            logger.error(f"Error bulk ingesting findings: {e}")
            # Plain language for the console; the detail is logged above.
            self._record_error("Findings could not be saved (database error)")
            self.stats["findings_errors"] += len(valid)

    def _ingest_findings_batched(self, findings, batch_size: int = 1000) -> None:
        """Feed an iterable of finding dicts through _ingest_finding_batch in chunks."""
        batch = []
        try:
            for finding in findings:
                batch.append(finding)
                if len(batch) >= batch_size:
                    full, batch = batch, []
                    self._ingest_finding_batch(full)
        finally:
            # Swap before flushing so a batch that raised is not sent again.
            pending, batch = batch, []
            self._ingest_finding_batch(pending)

    def ingest_case(self, case_data: Dict[str, Any]) -> bool:
        """
        Ingest a single case into the database.

        Args:
            case_data: Case dictionary

        Returns:
            True if successful, False otherwise
        """
        case_id = case_data.get("case_id")
        if not case_id:
            logger.error("Case missing case_id")
            self.stats["cases_errors"] += 1
            return False

        notes = case_data.get("notes", [])
        if isinstance(notes, str):
            notes = [
                {
                    "timestamp": utcnow().isoformat() + "Z",
                    "content": notes,
                }
            ]
            case_data = {**case_data, "notes": notes}

        try:
            if self.use_database and self.db_service:
                # Check if case already exists, restricted or not: intake is
                # a built-in reader (#4354).
                with builtin_reader():
                    existing = self.db_service.get_case(case_id)
                if existing:
                    logger.debug(f"Case {case_id} already exists, skipping")
                    self.stats["cases_skipped"] += 1
                    return True

                # Stored as the username it names; a refusal keeps the trimmed
                # text, and a non-string is kept as its text (the column and
                # the owner lookup are strings), so no case drops over it.
                assignee = case_data.get("assignee")
                if isinstance(assignee, str):
                    try:
                        with unit_of_work() as session:
                            assignee = resolve_assignee(session, assignee)
                    except AssigneeRefused:
                        assignee = assignee.strip()
                elif assignee is not None:
                    assignee = str(assignee)

                # Create case in database
                case = self.db_service.create_case(
                    case_id=case_id,
                    title=case_data.get("title", "Imported Case"),
                    finding_ids=case_data.get("finding_ids", []),
                    description=case_data.get("description", ""),
                    status=case_data.get("status", "new"),
                    priority=case_data.get("priority", "medium"),
                    assignee=assignee,
                    tags=case_data.get("tags", []),
                    notes=notes,
                    timeline=case_data.get("timeline", []),
                    activities=case_data.get("activities", []),
                    resolution_steps=case_data.get("resolution_steps", []),
                    mitre_techniques=case_data.get("mitre_techniques"),
                )

                if case and case_data.get("status") == "closed":
                    # Imported closed: its close entry says it concluded
                    # nothing (#7003). The case stays imported either way.
                    try:
                        with unit_of_work() as session:
                            record_close(
                                session,
                                principal_id=trail.SYSTEM,
                                case_id=case_id,
                                actor_text=trail.SYSTEM,
                                category="unspecified",
                                channel=CHANNEL_AGENT,
                                no_conclusion=True,
                            )
                    except Exception:
                        logger.exception(
                            "close of imported case %s not recorded", case_id
                        )
                if case:
                    self.stats["cases_imported"] += 1
                    logger.debug(f"Imported case: {case_id}")
                    return True
                else:
                    self.stats["cases_errors"] += 1
                    logger.error(f"Failed to create case: {case_id}")
                    return False
            self.stats["cases_errors"] += 1
            logger.error("Database unavailable, cannot ingest case %s", case_id)
            return False

        except Exception as e:
            self.stats["cases_errors"] += 1
            logger.error(f"Error ingesting case {case_id}: {e}")
            return False

    def ingest_json_file(self, file_path: Union[str, Path]) -> Dict[str, Any]:
        """Ingest a JSON file: {findings, cases} dict or a top-level findings/cases array."""
        self.reset_stats()
        file_path = Path(file_path)

        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return self.stats

        try:
            try:
                self._ingest_json_streaming(file_path)
            except ijson.JSONError:
                # ijson rejects NaN and Infinity, which json.load accepts.
                # Ingest only the items the stream did not reach. json.load holds
                # the whole file, so only a file under the in-memory cap is retried.
                if file_path.stat().st_size > _in_memory_cap():
                    raise ValueError(
                        f"not valid JSON, and over {_in_memory_cap() // (1024 * 1024)}MB "
                        "to retry in memory (NaN and Infinity need the retry)"
                    )
                with open(file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                findings, cases = [], []
                if isinstance(data, dict):
                    findings = data.get("findings", [])
                    cases = data.get("cases", [])
                elif isinstance(data, list) and data:
                    if self._is_case_array(data[0]):
                        cases = data
                    else:
                        findings = data
                self._ingest_findings_batched(findings[self.stats["findings_total"] :])
                for case in cases[self.stats["cases_total"] :]:
                    self.ingest_case(case)
                self.stats["findings_total"] = len(findings)
                self.stats["cases_total"] = len(cases)
        except Exception as e:
            # A case file that fails after its cases were read is a case error.
            # A failure before any case was counted stays a finding error.
            data_type = "case" if self.stats["cases_total"] else "finding"
            self._file_failed("JSON", e, data_type)

        logger.info(f"JSON ingestion complete: {self.stats}")
        return self.stats

    @staticmethod
    def _is_case_array(first_item: Dict[str, Any]) -> bool:
        return "finding_id" not in first_item and "case_id" in first_item

    def _counted(self, items, total_key: str):
        for item in items:
            self.stats[total_key] += 1
            yield item

    def _ingest_json_streaming(self, file_path: Path) -> None:
        """Stream-parse a JSON file item by item to avoid loading it all into memory.

        On a parse error, findings_total and cases_total count exactly the items
        already ingested, so the json.load retry can resume after them."""
        with open(file_path, "rb") as f:
            peek = f.read(1)
            f.seek(0)

            if peek == b"{":
                self._ingest_findings_batched(
                    self._counted(
                        ijson.items(f, "findings.item", use_float=True),
                        "findings_total",
                    )
                )
                f.seek(0)
                cases = ijson.items(f, "cases.item", use_float=True)
                for item in self._counted(cases, "cases_total"):
                    self.ingest_case(item)
            elif peek == b"[":
                items = ijson.items(f, "item", use_float=True)
                first = next(items, None)
                if first is None:
                    return
                items = itertools.chain([first], items)
                if self._is_case_array(first):
                    for item in self._counted(items, "cases_total"):
                        self.ingest_case(item)
                else:
                    self._ingest_findings_batched(
                        self._counted(items, "findings_total")
                    )

    def _ingest_json_data(self, data: Any, data_type: str = "finding") -> None:
        findings = []
        cases = []

        if isinstance(data, dict):
            findings = data.get("findings", [])
            cases = data.get("cases", [])
        elif isinstance(data, list):
            if data and "finding_id" in data[0]:
                findings = data
            elif data and "case_id" in data[0]:
                cases = data
            elif data and "id" in data[0] and data_type == "finding":
                findings = data

        self.stats["findings_total"] = len(findings)
        self.stats["cases_total"] = len(cases)

        self._ingest_findings_batched(findings)
        for case in cases:
            self.ingest_case(case)

    def ingest_jsonl_file(
        self, file_path: Union[str, Path], data_type: str = "finding"
    ) -> Dict[str, Any]:
        """Ingest a JSON Lines file, one finding or case per line."""
        self.reset_stats()
        file_path = Path(file_path)

        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return self.stats

        try:
            self._ingest_jsonl_lines(_utf8_lines(file_path), data_type)
        except Exception as e:
            self._file_failed("JSONL", e, data_type)

        logger.info(f"JSONL ingestion complete: {self.stats}")
        return self.stats

    def _ingest_jsonl_lines(self, lines: Iterable[str], data_type: str) -> None:
        finding_batch, batch_bytes = [], 0
        try:
            for line_num, line in enumerate(lines, 1):
                line = line.strip()
                if not line:
                    continue

                try:
                    data = json.loads(line)

                    if data_type == "finding":
                        self.stats["findings_total"] += 1
                        finding_batch.append(data)
                        batch_bytes += len(line)
                        if (
                            len(finding_batch) >= BATCH_ROWS
                            or batch_bytes >= MAX_BATCH_BYTES
                        ):
                            full, finding_batch, batch_bytes = finding_batch, [], 0
                            self._ingest_finding_batch(full)
                            del full
                    elif data_type == "case":
                        self.stats["cases_total"] += 1
                        self.ingest_case(data)

                except json.JSONDecodeError as e:
                    logger.error(f"Invalid JSON on line {line_num}: {e}")
                    if data_type == "finding":
                        self.stats["findings_errors"] += 1
                    else:
                        self.stats["cases_errors"] += 1
        finally:
            # Keep the rows read before a bad byte; swap so none is sent twice.
            pending, finding_batch = finding_batch, []
            self._ingest_finding_batch(pending)

    def ingest_csv_file(
        self,
        file_path: Union[str, Path],
        data_type: str = "finding",
        data_source: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest a CSV file: generic finding/case rows, or the Tempo alert format."""
        self.reset_stats()
        file_path = Path(file_path)

        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return self.stats

        try:
            self._ingest_csv_rows(_utf8_lines(file_path), data_type, data_source)
        except Exception as e:
            self._file_failed("CSV", e, data_type)

        logger.info(f"CSV ingestion complete: {self.stats}")
        return self.stats

    def _ingest_csv_rows(
        self,
        text: Iterable[str],
        data_type: str,
        data_source: Optional[str] = None,
    ) -> None:
        finding_batch, batch_bytes = [], 0
        try:
            for row_num, (row, size) in enumerate(_csv_rows(text), 1):
                try:
                    if data_type == "finding":
                        self.stats["findings_total"] += 1
                        finding_batch.append(self._csv_row_to_finding(row, data_source))
                        batch_bytes += size
                        if (
                            len(finding_batch) >= BATCH_ROWS
                            or batch_bytes >= MAX_BATCH_BYTES
                        ):
                            full, finding_batch, batch_bytes = finding_batch, [], 0
                            self._ingest_finding_batch(full)
                            del full
                    elif data_type == "case":
                        self.stats["cases_total"] += 1
                        case_data = self._csv_row_to_case(row)
                        self.ingest_case(case_data)

                except Exception as e:
                    logger.error(f"Error processing CSV row {row_num}: {e}")
                    if data_type == "finding":
                        self.stats["findings_errors"] += 1
                    else:
                        self.stats["cases_errors"] += 1
        finally:
            # Keep the rows read before a bad byte; swap so none is sent twice.
            pending, finding_batch = finding_batch, []
            self._ingest_finding_batch(pending)

    def _is_tempo_csv(self, row: Dict[str, str]) -> bool:
        """Detect Tempo alert CSV format by checking for characteristic columns."""
        tempo_cols = {"sequence_id", "mitre_tactic", "incident_confidence"}
        return bool(tempo_cols & set(row.keys()))

    def _csv_row_to_finding(
        self, row: Dict[str, str], data_source: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Convert CSV row to finding dictionary.
        Handles both the generic finding CSV format and the Tempo alert CSV
        format (sequence_id, IP1, IP2, mitre_tactic, incident_confidence, etc.).

        Args:
            row: CSV row as dictionary
            data_source: source label from the upload (the job's source_system);
                a data_source column in the file itself still wins

        Returns:
            Finding dictionary
        """
        if self._is_tempo_csv(row):
            return self._tempo_csv_row_to_finding(row)

        # Exporters title their headers ("Source IP", "Beacon Score"); re-key
        # so the alias table and the fixed column names below can find them.
        flat = {
            (key or "").strip().lower().replace(" ", "_"): value
            for key, value in row.items()
        }

        timestamp = _first_present(flat, ENTITY_FIELD_ALIASES["timestamp"])
        event_ts = self.parse_timestamp(timestamp) if timestamp is not None else None

        # Whitespace-only IDs would collapse unrelated rows into one finding.
        # Keep nonblank IDs verbatim and use content identity for missing ones.
        finding_id = flat.get("finding_id")
        if not finding_id or finding_id.isspace():
            finding_id = _content_finding_id(
                row_identity_key(flat, tuple(sorted(flat))), event_ts
            )

        mitre_predictions = _parse_mitre_cell(flat.get("mitre_predictions"))

        # Parse entity context (JSON string); a flat export carries its entities
        # in columns instead, read through the aliases the parquet path uses.
        entity_context = None
        if flat.get("entity_context"):
            try:
                entity_context = json.loads(flat["entity_context"])
            except json.JSONDecodeError:
                logger.warning(f"Invalid entity_context format for {finding_id}")
        if entity_context is None:
            # A blank cell is no value, so an FQDN-only row stores no dst_ip.
            entity_context = {
                field: _first_present(flat, ENTITY_FIELD_ALIASES[field]) or None
                for field in ("src_ip", "dst_ip", "src_port", "dst_port", "proto")
            }
            entity_context["raw_features"] = flat

        return {
            "finding_id": finding_id,
            "title": flat.get("title") or _flat_row_title(flat),
            "mitre_predictions": mitre_predictions,
            "anomaly_score": _optional_float(
                flat.get("anomaly_score") or flat.get("beacon_score")
            ),
            "timestamp": event_ts.isoformat() if event_ts is not None else None,
            "data_source": flat.get("data_source") or data_source or "csv_import",
            "entity_context": entity_context,
            "evidence_links": None,
            "cluster_id": flat.get("cluster_id"),
            "severity": (flat.get("severity") or "").strip().lower() or None,
            "status": flat.get("status", "new"),
        }

    def _tempo_csv_row_to_finding(self, row: Dict[str, str]) -> Dict[str, Any]:
        """
        Convert a Tempo alert CSV row to a finding dictionary.

        Tempo CSV columns:
            sequence_id, attack_id, IP1, IP2, mitre_tactic,
            incident_confidence, event_start, event_end, created_at, user_feedback
        """
        sequence_id = str(row.get("sequence_id") or "").strip()

        event_ts = self.parse_timestamp(row.get("event_start"))

        # sequence_id + attack_id keeps the same sequence distinct across
        # attack clusters; content identity covers rows carrying neither.
        attack_id = (row.get("attack_id") or "").strip()
        if sequence_id:
            unique_key = f"{sequence_id}_{attack_id}" if attack_id else sequence_id
        else:
            unique_key = self._identity_fallback(
                row, TEMPO_CSV_IDENTITY_COLUMNS, "sequence_id"
            )
        finding_id = _content_finding_id(unique_key, event_ts)

        # MITRE tactic comes as a name (e.g. "Command and Control")
        mitre_predictions = {}
        mitre_tactic = row.get("mitre_tactic", "").strip()
        if mitre_tactic:
            mitre_predictions[mitre_tactic] = None

        # incident_confidence is 0-100 scale; normalise to 0-1 when present
        raw_confidence = _optional_float(row.get("incident_confidence"))
        if raw_confidence is None:
            anomaly_score = None
        else:
            anomaly_score = (
                raw_confidence / 100.0 if raw_confidence > 1.0 else raw_confidence
            )

        entity_context = {
            "src_ip": row.get("IP1", "").strip() or None,
            "dst_ip": row.get("IP2", "").strip() or None,
            "sequence_id": sequence_id,
        }
        if anomaly_score is not None:
            entity_context["confidence_score"] = anomaly_score
        event_end_str = row.get("event_end", "")
        if event_end_str:
            entity_context["event_end"] = event_end_str

        user_feedback = row.get("user_feedback", "").strip()
        if user_feedback:
            entity_context["user_feedback"] = (
                int(user_feedback)
                if user_feedback.lstrip("-").isdigit()
                else user_feedback
            )

        cluster_id = attack_id or None

        return {
            "finding_id": finding_id,
            "mitre_predictions": mitre_predictions,
            "anomaly_score": anomaly_score,
            "timestamp": event_ts.isoformat() if event_ts is not None else None,
            "data_source": row.get("data_source", "csv_import"),
            "entity_context": entity_context,
            "evidence_links": None,
            "cluster_id": cluster_id,
            "severity": row.get("severity") or None,
        }

    def _csv_row_to_case(self, row: Dict[str, str]) -> Dict[str, Any]:
        """
        Convert CSV row to case dictionary.

        Args:
            row: CSV row as dictionary

        Returns:
            Case dictionary
        """
        # Generate case_id if not present
        case_id = row.get("case_id")
        if not case_id:
            import uuid

            case_id = (
                f"case-{datetime.now().strftime('%Y-%m-%d')}-{uuid.uuid4().hex[:8]}"
            )

        # Parse finding_ids (comma-separated)
        finding_ids = []
        if "finding_ids" in row and row["finding_ids"]:
            finding_ids = [fid.strip() for fid in row["finding_ids"].split(",")]

        # Parse tags (comma-separated)
        tags = []
        if "tags" in row and row["tags"]:
            tags = [tag.strip() for tag in row["tags"].split(",")]

        return {
            "case_id": case_id,
            "title": row.get("title", "Imported Case"),
            "description": row.get("description", ""),
            "finding_ids": finding_ids,
            "status": row.get("status", "new"),
            "priority": row.get("priority", "medium"),
            "assignee": row.get("assignee"),
            "tags": tags,
            "notes": [],
            "timeline": [],
            "activities": [],
            "resolution_steps": [],
            "mitre_techniques": None,
        }

    def ingest_parquet_file(
        self, file_path: Union[str, Path], data_source: Optional[str] = None
    ) -> Dict[str, Any]:
        """LogLM embedding exports route through _parquet_row_to_finding; anything
        else ingests generically via _generic_row_to_finding. With no
        ``data_source``, a LogLM-schema file is stored as ``loglm``, else ``flow``."""
        self.reset_stats()
        file_path = Path(file_path)

        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return self.stats

        try:
            import pyarrow.parquet as pq

            parquet_file = pq.ParquetFile(file_path)
            col_names = set(parquet_file.schema_arrow.names)
            self.stats["findings_total"] = parquet_file.metadata.num_rows

            schema_kind = self._detect_parquet_schema(col_names)
            logger.info(
                "Parquet schema=%s rows=%d columns=%s",
                schema_kind,
                parquet_file.metadata.num_rows,
                {field.name: str(field.type) for field in parquet_file.schema_arrow},
            )
            if data_source is None:
                data_source = "loglm" if schema_kind == "loglm" else "flow"

            batch_size = 1000
            for batch in parquet_file.iter_batches(batch_size=batch_size):
                batch_dict = batch.to_pydict()
                batch_len = len(next(iter(batch_dict.values()))) if batch_dict else 0
                finding_batch = []
                for i in range(batch_len):
                    try:
                        row = {
                            col: batch_dict[col][i]
                            for col in col_names
                            if col in batch_dict
                        }
                        if schema_kind == "loglm":
                            finding_batch.append(
                                self._parquet_row_to_finding(row, data_source)
                            )
                        else:
                            finding_batch.append(
                                self._generic_row_to_finding(row, data_source)
                            )
                    except Exception as e:
                        logger.error(
                            "Error processing parquet row (%s)", type(e).__name__
                        )
                        self.stats["findings_errors"] += 1
                self._ingest_finding_batch(finding_batch)

        except Exception as e:
            self._file_failed("Parquet", e)

        logger.info(f"Parquet ingestion complete: {self.stats}")
        return self.stats

    def _parquet_row_to_finding(
        self, row: Dict[str, Any], data_source: str = "flow"
    ) -> Dict[str, Any]:
        """
        Transform a row from a DeepTempo LogLM parquet file into a finding dict.

        Args:
            row: Dictionary of column values for one row
            data_source: Data source label

        Returns:
            Finding dictionary ready for ingest_finding()
        """
        sequence_id = str(row.get("sequence_id") or "")

        # event_start_time is epoch milliseconds when the source supplies it
        event_start_ms = row.get("event_start_time")
        if event_start_ms is not None:
            event_ts = datetime.utcfromtimestamp(int(event_start_ms) / 1000.0)
        else:
            event_ts = None

        unique_key = sequence_id or self._identity_fallback(
            row, PARQUET_IDENTITY_COLUMNS, "sequence_id"
        )
        finding_id = _content_finding_id(unique_key, event_ts)

        # The names a row carries win: the class order behind its index differs between
        # exports. Else softmax over the logits, else the argmax index.
        mitre_predictions = _parse_mitre_cell(row.get("mitre_predictions"))
        mitre_logits = row.get("mitre_logits")
        mitre_pred = row.get("mitre_pred")
        if not mitre_predictions and mitre_logits is not None and len(mitre_logits):
            max_l = max(mitre_logits)
            exps = [math.exp(logit - max_l) for logit in mitre_logits]
            total = sum(exps)
            for idx, prob in enumerate(exps):
                p = prob / total
                if p >= 0.05:
                    tactic = MITRE_TACTIC_MAP.get(idx, f"mitre_class_{idx}")
                    mitre_predictions[tactic] = round(p, 4)
        elif not mitre_predictions and mitre_pred is not None:
            tactic = MITRE_TACTIC_MAP.get(int(mitre_pred))
            if tactic:
                mitre_predictions[tactic] = None
            else:
                mitre_predictions[f"mitre_class_{int(mitre_pred)}"] = None

        confidence = _optional_float(row.get("confidence_score"))
        # In LogLM's binary incident export, incident_logits has 2 classes
        # [benign, anomalous] and confidence_score is the predicted class
        # probability, so a confident benign row (incident_pred == 0) has
        # anomaly probability 1 - confidence_score.
        if (
            confidence is not None
            and 0.0 <= confidence <= 1.0
            and _is_exact_zero_pred(row.get("incident_pred"))
            and _is_binary_numeric_logits(row.get("incident_logits"))
        ):
            anomaly_score = 1.0 - confidence
        else:
            anomaly_score = confidence

        # Build entity_context with all available metadata
        entity_context = {
            "src_ip": row.get("focal_ip"),
            "dst_ip": row.get("engaged_ip"),
            "sequence_id": sequence_id,
        }
        if confidence is not None:
            entity_context["confidence_score"] = confidence

        if row.get("event_start_time") is not None:
            entity_context["event_start_time"] = int(row["event_start_time"])
        if row.get("event_end_time") is not None:
            entity_context["event_end_time"] = int(row["event_end_time"])
        if row.get("row_count") is not None:
            entity_context["row_count"] = int(row["row_count"])
        if row.get("incident_pred") is not None:
            entity_context["incident_pred"] = int(row["incident_pred"])

        source_evidence, netflow_digest = loglm_row_evidence(row)
        if source_evidence is not None:
            entity_context["source_evidence"] = source_evidence
        # Counts over every flow, kept beside the preview (#3275).
        if netflow_digest is not None:
            entity_context["netflow_digest"] = netflow_digest

        # cluster_id from attack_id if populated
        attack_id = row.get("attack_id")
        cluster_id = attack_id if attack_id else None

        finding = {
            "finding_id": finding_id,
            "mitre_predictions": mitre_predictions,
            "anomaly_score": anomaly_score,
            "timestamp": event_ts.isoformat() if event_ts is not None else None,
            "data_source": data_source,
            "entity_context": entity_context,
            "evidence_links": None,
            "cluster_id": cluster_id,
            "severity": row.get("severity") or None,
        }
        # What the flows show, in plain words, so the finding doesn't read as
        # its bare id; never the detector's verdict or score.
        if netflow_digest is not None:
            focal, engaged = row.get("focal_ip"), row.get("engaged_ip")
            described = {
                "title": netflow_describe.title(netflow_digest, focal, engaged),
                "description": netflow_describe.description(
                    netflow_digest, focal, engaged
                ),
            }
            finding.update({k: v for k, v in described.items() if v})
        return finding

    def _detect_parquet_schema(self, col_names: set) -> str:
        """'loglm' for DeepTempo embedding exports, else 'generic'."""
        if "embedding" in col_names or "sequence_id" in col_names:
            return "loglm"
        return "generic"

    def _generic_row_to_finding(
        self, row: Dict[str, Any], data_source: str = "flow"
    ) -> Dict[str, Any]:
        """Unscored finding shell for a schema with no known column layout."""
        timestamp = _first_present(row, ENTITY_FIELD_ALIASES["timestamp"])
        event_ts = self.parse_timestamp(timestamp) if timestamp is not None else None

        unique_key = row_identity_key(row, tuple(sorted(row.keys())))
        finding_id = _content_finding_id(unique_key, event_ts)

        entity_context = {
            "src_ip": _first_present(row, ENTITY_FIELD_ALIASES["src_ip"]),
            "dst_ip": _first_present(row, ENTITY_FIELD_ALIASES["dst_ip"]),
            "src_port": _first_present(row, ENTITY_FIELD_ALIASES["src_port"]),
            "dst_port": _first_present(row, ENTITY_FIELD_ALIASES["dst_port"]),
            "proto": _first_present(row, ENTITY_FIELD_ALIASES["proto"]),
            "raw_features": row,
        }

        return {
            "finding_id": finding_id,
            "mitre_predictions": {},
            "anomaly_score": _optional_float(row.get("anomaly_score")),
            "timestamp": event_ts.isoformat() if event_ts is not None else None,
            "data_source": data_source,
            "entity_context": entity_context,
            "evidence_links": None,
            "cluster_id": None,
            "severity": row.get("severity") or None,
        }

    def _ingest_file_by_format(
        self,
        file_path: Path,
        fmt: str,
        data_source: Optional[str] = None,
        data_type: str = "finding",
    ) -> Dict[str, Any]:
        """Dispatch a local file to the appropriate ingestion method."""
        if fmt == "parquet":
            return self.ingest_parquet_file(file_path, data_source=data_source)
        elif fmt == "csv":
            return self.ingest_csv_file(
                file_path, data_type=data_type, data_source=data_source
            )
        elif fmt == "json":
            return self.ingest_json_file(file_path)
        elif fmt == "jsonl":
            return self.ingest_jsonl_file(file_path, data_type=data_type)
        else:
            logger.warning(f"No handler for format '{fmt}', skipping {file_path}")
            return {}

    # Memory destination (#3965): rows are handed to the episodic writer and never
    # reach bulk_create_findings, ingest_case or the triage signal.
    # A row with any of these filled is a ticket. Values, not keys: a CSV or
    # Parquet row has every column, filled or not.
    _TICKET_FIELDS = ("closed_at", "disposition", "closed_by")

    @staticmethod
    def _history_rows(file_path: Path, fmt: str) -> Iterable[Any]:
        """Each row of a history file; a JSON object carries both kinds."""
        if fmt == "json":
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for kind in ("alerts", "tickets"):
                    for row in data.get(kind) or []:
                        yield kind, row
                return
            if not isinstance(data, list):
                raise ValueError("expected {alerts, tickets} or an array of rows")
            yield from ((None, row) for row in data)
        elif fmt == "jsonl":
            for line in _utf8_lines(file_path):
                if line.strip():
                    try:
                        yield None, json.loads(line)
                    except ValueError:
                        yield None, None
        elif fmt == "csv":
            yield from ((None, row) for row, _ in _csv_rows(_utf8_lines(file_path)))
        elif fmt == "parquet":
            import pyarrow.parquet as pq

            for batch in pq.ParquetFile(file_path).iter_batches(batch_size=1000):
                yield from ((None, row) for row in batch.to_pylist())

    def ingest_history_file(
        self, file_path: Path, fmt: str, source_system: str, actor: str
    ) -> Dict[str, Any]:
        """Alerts and closed tickets become one import in episodic memory."""
        from core.memory.imported_history import (
            fail_run,
            import_id,
            start_run,
            write_import,
        )
        from core.storage.unit_of_work import unit_of_work

        self.reset_stats()
        self.stats.update(alerts_total=0, tickets_total=0, rows_unreadable=0)
        rows: Dict[str, List[Dict[str, Any]]] = {"alerts": [], "tickets": []}
        # Every row is held for the one-transaction write, so the file must fit.
        cap = _in_memory_cap()
        if file_path.stat().st_size > cap:
            self._record_error(
                f"History files are limited to {cap // (1024 * 1024)}MB; split the file."
            )
            self.stats["rows_unreadable"] += 1
            return self.stats
        try:
            for kind, row in self._history_rows(file_path, fmt):
                if not isinstance(row, dict):
                    self.stats["rows_unreadable"] += 1
                    continue
                kind = kind or (
                    "tickets"
                    if any(row.get(f) not in (None, "") for f in self._TICKET_FIELDS)
                    else "alerts"
                )
                rows[kind].append(row)
                self.stats[f"{kind}_total"] += 1
        except Exception as e:
            self._record_error(f"Could not read the {fmt} file: {e}")
            self.stats["rows_unreadable"] += 1
            return self.stats

        investigation_id = import_id(
            rows["alerts"] + rows["tickets"], _file_digest(file_path), source_system
        )
        # The caller holds the import lock (ingestion_jobs.run_job).
        start_run(investigation_id)
        try:
            with unit_of_work() as session:
                result = write_import(
                    session,
                    investigation_id=investigation_id,
                    alerts=rows["alerts"],
                    tickets=rows["tickets"],
                    actor=actor,
                    stats=self.stats,
                )
        except Exception as e:
            fail_run(investigation_id, f"Import failed: {e}")
            raise
        self.import_id = investigation_id
        self.unmapped = result["unmapped"]
        self.dropped_columns = result["dropped_columns"]
        logger.info("History import %s complete: %s", investigation_id, self.stats)
        return self.stats

    def ingest_from_string(
        self, data_string: str, format: str = "json", data_type: str = "finding"
    ) -> Dict[str, Any]:
        """Ingest data from a string; format is 'json', 'jsonl', or 'csv'."""
        self.reset_stats()

        try:
            if format == "json":
                data = json.loads(data_string)
                if isinstance(data, dict) and f"{data_type}_id" in data:
                    data = {f"{data_type}s": [data]}
                self._ingest_json_data(data, data_type)
            elif format == "jsonl":
                self._ingest_jsonl_lines(StringIO(data_string), data_type)
            elif format == "csv":
                self._ingest_csv_rows(StringIO(data_string), data_type)
            logger.info(f"String ingestion complete: {self.stats}")
        except Exception as e:
            logger.error(f"Error ingesting from string: {e}")
        return self.stats
