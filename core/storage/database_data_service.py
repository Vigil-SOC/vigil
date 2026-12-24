import logging
import threading
import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from core.config import is_demo_mode
from core.exceptions import DatabaseError, TeamRefused
from core.storage import case_trail_hook
from core.storage.connection import (
    SchemaDriftError,
    SchemaRevisionError,
    get_db_manager,
    init_database,
)
from core.storage.schemas import CaseSchema, FindingSchema
from core.storage.score import optional_float
from core.storage.service import (
    CLOSE_ACTIVITIES,
    EDIT,
    IP_FACET_KEYS,
    DatabaseService,
    seal_demo_case,
)

logger = logging.getLogger(__name__)


def _tally(rows: List[Dict], field: str) -> Dict[str, int]:
    """Count ``rows`` by ``field``; a missing, null or empty value is "unknown"."""
    counts: Dict[str, int] = {}
    for row in rows:
        key = row.get(field) or "unknown"
        counts[key] = counts.get(key, 0) + 1
    return counts


def _tally_ips(rows: List[Dict], top: int) -> Dict[str, Any]:
    """The ``top`` busiest addresses per IP facet, each once per row naming it."""
    out: Dict[str, Any] = {}
    for facet, keys in IP_FACET_KEYS.items():
        counts: Dict[str, int] = {}
        for row in rows:
            context = row.get("entity_context") or {}
            named = set()
            for key in keys:
                raw = context.get(key)
                for item in raw if isinstance(raw, list) else [raw]:
                    if isinstance(item, str) and item.strip():
                        named.add(item.strip())
            for ip in named:
                counts[ip] = counts.get(ip, 0) + 1
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        out[facet] = dict(ranked[:top])
        if len(ranked) > top:
            out[f"{facet}_omitted"] = len(ranked) - top
    return out


class DatabaseDataService:
    # Minimum seconds between reconnection attempts when DB is unreachable.
    _RECONNECT_INTERVAL_SECONDS = 10.0

    def __init__(self, demo_data=None):
        self._db_service = None
        self._db_connected = False
        self._db_was_down = False
        # Connection is deferred to first use (`_db_available`) so importing a
        # module that builds a module-level service opens no connection (#1456).
        # -inf, not 0.0: monotonic() can be under the interval on a fresh boot.
        self._last_reconnect_attempt = float("-inf")
        # Callers on other threads wait for an attempt in progress rather than
        # read it as the database being down.
        self._connect_lock = threading.Lock()
        # Injected by tests; otherwise the process-wide demo set, built on first use.
        self._injected_demo = demo_data

    # Demo mode is resolved per call so POST /api/config/demo-mode takes effect
    # without a restart (#3249).
    @property
    def _demo_mode(self) -> bool:
        return is_demo_mode()

    @property
    def _demo_service(self):
        if self._injected_demo is not None:
            return self._injected_demo
        from core.platform.demo_data_service import get_demo_data_service

        return get_demo_data_service()

    def _init_database(self):
        try:
            init_database(echo=False)
            db_manager = get_db_manager()
            if not db_manager.health_check():
                raise DatabaseError("Database health check failed")
            self._db_service = DatabaseService()
            self._db_connected = True
            logger.info("PostgreSQL connection established")
            if self._db_was_down:
                self._db_was_down = False
                logger.info("PostgreSQL reconnected")
        except (SchemaDriftError, SchemaRevisionError):
            # Drift is fatal only when DB_STRICT_SCHEMA is set (#562). A
            # revision that is not this image's head is always fatal.
            self._db_connected = False
            self._db_service = None
            raise
        except Exception as e:
            self._db_connected = False
            self._db_service = None
            self._db_was_down = True
            logger.error(f"PostgreSQL not available: {e}")

    @property
    def _db_available(self) -> bool:
        """True when the Postgres connection is healthy.

        If currently disconnected, transparently retries `_init_database`
        at most once per `_RECONNECT_INTERVAL_SECONDS` so the service
        recovers automatically when Postgres becomes reachable again.
        """
        if self._db_connected:
            return True
        if self._demo_mode:
            return False
        with self._connect_lock:
            if self._db_connected:
                return True
            now = time.monotonic()
            if now - self._last_reconnect_attempt < self._RECONNECT_INTERVAL_SECONDS:
                return False
            self._last_reconnect_attempt = now
            self._init_database()
            return self._db_connected

    def probe_connection(self) -> None:
        """Re-check a connection believed healthy, for the health route.

        `_db_available` trusts `_db_connected` forever, so a database that dies
        after startup would report as available until the process restarts. A
        failed probe marks the service disconnected and starts the reconnect
        cooldown, so the usual retry path takes over.
        """
        if self._demo_mode or not self._db_connected:
            return
        if get_db_manager().health_check():
            return
        logger.error("PostgreSQL connection lost")
        self._db_connected = False
        self._db_service = None
        self._db_was_down = True
        self._last_reconnect_attempt = time.monotonic()

    def is_using_database(self) -> bool:
        return self._db_available and self._db_service is not None

    def is_demo_mode(self) -> bool:
        return self._demo_mode

    def get_backend_info(self) -> dict:
        if self._demo_mode:
            return {"backend": "demo", "database_available": False, "demo_mode": True}
        if self._db_available:
            return {
                "backend": "postgresql",
                "database_available": True,
                "demo_mode": False,
            }
        return {"backend": "none", "database_available": False, "demo_mode": False}

    def get_findings(
        self,
        limit: int = 10000,
        offset: int = 0,
        severity: Optional[str] = None,
        data_source: Optional[str] = None,
        cluster_id: Optional[str] = None,
        min_anomaly_score: Optional[float] = None,
        state: Optional[str] = None,
        search_query: Optional[str] = None,
        sort_by: str = "timestamp",
        sort_order: str = "desc",
        timestamp_start: Optional[datetime] = None,
        timestamp_end: Optional[datetime] = None,
        exclusions: str = "include",
        dated_only: bool = False,
        spanning: bool = False,
        late_until: Optional[datetime] = None,
    ) -> List[Dict]:
        if self._demo_mode and self._demo_service:
            return self._demo_service.get_findings(limit, offset=offset)
        if self._db_available:
            findings = self._db_service.get_findings(
                severity=severity,
                data_source=data_source,
                cluster_id=cluster_id,
                min_anomaly_score=min_anomaly_score,
                state=state,
                search_query=search_query,
                limit=limit,
                offset=offset,
                sort_by=sort_by,
                sort_order=sort_order,
                timestamp_start=timestamp_start,
                timestamp_end=timestamp_end,
                exclusions=exclusions,
                dated_only=dated_only,
                spanning=spanning,
                late_until=late_until,
            )
            return FindingSchema.dump_many(findings)
        return []

    def get_findings_missing_enrichment(
        self,
        limit: int = 100,
        max_age_hours: Optional[int] = None,
        exclusions: str = "include",
        finding_ids: Optional[List[str]] = None,
    ) -> List[Dict]:
        """Findings the daemon never triaged (or whose triage failed); see
        ``DatabaseService.get_findings_missing_enrichment``."""
        if not self._db_available or not self._db_service:
            return []
        try:
            return self._db_service.get_findings_missing_enrichment(
                limit=limit,
                max_age_hours=max_age_hours,
                exclusions=exclusions,
                finding_ids=finding_ids,
            )
        except Exception as e:
            logger.error(f"Error in get_findings_missing_enrichment: {e}")
            return []

    def findings_missing_enrichment(self, **kwargs) -> List[Dict]:
        """As ``get_findings_missing_enrichment``, but a failed read raises
        instead of reading as "none due"."""
        if not self._db_available or not self._db_service:
            raise DatabaseError("database unavailable")
        return self._db_service.findings_missing_enrichment(**kwargs)

    def count_findings(
        self,
        severity: Optional[str] = None,
        data_source: Optional[str] = None,
        cluster_id: Optional[str] = None,
        min_anomaly_score: Optional[float] = None,
        state: Optional[str] = None,
        search_query: Optional[str] = None,
        exclusions: str = "include",
    ) -> int:
        if self._demo_mode and self._demo_service:
            # Demo findings have no analyst exclusions.
            if exclusions == "only":
                return 0
            return len(self._demo_service.get_findings(10000))
        if self._db_available:
            return self._db_service.count_findings(
                severity=severity,
                data_source=data_source,
                cluster_id=cluster_id,
                min_anomaly_score=min_anomaly_score,
                state=state,
                search_query=search_query,
                exclusions=exclusions,
            )
        return 0

    def get_findings_summary(
        self,
        severity: Optional[str] = None,
        data_source: Optional[str] = None,
        cluster_id: Optional[str] = None,
        min_anomaly_score: Optional[float] = None,
        state: Optional[str] = None,
        search_query: Optional[str] = None,
        exclusions: str = "include",
        top_ips: int = 0,
    ) -> Optional[Dict[str, Any]]:
        """``{total, by_severity, by_data_source, by_state}`` over every match,
        plus the ``top_ips`` busiest source and destination addresses if asked.

        Aggregated in SQL against the database, so it is not capped by the
        ``get_findings`` row limit (#1438). Demo mode tallies its sample rows.
        """
        if self._demo_mode and self._demo_service:
            findings = self._demo_service.get_findings(10000)
            summary: Dict[str, Any] = {
                "total": len(findings),
                "by_severity": _tally(findings, "severity"),
                "by_data_source": _tally(findings, "data_source"),
                # the demo rows carry no dismissal or case, so every one is open
                "by_state": {"open": len(findings)} if findings else {},
            }
            if top_ips:
                summary.update(_tally_ips(findings, top_ips))
            return summary
        if self._db_available:
            return self._db_service.summarize_findings(
                severity=severity,
                data_source=data_source,
                cluster_id=cluster_id,
                min_anomaly_score=min_anomaly_score,
                state=state,
                search_query=search_query,
                exclusions=exclusions,
                top_ips=top_ips,
            )
        # A failed aggregate also returns None. Only a successful read can establish zero.
        return None

    def get_finding(self, finding_id: str) -> Optional[Dict]:
        if self._demo_mode and self._demo_service:
            return self._demo_service.get_finding(finding_id)
        if self._db_available:
            finding = self._db_service.get_finding(finding_id)
            return FindingSchema.dump(finding) if finding else None
        return None

    def get_findings_by_technique(
        self,
        technique_id: str,
        limit: Optional[int] = None,
        exclusions: str = "include",
        min_confidence: float = 0.0,
        start_time=None,
        end_time=None,
    ) -> List[Dict]:
        """Findings predicting ``technique_id`` from the child table. DB only."""
        if not self._db_available or not self._db_service:
            return []
        try:
            findings = self._db_service.get_findings_by_technique(
                technique_id,
                limit=limit,
                exclusions=exclusions,
                min_confidence=min_confidence,
                start_time=start_time,
                end_time=end_time,
            )
            return FindingSchema.dump_many(findings)
        except Exception as e:
            logger.error(f"Error getting findings by technique from DB: {e}")
            return []

    def get_technique_severity_counts(
        self,
        min_confidence: float = 0.0,
        start_time=None,
        end_time=None,
        exclusions: str = "include",
    ) -> list:
        if not self._db_available or not self._db_service:
            return []
        try:
            return self._db_service.get_technique_severity_counts(
                min_confidence=min_confidence,
                start_time=start_time,
                end_time=end_time,
                exclusions=exclusions,
            )
        except Exception as e:
            logger.error(f"Error getting technique severity counts from DB: {e}")
            return []

    def count_unscored_technique_occurrences(
        self, start_time=None, end_time=None, exclusions: str = "include"
    ) -> int:
        if not self._db_available or not self._db_service:
            return 0
        try:
            return self._db_service.count_unscored_technique_occurrences(
                start_time=start_time, end_time=end_time, exclusions=exclusions
            )
        except Exception as e:
            logger.error("Error counting unscored technique occurrences from DB: %s", e)
            return 0

    def create_finding(self, finding_data: Dict) -> Optional[Dict]:
        if self._demo_mode and self._demo_service:
            return self._demo_service.create_finding(finding_data)
        if self._db_available:
            try:
                finding = self._db_service.create_finding(
                    finding_id=finding_data.get("finding_id"),
                    mitre_predictions=finding_data.get("mitre_predictions", {}),
                    anomaly_score=optional_float(finding_data.get("anomaly_score")),
                    timestamp=finding_data.get("timestamp") or None,
                    data_source=finding_data.get("data_source", "imported"),
                    title=finding_data.get("title"),
                    description=finding_data.get("description"),
                    entity_context=finding_data.get("entity_context"),
                    evidence_links=finding_data.get("evidence_links"),
                    cluster_id=finding_data.get("cluster_id"),
                    severity=finding_data.get("severity"),
                )
                return FindingSchema.dump(finding) if finding else None
            except Exception as e:
                logger.error(f"Error creating finding in DB: {e}")
                return None
        return None

    def update_finding(self, finding_id: str, **updates) -> bool:
        if self._demo_mode and self._demo_service:
            return self._demo_service.update_finding(finding_id, **updates)
        if self._db_available:
            try:
                return self._db_service.update_finding(finding_id, **updates)
            except Exception as e:
                logger.error(f"Error updating finding in DB: {e}")
                return False
        return False

    def write_ai_enrichment(
        self, finding_id: str, ai_enrichment: Dict, *, daemon: bool, **updates
    ) -> bool:
        if self._demo_mode and self._demo_service:
            return self._demo_service.write_ai_enrichment(
                finding_id, ai_enrichment, daemon=daemon, **updates
            )
        if self._db_available:
            try:
                return self._db_service.write_ai_enrichment(
                    finding_id, ai_enrichment, daemon=daemon, **updates
                )
            except Exception as e:
                logger.error("Error writing ai_enrichment in DB: %s", e)
                return False
        return False

    def get_cases(
        self,
        limit: int = 10000,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        offset: int = 0,
    ) -> List[Dict]:
        offset = max(offset, 0)
        if self._demo_mode and self._demo_service:
            cases = self._demo_service.get_cases(
                10000 if (status or priority) else offset + limit
            )
            if status:
                cases = [c for c in cases if c.get("status") == status]
            if priority:
                cases = [c for c in cases if c.get("priority") == priority]
            return cases[offset : offset + limit]
        if self._db_available:
            # A failed read raises: [] means the read worked and nothing matched.
            return CaseSchema.dump_many(
                self._db_service.get_cases(
                    status=status, priority=priority, limit=limit, offset=offset
                )
            )
        return []

    def get_cases_summary(self) -> Dict[str, Any]:
        """``{total, by_status, by_priority}`` for the case summary.

        Aggregated in SQL against the database, so it is not capped by the
        ``get_cases`` row limit (#1438). Demo mode tallies its sample rows.
        """
        if self._demo_mode and self._demo_service:
            cases = self._demo_service.get_cases(10000)
            # Sample cases belong to no team: Cases opens on all of them, so no limit.
            return {
                "open_cases": sum(1 for c in cases if c.get("status") != "closed"),
                "limited_to_teams": False,
                "demo_mode": True,
                "total": len(cases),
                "by_status": _tally(cases, "status"),
                "by_priority": _tally(cases, "priority"),
            }
        if self._db_available:
            summary = self._db_service.summarize_cases()
            if summary is not None:
                return summary
        return {"total": 0, "by_status": {}, "by_priority": {}}

    def get_case(self, case_id: str) -> Optional[Dict]:
        if self._demo_mode and self._demo_service:
            return self._demo_service.get_case(case_id)
        if self._db_available:
            try:
                # CaseSchema reads only finding ids; full findings would load
                # every finding's MITRE prediction rows for nothing (#3658).
                case = self._db_service.get_case(case_id)
                return CaseSchema.dump(case) if case else None
            except Exception as e:
                logger.error(f"Error getting case from DB: {e}")
                return None
        return None

    def create_case(
        self,
        title: str,
        finding_ids: List[str],
        priority: str = "medium",
        description: str = "",
        status: str = "open",
        case_id: Optional[str] = None,
        assignee: Optional[str] = None,
        readers: Optional[List[str]] = None,
        reader_teams: Optional[List[str]] = None,
        recheck_mark: Optional[Dict] = None,
    ) -> Optional[Dict]:
        if self._demo_mode and self._demo_service:
            return self._demo_service.create_case(
                title, finding_ids, priority, description, status, case_id
            )

        # Minted here unless the caller brought one. A caller that can derive a
        # stable id -- an agent handoff, whose document arrives twice -- gets an
        # idempotent create out of it, because cases.case_id is the primary key and
        # the second insert loses rather than opening a second case.
        if case_id is None:
            case_id = (
                f"case-{datetime.now().strftime('%Y-%m-%d')}-{uuid.uuid4().hex[:8]}"
            )

        if self._db_available:
            try:
                case = self._db_service.create_case(
                    case_id=case_id,
                    title=title,
                    finding_ids=finding_ids,
                    description=description,
                    status=status,
                    priority=priority,
                    assignee=assignee,
                    readers=readers,
                    reader_teams=reader_teams,
                    recheck_mark=recheck_mark,
                )
                return CaseSchema.dump(case) if case else None
            except case_trail_hook.RAISED:
                raise
            except TeamRefused:
                raise
            except Exception as e:
                logger.error(f"Error creating case in DB: {e}")
                return None
        return None

    def _demo_in(self, session) -> bool:
        """Demo mode, as the gate already read it on ``session`` when it took a
        case there: read again, it would need a second connection while the
        case is held, and the pool may be full of writes queued on that case."""
        if session is not None and "case_demo" in session.info:
            return session.info["case_demo"]
        return self._demo_mode

    def update_case(self, case_id: str, *, session=None, write=EDIT, **updates) -> bool:
        if self._demo_in(session) and self._demo_service:
            if case := self._demo_service.get_case(case_id):
                seal_demo_case(case, write)
            return self._demo_service.update_case(case_id, **updates)
        if self._db_available:
            try:
                return self._db_service.update_case(
                    case_id, session=session, write=write, **updates
                )
            except case_trail_hook.RAISED:
                raise
            except Exception as e:
                logger.error(f"Error updating case in DB: {e}")
                return False
        return False

    def append_to_case(
        self,
        case_id: str,
        entries: Dict[str, Any],
        *,
        session=None,
        wait=False,
        once=False,
        write=EDIT,
        **updates,
    ) -> Optional[bool]:
        """Add one entry to each list in ``entries`` (column -> entry) under the
        case's lock. True when written, None when there is no case, False when
        the write failed. See ``DatabaseService.append_to_case``."""
        if self._demo_in(session) and self._demo_service:
            case = self._demo_service.get_case(case_id)
            if not case:
                return None
            # Sealed and marked as a database case is (#6967); demo keeps no trail.
            seal_demo_case(case, write)
            activity = entries.get("activities")
            if (
                case.get("status") == "closed"
                and "status" not in updates
                and isinstance(activity, dict)
                and activity.get("activity_type") not in CLOSE_ACTIVITIES
            ):
                entries = {
                    **entries,
                    "activities": {**activity, "after_close": case.get("closed_at")},
                }
            lists = {k: [*(case.get(k) or []), e] for k, e in entries.items()}
            if "timeline" in lists:
                lists["timeline"].sort(key=lambda e: e.get("timestamp") or "")
            return self._demo_service.update_case(case_id, **lists, **updates)
        if self._db_available:
            try:
                return self._db_service.append_to_case(
                    case_id,
                    entries,
                    session=session,
                    wait=wait,
                    once=once,
                    write=write,
                    **updates,
                )
            except case_trail_hook.RAISED:
                raise
            except Exception as e:
                logger.error(f"Error appending to case in DB: {e}")
                return False
        return False

    def add_case_techniques(self, case_id: str, technique_ids: List[str]):
        """Union technique ids into the case's under its lock: ``{"added", "all"}``;
        None when there is no case, False when the write failed."""
        if self._demo_mode and self._demo_service:
            case = self._demo_service.get_case(case_id)
            if not case:
                return None
            seal_demo_case(case)
            before = set(case.get("mitre_techniques") or [])
            combined = sorted(before | set(technique_ids))
            if not self._demo_service.update_case(case_id, mitre_techniques=combined):
                return False
            return {"added": sorted(set(technique_ids) - before), "all": combined}
        if self._db_available:
            try:
                return self._db_service.add_case_techniques(case_id, technique_ids)
            except case_trail_hook.RAISED:
                raise
            except Exception as e:
                logger.error(f"Error adding techniques to case in DB: {e}")
                return False
        return False

    def delete_case(self, case_id: str) -> bool:
        if self._demo_mode and self._demo_service:
            return self._demo_service.delete_case(case_id)
        if self._db_available:
            try:
                return self._db_service.delete_case(case_id)
            except case_trail_hook.RAISED:
                raise
            except Exception as e:
                logger.error(f"Error deleting case from DB: {e}")
                return False
        return False

    def get_findings_by_case(self, case_id: str) -> List[Dict]:
        """Get all findings associated with a case.

        Args:
            case_id: ID of the case

        Returns:
            List of finding dictionaries
        """
        if self._demo_mode and self._demo_service:
            # Get case and extract finding IDs
            case = self._demo_service.get_case(case_id)
            if case and "finding_ids" in case:
                findings = []
                for fid in case["finding_ids"]:
                    finding = self._demo_service.get_finding(fid)
                    if finding:
                        findings.append(finding)
                return findings
            return []

        if self._db_available:
            try:
                # Get case with findings
                case = self._db_service.get_case(case_id, include_findings=True)
                if case and case.findings:
                    return FindingSchema.dump_many(case.findings)
                return []
            except Exception as e:
                logger.error(f"Error getting findings for case from DB: {e}")
                return []
        return []

    def add_finding_to_case(self, case_id: str, finding_id: str, *, wait=False):
        """Link one finding. See ``DatabaseService.add_finding_to_case``.

        False when the write failed or no database is available.
        """
        if self._demo_mode and self._demo_service:
            return self._demo_service.add_finding_to_case(case_id, finding_id)

        if self._db_available:
            try:
                return self._db_service.add_finding_to_case(
                    case_id, finding_id, wait=wait
                )
            except case_trail_hook.RAISED:
                raise
            except Exception as e:
                logger.error(f"Error adding finding to case in DB: {e}")
                return False
        return False

    def add_findings_to_case(self, case_id: str, finding_ids: List[str]):
        """Link many findings in one transaction. None when the case is missing.

        False when the write failed.
        """
        if self._demo_mode and self._demo_service:
            return self._demo_service.add_findings_to_case(case_id, finding_ids)

        if self._db_available:
            try:
                return self._db_service.add_findings_to_case(case_id, finding_ids)
            except case_trail_hook.RAISED:
                raise
            except Exception as e:
                logger.error(f"Error adding findings to case in DB: {e}")
                return False
        return None

    def remove_finding_from_case(self, case_id: str, finding_id: str):
        """Unlink one finding. See ``DatabaseService.remove_finding_from_case``.

        False when the write failed or no database is available.
        """
        if self._demo_mode and self._demo_service:
            return self._demo_service.remove_finding_from_case(case_id, finding_id)

        if self._db_available:
            try:
                return self._db_service.remove_finding_from_case(case_id, finding_id)
            except case_trail_hook.RAISED:
                raise
            except Exception as e:
                logger.error(f"Error removing finding from case in DB: {e}")
                return False
        return False


_database_data_service: Optional[DatabaseDataService] = None


def get_database_data_service() -> DatabaseDataService:
    """Return the process-wide DatabaseDataService singleton (#3666)."""
    global _database_data_service
    if _database_data_service is None:
        _database_data_service = DatabaseDataService()
    return _database_data_service
