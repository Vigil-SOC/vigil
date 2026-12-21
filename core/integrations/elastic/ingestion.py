"""
Elastic Security Ingestion Service - Ingest detection alerts from Elastic Security.

Fetches detection alerts via the Kibana Detections API and converts them to
findings. Without a Kibana URL the configured index pattern is read directly:
that is how alerts come off an OpenSearch-based Wazuh indexer, which has no
Kibana and stores every alert as a document in ``wazuh-alerts-4.x-*`` (4.x) or
every finding in ``wazuh-findings-v5-*`` (5.x). Documents are read by shape.
"""

import logging
import math
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping, Optional

from core.findings.source_evidence import rule_guide
from core.ingestion.siem_ingestion_service import SIEMIngestionService
from core.integrations._base.config import resolve
from core.integrations._base.config_gap import (
    report_config_complete,
    report_config_gap,
)
from core.integrations._base.ids import (
    EXTERNAL_ID_MAX,
    FINDING_ID_MAX,
    fit_id,
    instance_prefix,
)
from core.integrations.elastic.client import ElasticService
from core.integrations.elastic.descriptor import ELASTIC
from core.time import utcnow

logger = logging.getLogger(__name__)

# Wazuh rule levels run 0-16; 7 is where Wazuh's own classification starts
# calling an alert significant.
DEFAULT_MIN_RULE_LEVEL = 7
MAX_RULE_LEVEL = 16

# Vigil's case status, and the Elastic Security alert status it maps to.
# Anything else is sent as itself.
_ELASTIC_STATUS = {
    "acknowledged": "acknowledged",
    "in_progress": "acknowledged",
    "closed": "closed",
    "resolved": "closed",
    "open": "open",
    "new": "open",
}


def elastic_alert_status(status: str) -> str:
    """The alert status Elastic Security is asked to store."""
    return _ELASTIC_STATUS.get(status, status)


def min_rule_level_from_config(config: Mapping[str, Any]) -> int:
    """The minimum Wazuh rule level to ingest, defaulting to 7.

    The Settings form saves a cleared number field as 0, and level-0 rules
    never raise alerts, so 0 means unset rather than "ingest everything".
    """
    level = config.get("min_rule_level")
    if not level:
        return DEFAULT_MIN_RULE_LEVEL
    try:
        return max(1, min(MAX_RULE_LEVEL, int(level)))
    except (TypeError, ValueError):
        return DEFAULT_MIN_RULE_LEVEL


def _rule_level(level: Any) -> Optional[int]:
    """A whole-number Wazuh level, or None when it cannot be read.

    ``int(inf)`` raises ``OverflowError``. That used to escape the transform
    and drop the alert; an infinite level is unscored instead.
    """
    if isinstance(level, float) and not math.isfinite(level):
        return None
    try:
        return int(level)
    except (TypeError, ValueError, OverflowError):
        return None


def severity_for_rule_level(level: Any) -> str:
    """Map a Wazuh rule level (0-16) onto Vigil's severity scale."""
    value = _rule_level(level)
    if value is None:
        return "medium"
    if value >= 12:
        return "critical"
    if value >= 10:
        return "high"
    if value >= 7:
        return "medium"
    if value >= 4:
        return "low"
    return "info"


# Wazuh 5 rule levels are words, lowest first.
WAZUH5_LEVELS = ("informational", "low", "medium", "high", "critical")
_WAZUH5_SEVERITY = {"informational": "info"}


def wazuh5_level_floor(min_rule_level: int) -> List[str]:
    """The Wazuh 5 level words at or above the 4.x "Minimum Rule Level".

    1-6 is low and up, 7-11 medium and up, 12-14 high and up, 15-16 critical.
    """
    floor = 1 + sum(min_rule_level >= t for t in (7, 12, 15))
    return list(WAZUH5_LEVELS[floor:])


def wazuh_level_filter(min_rule_level: int) -> Dict[str, Any]:
    """One clause matching a 4.x alert or a 5.x finding at or above the floor."""
    return {
        "bool": {
            "should": [
                {"range": {"rule.level": {"gte": min_rule_level}}},
                {"terms": {"wazuh.rule.level": wazuh5_level_floor(min_rule_level)}},
            ],
            "minimum_should_match": 1,
        }
    }


def is_wazuh5(source: Mapping[str, Any]) -> bool:
    """A Wazuh 5 finding: ``wazuh.rule.level``, nested or flat-dotted."""
    return _dotted(source, "wazuh.rule.level") is not None


def is_wazuh_alert(source: Mapping[str, Any]) -> bool:
    """A Wazuh indexer document: its ``rule`` (4.x) or ``wazuh.rule`` (5.x) carries a level.

    Elastic Security alerts keep their rule under ``kibana.alert.rule.*`` (or
    legacy ``signal.rule``) and the ECS ``rule`` field set has no ``level``;
    a detection alert wrapping a forwarded Wazuh event stays a detection alert.
    """
    if "signal" in source or "kibana" in source:
        return False
    if any(k.startswith("kibana.alert.") for k in source):
        return False
    if is_wazuh5(source):
        return True
    rule = source.get("rule")
    return isinstance(rule, dict) and rule.get("level") is not None


# Entra sign-in categories where an application, not a person, signed in.
APP_SIGNINS = ("ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs")


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _add(bucket: List[str], value: Any) -> None:
    if value and str(value) not in bucket:
        bucket.append(str(value))


def _dotted(doc: Any, path: str) -> Any:
    """A dotted field nested, flat-dotted, or any mix of the two."""
    if not isinstance(doc, Mapping):
        return None
    if doc.get(path) is not None:
        return doc[path]
    head, _, rest = path.partition(".")
    while rest:
        value = _dotted(doc.get(head), rest)
        if value is not None:
            return value
        nxt, _, rest = rest.partition(".")
        head = f"{head}.{nxt}"
    return None


def gen_ai_agent(source: Mapping[str, Any]) -> Optional[str]:
    """The OTel GenAI agent a document names: ``gen_ai.agent.name``, else its id.

    Read at the root and under the OTel-native ``attributes`` prefix. Only one
    is returned, so one agent never yields two ``agent:`` keys.
    """
    for field in ("gen_ai.agent.name", "gen_ai.agent.id"):
        for doc in (source, source.get("attributes")):
            value = _dotted(doc, field)
            if value not in (None, "") and not isinstance(value, (Mapping, list)):
                return str(value)
    return None


def _rule_guide(source: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The alert's rule note and false positives: flat-dotted, nested, then legacy signal."""
    kibana = source.get("kibana")
    nested = kibana.get("alert") if isinstance(kibana, dict) else None
    nested = nested.get("rule") if isinstance(nested, dict) else None
    signal = source.get("signal")
    legacy = signal.get("rule") if isinstance(signal, dict) else None
    forms = [
        {
            "note": source.get("kibana.alert.rule.note"),
            "false_positives": source.get("kibana.alert.rule.false_positives"),
        },
        nested if isinstance(nested, dict) else {},
        legacy if isinstance(legacy, dict) else {},
    ]
    note = next((f.get("note") for f in forms if f.get("note")), None)
    fps = next(
        (f.get("false_positives") for f in forms if f.get("false_positives")), None
    )
    return rule_guide(note, fps)


def _wazuh4_fields(source: Mapping[str, Any]) -> Dict[str, Any]:
    """A 4.x alert (``wazuh-alerts-4.x-*``, Wazuh's own schema) read into common fields."""
    rule = source.get("rule") or {}
    agent = source.get("agent") or {}
    data = source.get("data") or {}
    win = data.get("win") or {}
    eventdata = win.get("eventdata") or {}
    mitre = rule.get("mitre") or {}
    title = rule.get("description") or "Wazuh Alert"
    hosts = [agent.get("name")]
    if agent.get("id") == "000":
        # Agent 000 is the manager; for syslog it relays, the sending host
        # is the one the predecoder saw.
        hosts.append((source.get("predecoder") or {}).get("hostname"))
    level = rule.get("level")
    parsed = _rule_level(level)
    return {
        "title": title,
        # Windows eventchannel alerts carry no full_log.
        "description": source.get("full_log")
        or (win.get("system") or {}).get("message")
        or title,
        "level": level,
        "severity": severity_for_rule_level(level),
        "score": (
            round(min(max(parsed, 0), 15) / 15, 2) if parsed is not None else None
        ),
        "rule_id": rule.get("id", ""),
        "groups": _as_list(rule.get("groups")),
        "technique_ids": _as_list(mitre.get("id")),
        "tactics": _as_list(mitre.get("tactic")),
        "techniques": _as_list(mitre.get("technique")),
        "agent_id": agent.get("id", ""),
        "agent_name": agent.get("name", ""),
        "src_ips": [data.get("srcip"), eventdata.get("ipAddress")],
        "dest_ips": [data.get("dstip")],
        "hostnames": hosts,
        "usernames": [
            data.get("srcuser"),
            data.get("dstuser"),
            eventdata.get("targetUserName"),
            eventdata.get("subjectUserName"),
        ],
    }


def _wazuh5_fields(source: Mapping[str, Any]) -> Dict[str, Any]:
    """A 5.x finding (``wazuh-findings-v5-*``: ``wazuh.*`` plus ECS) read into common fields."""

    def get(path: str) -> Any:
        return _dotted(source, path)

    title = get("wazuh.rule.title") or get("wazuh.rule.description") or "Wazuh Finding"
    level = str(get("wazuh.rule.level")).strip().lower()
    rank = WAZUH5_LEVELS.index(level) if level in WAZUH5_LEVELS else None
    return {
        "title": title,
        "description": get("message") or title,
        "level": get("wazuh.rule.level"),
        "severity": (
            _WAZUH5_SEVERITY.get(level, level) if rank is not None else "medium"
        ),
        "score": (
            round((rank + 1) / len(WAZUH5_LEVELS), 2) if rank is not None else None
        ),
        "rule_id": get("wazuh.rule.id") or "",
        "groups": _as_list(get("wazuh.rule.tags")),
        "technique_ids": _as_list(get("wazuh.rule.mitre.technique.id"))
        + _as_list(get("wazuh.rule.mitre.subtechnique.id")),
        "tactics": _as_list(get("wazuh.rule.mitre.tactic.name")),
        "techniques": _as_list(get("wazuh.rule.mitre.technique.name"))
        + _as_list(get("wazuh.rule.mitre.subtechnique.name")),
        "agent_id": get("wazuh.agent.id") or "",
        "agent_name": get("wazuh.agent.name") or "",
        "src_ips": _as_list(get("source.ip")),
        "dest_ips": _as_list(get("destination.ip")),
        "hostnames": _as_list(get("wazuh.agent.name")) + _as_list(get("host.name")),
        "usernames": _as_list(get("user.name")),
    }


def wazuh_finding(
    alert: Dict[str, Any], alert_id: str, finding_id: str, data_source: str
) -> Dict[str, Any]:
    """A finding from a Wazuh indexer document, 4.x alert or 5.x finding.

    The one Wazuh transform: the Elastic and OpenSearch integrations both call it.
    """
    source = alert.get("_source") or {}
    f = _wazuh5_fields(source) if is_wazuh5(source) else _wazuh4_fields(source)
    entity_context: Dict[str, List[str]] = {
        key: [] for key in ("src_ips", "dest_ips", "hostnames", "usernames")
    }
    for key, bucket in entity_context.items():
        for value in f[key]:
            _add(bucket, value)
    return {
        "finding_id": finding_id,
        "external_id": fit_id("", alert_id, EXTERNAL_ID_MAX),
        "data_source": data_source,
        "timestamp": source.get("@timestamp")
        or source.get("timestamp")
        or utcnow().isoformat(),
        "severity": f["severity"],
        "title": f["title"],
        "description": str(f["description"])[:500],
        "entity_context": entity_context,
        "raw_data": alert,
        "anomaly_score": f["score"],
        "mitre_predictions": {str(tid): None for tid in f["technique_ids"] if tid},
        "metadata": {
            "elastic_alert_id": alert_id,
            "vendor": "wazuh",
            "wazuh_alert_id": source.get("id", alert_id),
            "rule_id": f["rule_id"],
            "rule_level": f["level"],
            "rule_name": f["title"],
            "rule_groups": f["groups"],
            "mitre_tactics": f["tactics"],
            "mitre_techniques": f["techniques"],
            "agent_id": f["agent_id"],
            "agent_name": f["agent_name"],
            "index": alert.get("_index", ""),
        },
    }


class ElasticIngestion(SIEMIngestionService):
    """Elastic Security ingestion service."""

    def __init__(self, integration_id: Optional[str] = None):
        super().__init__(integration_id)
        self.siem_name = "Elastic Security"
        self.config = resolve(ELASTIC, integration_id=integration_id)
        self.min_rule_level = min_rule_level_from_config(self.config)
        self._elastic_service: Optional[ElasticService] = None

    def _get_elastic_service(self) -> Optional[ElasticService]:
        if self._elastic_service:
            return self._elastic_service

        # Constructor errors propagate: a configured source that cannot build
        # its client is failing, not empty (#1573). A missing URL stays a quiet [].
        host = self.config.get("elasticsearch_url")
        if not host:
            report_config_gap(logger, "Elastic", ["elasticsearch_url"])
            return None
        report_config_complete(logger, "Elastic")

        # resolve() always returns every declared field, so a .get(k, True)
        # default would never fire — verify_ssl is present-but-None when unset.
        verify = (
            True
            if self.config.get("verify_ssl") is None
            else self.config.get("verify_ssl")
        )
        self._elastic_service = ElasticService(
            elasticsearch_url=host,
            kibana_url=self.config.get("kibana_url"),
            api_key=self.config.get("api_key"),
            username=self.config.get("username"),
            password=self.config.get("password"),
            verify_ssl=verify,
            index_pattern=self.config.get("index_pattern")
            or ".alerts-security.alerts-default",
            ca_cert_path=self.config.get("ca_cert_path"),
        )
        return self._elastic_service

    async def fetch_alerts(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100,
        oldest_first: bool = False,
    ) -> List[Dict[str, Any]]:
        """Fetch detection alerts in the window.

        ``oldest_first`` is what federation asks for: a batch that fills
        ``limit`` must be a contiguous oldest-first prefix of the window so the
        cursor can stop at its newest alert. The default keeps the newest-first
        order the daemon poller has always read.
        """
        try:
            svc = self._get_elastic_service()
            if not svc:
                return []

            if not start_time:
                start_time = utcnow() - timedelta(hours=24)

            time_filter: Dict[str, Any] = {
                "bool": {
                    "filter": [
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": start_time.isoformat() + "Z",
                                    **(
                                        {"lte": end_time.isoformat() + "Z"}
                                        if end_time
                                        else {}
                                    ),
                                }
                            }
                        }
                    ]
                }
            }

            # No Kibana: read the index pattern directly (a Wazuh indexer).
            # Always oldest first, with _doc as a stable tiebreaker (sorting on
            # _id needs id fielddata on Elasticsearch 8).
            if not svc.kibana_url:
                time_filter["bool"]["filter"].append(
                    wazuh_level_filter(self.min_rule_level)
                )
                result = await svc.search(
                    query=time_filter,
                    size=limit,
                    sort=[{"@timestamp": {"order": "asc"}}, {"_doc": {"order": "asc"}}],
                )
                if result is None:
                    raise RuntimeError(
                        f"Elastic index search failed: {svc.index_pattern}"
                    ) from svc.last_search_error
                hits = result.get("hits", {}).get("hits", [])
                logger.info(f"Fetched {len(hits)} alerts from {svc.index_pattern}")
                return hits

            result = await svc.fetch_detection_alerts(
                query=time_filter,
                size=limit,
                sort_order="asc" if oldest_first else "desc",
            )
            if result is None:
                # The client returns None on any request failure.
                raise RuntimeError(
                    "Elastic detection alert search failed"
                ) from svc.last_search_error

            hits = result.get("hits", {}).get("hits", [])
            logger.info(f"Fetched {len(hits)} detection alerts from Elastic Security")
            return hits
        except Exception as e:
            logger.error(f"Error fetching Elastic alerts: {e}")
            # Raise, not []: federation must record the failure and keep its cursor.
            raise

    def transform_alert_to_finding(
        self, alert: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        try:
            source = alert.get("_source", {})
            alert_id = str(alert.get("_id", uuid.uuid4().hex[:12]))
            # Kibana detection alert ids are 64-char SHA-256 hex, which don't
            # fit findings.finding_id. Ids that fit are left as they were; the
            # full id stays in external_id (bounded) and in
            # metadata.elastic_alert_id, which upstream status sync uses.
            finding_id = fit_id(
                instance_prefix("elastic-", self.integration_id),
                alert_id,
                FINDING_ID_MAX,
            )

            if is_wazuh_alert(source):
                return wazuh_finding(
                    alert, alert_id, finding_id, self.integration_id or "elastic"
                )

            # Title from kibana.alert.rule.name or signal.rule.name
            kibana_alert = source.get("kibana.alert.rule.name") or ""
            signal = source.get("signal", {})
            rule = signal.get("rule", {})
            title = (
                kibana_alert
                or rule.get("name")
                or source.get("rule", {}).get("name")
                or "Elastic Security Alert"
            )

            description = (
                source.get("kibana.alert.rule.description")
                or rule.get("description")
                or source.get("message", "")
            )

            # Severity
            raw_severity = (
                source.get("kibana.alert.severity")
                or rule.get("severity")
                or source.get("event", {}).get("severity")
                or "medium"
            )
            severity = self.normalize_severity(raw_severity)

            # Entities
            entity_context: Dict[str, Any] = {
                "src_ips": [],
                "dest_ips": [],
                "hostnames": [],
                "usernames": [],
                "agents": [],
            }

            # Source / destination IPs
            src = source.get("source", {})
            dst = source.get("destination", {})
            if src.get("ip"):
                entity_context["src_ips"].append(str(src["ip"]))
            if dst.get("ip"):
                entity_context["dest_ips"].append(str(dst["ip"]))

            # Host
            host = source.get("host", {})
            if host.get("name"):
                entity_context["hostnames"].append(str(host["name"]))

            # User
            user = source.get("user", {})
            if user.get("name"):
                entity_context["usernames"].append(str(user["name"]))
            elif _dotted(source, "azure.signinlogs.category") in APP_SIGNINS:
                # An Entra service-principal or managed-identity sign-in has no
                # user.name: the app that signed in is
                # azure.signinlogs.properties.app_id (#6588). Only for these, as a
                # person's sign-in names its client app in the same field.
                _add(
                    entity_context["usernames"],
                    _dotted(source, "azure.signinlogs.properties.app_id"),
                )

            # The calling AI agent (OTel GenAI), so the finding carries an agent: key
            agent = gen_ai_agent(source)
            if agent:
                entity_context["agents"].append(agent)

            # MITRE ATT&CK from rule threat metadata
            mitre_predictions: Dict[str, Optional[float]] = {}
            threats = source.get("kibana.alert.rule.threat", []) or rule.get(
                "threat", []
            )
            if isinstance(threats, list):
                for threat in threats:
                    technique = threat.get("technique", [])
                    if isinstance(technique, list):
                        for t in technique:
                            tid = t.get("id")
                            if tid:
                                mitre_predictions[tid] = None

            # The rule author's investigation guide, read before raw_data is bounded.
            guide = _rule_guide(source)
            if guide:
                entity_context["rule_guide"] = guide

            return {
                "finding_id": finding_id,
                "external_id": fit_id("", alert_id, EXTERNAL_ID_MAX),
                "data_source": self.integration_id or "elastic",
                "timestamp": source.get("@timestamp", utcnow().isoformat()),
                "severity": severity,
                "title": title,
                "description": description[:500] if description else "",
                "entity_context": entity_context,
                "raw_data": alert,
                "anomaly_score": None,
                "mitre_predictions": mitre_predictions,
                "metadata": {
                    "elastic_alert_id": alert_id,
                    "rule_id": (
                        source.get("kibana.alert.rule.uuid") or rule.get("id", "")
                    ),
                    "rule_name": title,
                    "index": alert.get("_index", ""),
                    "kibana_case_ids": source.get("kibana.alert.case_ids", []),
                },
            }
        except Exception as e:
            logger.error(f"Error transforming Elastic alert: {e}")
            return None

    def calls_kibana(self) -> bool:
        """Whether a status push would leave this process at all.

        No Elasticsearch URL, or a URL with no Kibana, returns before any
        request. Alert status lives in Kibana; an indexer has none to update.
        """
        svc = self._get_elastic_service()
        return bool(svc and svc.kibana_url)

    async def push_alert_status(self, alert_id: str, status: str) -> Optional[int]:
        """HTTP status from Kibana, or None when ``calls_kibana`` is false.

        Timeouts and connection errors propagate. A 4xx or 5xx is the status
        code, not an exception.
        """
        svc = self._get_elastic_service()
        if not svc or not svc.kibana_url:
            return None
        return await svc.update_alert_status([alert_id], elastic_alert_status(status))

    async def update_upstream_alert_status(
        self,
        alert_id: str,
        status: str,
        note: Optional[str] = None,
    ) -> bool:
        """Push a status change back to Elastic Security."""
        try:
            code = await self.push_alert_status(alert_id, status)
        except Exception as exc:
            logger.error("Error updating alert status: %s", exc)
            return False
        return code is not None and code < 400
