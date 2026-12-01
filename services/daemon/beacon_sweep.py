"""Turn a Zeek conn.log into beacon Findings the daemon can persist.

The scoring itself lives in ``core.ingestion`` and stays pure. This module is
the wiring: it reads a conn.log, scores the pairs, and builds one Finding per
pair that reaches the threat floor. The Finding carries the pair's threat
level as its anomaly score and the subscores in ``entity_context``.

Two identities make a re-sweep update instead of duplicate. The finding id is
derived from the pair alone, so the same source/destination pair maps to the
same row every run. The external id is the pair's readable key, which the
``uniq_findings_source_extid`` index makes unique per data source.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from typing import Any, Optional, Sequence

from core.ingestion.beacon_scoring import (
    ConnectionRecord,
    ScoredBeacon,
    parse_conn_log_tsv,
    score_conn_log,
)
from core.ingestion.threat_scoring import score_pair_threat

logger = logging.getLogger(__name__)

DATA_SOURCE = "zeek"

# Threat level (the base score) to Finding severity. The four category scores
# the bucketed scorer can return map one-to-one onto the severities the daemon
# already gates on; a base score below the lowest category is not a threat.
_SEVERITY_BANDS = (
    (0.8, "critical"),
    (0.6, "high"),
    (0.4, "medium"),
    (0.2, "low"),
)


@dataclass(frozen=True)
class BeaconSweepConfig:
    """Where the conn.log is and which pairs become Findings."""

    conn_log_path: str = ""
    min_score: float = 0.2


def severity_for_threat(base_score: float) -> Optional[str]:
    """Map a pair's base threat score to a Finding severity, or None."""
    for floor, severity in _SEVERITY_BANDS:
        if base_score >= floor:
            return severity
    return None


def beacon_finding_id(source: str, destination: str) -> str:
    """A stable finding id for one pair, so re-sweeps hit the same row."""
    digest = hashlib.sha256(f"{source}->{destination}".encode()).hexdigest()[:16]
    return f"f-zeek-{digest}"


def build_beacon_findings(
    scored: Sequence[ScoredBeacon], min_score: float
) -> list[dict[str, Any]]:
    """Build one Finding dict per scored pair that reaches the threat floor.

    The address keys are ``src_ip``/``dst_ip`` on purpose: those are in
    ``FINDING_IP_KEYS``, so the IP-exclusion filter and IP search see the
    pair. A plain ``source``/``destination`` key would be invisible to both.
    """
    findings: list[dict[str, Any]] = []
    for pair in scored:
        threat = score_pair_threat(
            pair.score.score, pair.total_duration, pair.is_strobe
        )
        severity = severity_for_threat(threat.base_score)
        if severity is None or threat.base_score < min_score:
            continue
        kind = "Strobe" if pair.is_strobe else "Beacon"
        findings.append(
            {
                "finding_id": beacon_finding_id(pair.source, pair.destination),
                "external_id": f"zeek:{pair.source}->{pair.destination}",
                "data_source": DATA_SOURCE,
                "anomaly_score": threat.base_score,
                "severity": severity,
                "title": f"{kind} {pair.source} → {pair.destination}",
                "description": (
                    f"{kind} pair with {pair.connections} connections; "
                    f"beacon score {pair.score.score:.3f}."
                ),
                "entity_context": {
                    "src_ip": pair.source,
                    "dst_ip": pair.destination,
                    "connections": pair.connections,
                    "is_strobe": pair.is_strobe,
                    "beacon_score": pair.score.score,
                    "total_duration": pair.total_duration,
                    "subscores": {
                        "timestamp": pair.score.timestamp_score,
                        "datasize": pair.score.datasize_score,
                        "duration": pair.score.duration_score,
                        "histogram": pair.score.histogram_score,
                    },
                },
            }
        )
    return findings


def _upsert_finding(data_service: Any, finding: dict[str, Any]) -> str:
    """Insert the finding, or refresh it in place when the pair was seen before.

    Returns "created", "updated", or "failed" for the sweep's stats.
    """
    existing = data_service.get_finding(finding["finding_id"])
    if existing:
        ok = data_service.update_finding(
            finding["finding_id"],
            anomaly_score=finding["anomaly_score"],
            severity=finding["severity"],
            title=finding["title"],
            description=finding["description"],
            entity_context=finding["entity_context"],
        )
        return "updated" if ok else "failed"
    created = data_service.create_finding(finding)
    return "created" if created else "failed"


def run_beacon_sweep(data_service: Any, config: BeaconSweepConfig) -> dict[str, int]:
    """Score the configured conn.log and upsert its pairs as Findings.

    A missing or unreadable log is a no-op with a warning, not a crash: the
    sweep runs on a timer and one bad path must not stop the daemon.
    """
    stats = {"pairs": 0, "created": 0, "updated": 0, "failed": 0}
    if not config.conn_log_path:
        return stats
    try:
        records: list[ConnectionRecord] = parse_conn_log_tsv(config.conn_log_path)
    except OSError as exc:
        logger.warning(
            "Beacon sweep skipped: cannot read %s (%s)", config.conn_log_path, exc
        )
        return stats

    scored = score_conn_log(records)
    findings = build_beacon_findings(scored, config.min_score)
    stats["pairs"] = len(findings)
    for finding in findings:
        stats[_upsert_finding(data_service, finding)] += 1
    logger.info(
        "Beacon sweep: %d pairs (%d created, %d updated, %d failed)",
        stats["pairs"],
        stats["created"],
        stats["updated"],
        stats["failed"],
    )
    return stats
