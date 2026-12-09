"""Synthetic installs for the source profile, score analytics and exports tests.

Three shapes, none naming a real customer or vendor: a scoring model alone
(``loglm``), two rule-based sources (``siem_a``, ``edr_b``), and all three.
Addresses are RFC 5737 documentation ranges and hosts are example.com names.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List

import pytest

PG_DSN = os.environ.get("VIGIL_TEST_PG_DSN")
needs_pg = pytest.mark.skipif(not PG_DSN, reason="VIGIL_TEST_PG_DSN is not set")

NOW = datetime(2026, 6, 15, 12, 0, 0)


def finding(
    finding_id: str,
    data_source: str,
    *,
    score: float | None = None,
    minutes_ago: int = 60,
    severity: str = "medium",
    context: Dict[str, Any] | None = None,
    ip_addresses: List[str] | None = None,
) -> Dict[str, Any]:
    return {
        "finding_id": finding_id,
        "data_source": data_source,
        "anomaly_score": score,
        "severity": severity,
        "created_at": NOW - timedelta(minutes=minutes_ago),
        "timestamp": NOW - timedelta(minutes=minutes_ago + 1),
        "title": f"Synthetic {data_source} finding",
        "description": "Synthetic finding for tests",
        "entity_context": context or {},
        "ip_addresses": ip_addresses or [],
    }


def flow_evidence(n: int = 2) -> Dict[str, Any]:
    return {
        "version": 1,
        "telemetry_kind": "netflow",
        "schema_id": "netflow.v1",
        "status": "available",
        "provenance": "embedded",
        "total_records": n,
        "records": [
            {
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.7",
                "dst_port": 443 + i,
                "bytes": 1200 * (i + 1),
            }
            for i in range(n)
        ],
    }


def loglm_only() -> List[Dict[str, Any]]:
    return [
        finding(
            f"loglm-{i}",
            "loglm",
            score=0.1 * i + 0.012345678901234567,
            context={
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.7",
                "source_evidence": flow_evidence(),
            },
            ip_addresses=["192.0.2.10", "198.51.100.7"],
        )
        for i in range(5)
    ]


def siem_edr() -> List[Dict[str, Any]]:
    return [
        finding(
            "siem-1",
            "siem_a",
            severity="high",
            context={"hostnames": ["web-01.example.com"], "rule_id": "R-100"},
        ),
        finding(
            "siem-2",
            "siem_a",
            context={"usernames": ["analyst@example.com"], "rule_name": "Brute force"},
        ),
        finding(
            "edr-1",
            "edr_b",
            severity="critical",
            context={"hostname": "laptop-7.example.com", "user": "jdoe"},
        ),
    ]


def mixed() -> List[Dict[str, Any]]:
    return [*loglm_only(), *siem_edr()]


def probe() -> List[Dict[str, Any]]:
    return [finding("probe-1", "probe", score=0.99, context={"rule_id": "self-test"})]


def insert_findings(factory, rows: Iterable[Dict[str, Any]]) -> None:
    from core.storage.models import Finding

    # Postgres computes ip_addresses from entity_context.
    with factory() as session:
        session.add_all(
            Finding(**{k: v for k, v in row.items() if k != "ip_addresses"})
            for row in rows
        )
        session.commit()
