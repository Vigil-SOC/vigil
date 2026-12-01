"""The beacon engine over a real Zeek conn.log.

The fixture is ``data/conn-research.log.gz``: a slice of the conn.log from
the CSE-CIC-IDS2018 Friday-16-02-2018 capture (a day of enterprise traffic
published for security research, Zeek/Bro logs from the original pcap). The
slice keeps the pairs that show each shape the engine is meant to tell apart
— a strobe, a near-perfect beacon, and two long connections — plus a little
ordinary traffic, so one file exercises every branch of the sweep.

Scores are asserted loosely on purpose. This test asks that real traffic
sorts into the right shapes, not that a particular pair keeps a particular
decimal.
"""

import gzip
from pathlib import Path

import pytest

from core.ingestion.beacon_scoring import parse_conn_log_tsv, score_conn_log
from services.daemon.beacon_sweep import (
    BeaconSweepConfig,
    build_beacon_findings,
    run_beacon_sweep,
)
from tests.unit.test_beacon_sweep import FakeDataService

FIXTURE = Path(__file__).parent / "data" / "conn-research.log.gz"

# The pairs the slice was cut to keep, by what they show.
STROBE_PAIR = ("192.168.88.2", "165.227.88.15")
BEACON_PAIR = ("10.55.182.100", "13.107.3.128")
LONG_CONN_PAIR = ("10.55.100.111", "172.217.8.198")


@pytest.fixture(scope="module")
def real_conn_log(tmp_path_factory):
    """Decompress the gzipped fixture once for the module."""
    plain = tmp_path_factory.mktemp("zeek") / "conn.log"
    plain.write_bytes(gzip.decompress(FIXTURE.read_bytes()))
    return plain


@pytest.fixture(scope="module")
def real_scored(real_conn_log):
    records = parse_conn_log_tsv(real_conn_log)
    assert len(records) > 50_000, "fixture lost rows: real traffic, not a toy"
    return score_conn_log(records)


def _pair(scored, pair):
    for beacon in scored:
        if (beacon.source, beacon.destination) == pair:
            return beacon
    raise AssertionError(f"pair {pair} missing from the scored fixture")


class TestRealConnLog:
    def test_a_real_strobe_is_classified_as_one(self, real_scored):
        strobe = _pair(real_scored, STROBE_PAIR)
        assert strobe.is_strobe
        assert strobe.connections >= 86_400
        # A strobe carries the fixed impact score, not four subscores.
        assert strobe.score.score == 0.8
        assert strobe.score.timestamp_score == 0.0

    def test_a_real_beacon_scores_near_perfect(self, real_scored):
        beacon = _pair(real_scored, BEACON_PAIR)
        assert not beacon.is_strobe
        assert beacon.score.score >= 0.95

    def test_a_real_long_connection_carries_its_summed_duration(self, real_scored):
        pair = _pair(real_scored, LONG_CONN_PAIR)
        # Over 12 hours of connection time spread across many connections:
        # the beacon score alone is not what puts this pair on the board.
        assert pair.total_duration > 12 * 3600
        assert pair.score.score < 0.9

    def test_findings_span_the_severity_bands(self, real_scored):
        findings = build_beacon_findings(real_scored, min_score=0.2)
        severities = {finding["severity"] for finding in findings}
        assert "critical" in severities
        assert len(severities) >= 2, "real traffic should not land in one band"
        for finding in findings:
            assert finding["data_source"] == "zeek"
            assert finding["external_id"].startswith("zeek:")

    def test_the_sweep_runs_end_to_end_on_the_real_log(self, real_conn_log):
        service = FakeDataService()
        stats = run_beacon_sweep(
            service, BeaconSweepConfig(conn_log_path=str(real_conn_log))
        )
        assert stats["pairs"] >= 3
        assert stats["created"] == stats["pairs"]
        assert stats["failed"] == 0
        titles = [finding["title"] for finding in service.created]
        assert any(title.startswith("Strobe") for title in titles)
        assert any(title.startswith("Beacon") for title in titles)
