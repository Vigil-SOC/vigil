"""Unit tests for the beacon sweep wiring (conn.log -> Findings)."""

from core.ingestion.beacon_scoring import BeaconScore, ConnectionRecord, ScoredBeacon
from services.daemon.beacon_sweep import (
    BeaconSweepConfig,
    beacon_finding_id,
    build_beacon_findings,
    run_beacon_sweep,
    severity_for_threat,
)

BASE = 1517338924


def _score(score: float = 1.0) -> BeaconScore:
    return BeaconScore(
        score=score,
        timestamp_score=score,
        datasize_score=score,
        histogram_score=score,
        duration_score=score,
        total_hours_seen=24,
        longest_run_hours=24,
        timestamp_mode=3600,
        timestamp_mode_count=23,
        datasize_mode=1000,
        datasize_mode_count=24,
    )


def _pair(
    source: str = "10.0.0.1",
    destination: str = "93.1.1.1",
    score: float = 1.0,
    is_strobe: bool = False,
    total_duration: float = 0.0,
) -> ScoredBeacon:
    return ScoredBeacon(
        source, destination, 24, _score(score), is_strobe, total_duration
    )


class FakeDataService:
    """Records create/update calls and remembers ids it has seen."""

    def __init__(self, known_ids=()):
        self.known = set(known_ids)
        self.created: list[dict] = []
        self.updated: dict[str, dict] = {}

    def get_finding(self, finding_id):
        return {"finding_id": finding_id} if finding_id in self.known else None

    def create_finding(self, finding_data):
        self.created.append(finding_data)
        self.known.add(finding_data["finding_id"])
        return finding_data

    def update_finding(self, finding_id, **updates):
        self.updated[finding_id] = updates
        return True


class TestSeverityForThreat:
    def test_category_scores_map_to_severities(self):
        assert severity_for_threat(0.8) == "critical"
        assert severity_for_threat(0.7) == "high"
        assert severity_for_threat(0.5) == "medium"
        assert severity_for_threat(0.3) == "low"

    def test_below_the_lowest_category_is_no_severity(self):
        assert severity_for_threat(0.19) is None
        assert severity_for_threat(0.0) is None


class TestFindingIdentity:
    def test_id_is_stable_per_pair(self):
        assert beacon_finding_id("10.0.0.1", "93.1.1.1") == beacon_finding_id(
            "10.0.0.1", "93.1.1.1"
        )

    def test_id_differs_per_pair(self):
        assert beacon_finding_id("10.0.0.1", "93.1.1.1") != beacon_finding_id(
            "10.0.0.2", "93.1.1.1"
        )


class TestBuildBeaconFindings:
    def test_perfect_beacon_becomes_a_critical_finding(self):
        findings = build_beacon_findings([_pair()], min_score=0.2)
        assert len(findings) == 1
        finding = findings[0]
        assert finding["data_source"] == "zeek"
        assert finding["anomaly_score"] == 0.8
        assert finding["severity"] == "critical"
        assert finding["external_id"] == "zeek:10.0.0.1->93.1.1.1"

    def test_address_keys_are_visible_to_the_ip_filter(self):
        # finding_ips() reads FINDING_IP_KEYS; src_ip/dst_ip are in that list,
        # bare source/destination are not.
        finding = build_beacon_findings([_pair()], min_score=0.2)[0]
        context = finding["entity_context"]
        assert context["src_ip"] == "10.0.0.1"
        assert context["dst_ip"] == "93.1.1.1"
        assert "source" not in context

    def test_subscores_ride_in_the_entity_context(self):
        finding = build_beacon_findings([_pair()], min_score=0.2)[0]
        subs = finding["entity_context"]["subscores"]
        assert subs == {
            "timestamp": 1.0,
            "datasize": 1.0,
            "duration": 1.0,
            "histogram": 1.0,
        }

    def test_pair_below_the_floor_is_dropped(self):
        # a beacon score of 0.4 sits under the base threshold: no threat
        findings = build_beacon_findings([_pair(score=0.4)], min_score=0.2)
        assert findings == []

    def test_strobe_pair_is_titled_as_a_strobe(self):
        findings = build_beacon_findings([_pair(score=0.0, is_strobe=True)], 0.2)
        assert findings[0]["title"].startswith("Strobe")
        assert findings[0]["entity_context"]["is_strobe"] is True

    def test_long_connection_can_carry_a_quiet_beacon(self):
        # beacon score under base, but 12h of summed duration tops the scale
        findings = build_beacon_findings(
            [_pair(score=0.0, total_duration=12 * 3600)], min_score=0.2
        )
        assert findings[0]["severity"] == "critical"


class TestRunBeaconSweep:
    def _write_log(self, path, interval: int, count: int, duration: float):
        lines = [
            "#separator \\x09",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p"
            "\tduration\torig_bytes\tresp_bytes",
            "#types\ttime\tstring\taddr\tport\taddr\tport\tinterval" "\tcount\tcount",
        ]
        for i in range(count):
            ts = BASE + i * interval
            lines.append(
                f"{ts}.0\tC{i}\t10.0.0.1\t100{i}\t93.1.1.1\t443"
                f"\t{duration}\t100\t200"
            )
        path.write_text("\n".join(lines))

    def test_missing_path_is_a_noop(self, tmp_path):
        service = FakeDataService()
        config = BeaconSweepConfig(conn_log_path=str(tmp_path / "absent.log"))
        assert run_beacon_sweep(service, config) == {
            "pairs": 0,
            "created": 0,
            "updated": 0,
            "failed": 0,
        }
        assert service.created == []

    def test_unreadable_log_is_a_noop_not_a_crash(self, tmp_path):
        config = BeaconSweepConfig(conn_log_path=str(tmp_path))  # a directory
        service = FakeDataService()
        stats = run_beacon_sweep(service, config)
        assert stats["pairs"] == 0

    def test_sweep_creates_findings_for_scored_pairs(self, tmp_path):
        log = tmp_path / "conn.log"
        self._write_log(log, interval=3600, count=24, duration=30.5)
        service = FakeDataService()
        stats = run_beacon_sweep(service, BeaconSweepConfig(conn_log_path=str(log)))
        assert stats["pairs"] == 1
        assert stats["created"] == 1
        assert service.created[0]["external_id"] == "zeek:10.0.0.1->93.1.1.1"

    def test_second_sweep_updates_instead_of_duplicating(self, tmp_path):
        log = tmp_path / "conn.log"
        self._write_log(log, interval=3600, count=24, duration=30.5)
        config = BeaconSweepConfig(conn_log_path=str(log))
        first = run_beacon_sweep(FakeDataService(), config)
        assert first["created"] == 1

        service = FakeDataService()
        known_id = beacon_finding_id("10.0.0.1", "93.1.1.1")
        service.known.add(known_id)
        second = run_beacon_sweep(service, config)
        assert second["created"] == 0
        assert second["updated"] == 1
        assert known_id in service.updated
