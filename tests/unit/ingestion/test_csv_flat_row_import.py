"""Flat-header CSV exports (RITA's beacon view) through the generic upload path.

RITA titles its columns ("Source IP", "Beacon Score", "Severity"). The generic
CSV reader used to find none of that: entity_context stayed None, so the
IP-exclusion filter and the beaconing-review skill saw no addresses, severity
kept its capital letter, and every re-upload minted fresh uuid finding ids.
"""

from core.ingestion.ingestion_service import IngestionService

RITA_HEADER = (
    "Severity,Source IP,Destination IP,FQDN,Beacon Score,Strobe,Total Duration,"
    "Long Connection Score,Subdomains,C2 Over DNS Score,Threat Intel,Prevalence,"
    "First Seen,Missing Host Header,Connection Count,Total Bytes,"
    "Port:Proto:Service,Modifiers"
)
RITA_ROW = (
    "High,10.55.182.100,13.107.3.128,,1,false,1846.4698419999997,0,0,0,false,"
    '0.08333333333333333,23 hours ago,false,30,324592,"443:tcp:ssl",""'
)


def _service():
    return IngestionService()


def _rita_row():
    import csv
    from io import StringIO

    return next(csv.DictReader(StringIO(f"{RITA_HEADER}\n{RITA_ROW}")))


def test_flat_headers_land_src_ip_and_dst_ip_in_entity_context():
    finding = _service()._csv_row_to_finding(_rita_row(), "rita")
    context = finding["entity_context"]
    assert context["src_ip"] == "10.55.182.100"
    assert context["dst_ip"] == "13.107.3.128"


def test_severity_lands_in_the_lowercase_vocabulary():
    finding = _service()._csv_row_to_finding(_rita_row(), "rita")
    assert finding["severity"] == "high"


def test_beacon_score_lands_as_the_anomaly_score():
    finding = _service()._csv_row_to_finding(_rita_row(), "rita")
    assert finding["anomaly_score"] == 1.0


def test_pair_gets_a_title_and_the_upload_label_as_data_source():
    finding = _service()._csv_row_to_finding(_rita_row(), "rita")
    assert finding["title"] == "10.55.182.100 → 13.107.3.128"
    assert finding["data_source"] == "rita"


def test_finding_id_is_content_derived_so_a_reupload_dedupes():
    service = _service()
    first = service._csv_row_to_finding(_rita_row(), "rita")
    second = service._csv_row_to_finding(_rita_row(), "rita")
    assert first["finding_id"] == second["finding_id"]


def test_a_data_source_column_in_the_file_beats_the_upload_label():
    row = _rita_row()
    row["data_source"] = "zeek"
    finding = _service()._csv_row_to_finding(row, "rita")
    assert finding["data_source"] == "zeek"


def test_an_entity_context_column_still_wins_over_the_flat_columns():
    row = _rita_row()
    row["entity_context"] = '{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}'
    finding = _service()._csv_row_to_finding(row, "rita")
    assert finding["entity_context"]["src_ip"] == "10.0.0.1"
    assert "raw_features" not in finding["entity_context"]
