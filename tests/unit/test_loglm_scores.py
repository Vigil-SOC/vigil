from datetime import datetime
from unittest.mock import Mock

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from core.daemon_config import OrchestratorConfig
from core.ingestion.ingestion_service import IngestionService
from services.api.triage_read import (
    NOISE_STATE,
    _model_verdict,
    _no_intake_row,
    _present,
)


def convert(row, source="ingest"):
    service = IngestionService.__new__(IngestionService)
    return service._parquet_row_to_finding({"sequence_id": "synthetic", **row}, source)


@pytest.mark.parametrize(
    ("pred", "confidence", "label", "expected"),
    [
        (0, 0.99, "Benign", 0.01),
        ("benign", 1.0, "Benign", 0.0),
        (1, 0.99, "Anomalous", 0.99),
        ("Malicious", 0.8, "Anomalous", 0.8),
        ("0", 0.5, "Benign", 0.5),
        ("1", 0.5, "Anomalous", 0.5),
    ],
)
def test_binary_confidence_is_for_predicted_class(pred, confidence, label, expected):
    finding = convert({"incident_pred": pred, "confidence_score": confidence})
    assert finding["anomaly_score"] == pytest.approx(expected)
    assert finding["entity_context"]["confidence_score"] == confidence
    assert _model_verdict(finding) == {"label": label, "confidence": confidence}


@pytest.mark.parametrize(
    "confidence", [None, float("nan"), float("inf"), "-inf", 1.1, -0.1, True]
)
def test_unusable_probability_has_no_score(confidence):
    finding = convert({"incident_pred": "benign", "confidence_score": confidence})
    assert finding["anomaly_score"] is None
    assert _model_verdict(finding) == {"label": "Benign", "confidence": None}


@pytest.mark.parametrize("prediction", [None, "", "unknown"])
def test_missing_prediction_is_unknown(prediction):
    finding = convert({"incident_pred": prediction, "confidence_score": 0.99})
    assert finding["anomaly_score"] is None
    assert finding["entity_context"]["confidence_score"] == 0.99
    assert _model_verdict(finding) is None


def test_unknown_prediction_in_binary_file_keeps_other_rows_binary(
    tmp_path, monkeypatch
):
    table = pa.table(
        {
            "sequence_id": ["s1", "s2", "s3"],
            "incident_pred": ["benign", "unknown", "anomalous"],
            "incident_logits": [[2.0, -2.0], [0.0, 0.0], [-2.0, 2.0]],
            "confidence_score": [0.99, 0.5, 0.95],
        }
    )
    path = tmp_path / "binary_with_unknown.parquet"
    pq.write_table(table, path)
    monkeypatch.setattr("core.storage.connection.get_db_manager", Mock())
    service = IngestionService()
    imported = []
    monkeypatch.setattr(service, "_ingest_finding_batch", imported.extend)
    service.ingest_parquet_file(path)
    assert len(imported) == 3
    assert imported[0]["anomaly_score"] == pytest.approx(0.01)
    assert _model_verdict(imported[0]) == {"label": "Benign", "confidence": 0.99}
    assert imported[1]["anomaly_score"] is None
    assert _model_verdict(imported[1]) is None
    assert imported[2]["anomaly_score"] == pytest.approx(0.95)
    assert _model_verdict(imported[2]) == {"label": "Anomalous", "confidence": 0.95}


@pytest.mark.parametrize("prediction", [float("nan"), float("inf")])
def test_nonfinite_prediction_is_unknown(prediction):
    finding = convert({"incident_pred": prediction, "confidence_score": 0.9})
    assert finding["anomaly_score"] is None
    assert _model_verdict(finding) is None


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"incident_pred": 2},
        {"incident_pred": 0, "incident_logits": [2, 1, 0]},
    ],
)
def test_other_loglm_schemas_keep_score(fields):
    finding = convert({"confidence_score": 0.9, **fields}, source="loglm")
    assert finding["anomaly_score"] == 0.9
    assert _model_verdict(finding) is None


def test_multiclass_file_preserves_class_zero_across_batches(tmp_path, monkeypatch):
    labels = [0] * 1000 + [2, None]
    table = pa.table(
        {
            "sequence_id": [str(i) for i in range(len(labels))],
            "incident_pred": labels,
            "confidence_score": [0.99] * len(labels),
        }
    )
    path = tmp_path / "multiclass.parquet"
    pq.write_table(table, path, row_group_size=1000)
    monkeypatch.setattr("core.storage.connection.get_db_manager", Mock())
    service = IngestionService()
    imported = []
    monkeypatch.setattr(service, "_ingest_finding_batch", imported.extend)
    service.ingest_parquet_file(path)
    assert len(imported) == len(labels)
    assert all(row["anomaly_score"] == 0.99 for row in imported)
    assert all(_model_verdict(row) is None for row in imported)


def test_generic_row_keeps_its_own_score():
    service = IngestionService.__new__(IngestionService)
    finding = service._generic_row_to_finding(
        {"incident_pred": 0, "confidence_score": 0.99, "anomaly_score": 0.7}
    )
    assert finding["anomaly_score"] == 0.7
    assert _model_verdict(finding) is None
    assert (
        _model_verdict(
            {
                "data_source": "other",
                "entity_context": {
                    "incident_pred": 0,
                    "confidence_score": 0.99,
                },
            }
        )
        is None
    )


def test_triage_keeps_dismissal_and_binary_model_verdict_separate():
    finding = {
        "finding_id": "synthetic",
        "data_source": "loglm",
        "entity_context": {
            "detector": "loglm",
            "detector_binary": True,
            "incident_pred": 1,
            "confidence_score": 0.9,
        },
    }
    row = _no_intake_row(finding, NOISE_STATE, None)
    presented = _present(
        row, finding, "", set(), datetime.now(), OrchestratorConfig(), {}
    )
    assert presented["dismissed"] is True
    assert presented["triage"] == {"state": "none"}
    assert presented["model_verdict"] == {"label": "Anomalous", "confidence": 0.9}


def test_legacy_loglm_without_binary_marker_has_no_model_verdict():
    legacy = {
        "finding_id": "legacy",
        "data_source": "loglm",
        "entity_context": {"incident_pred": 0, "confidence_score": 0.99},
    }
    assert _model_verdict(legacy) is None
