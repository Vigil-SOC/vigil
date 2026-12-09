import logging
from unittest.mock import Mock

import pyarrow as pa
import pyarrow.parquet as pq

from core.ingestion.ingestion_service import IngestionService


def test_parquet_logs_schema_without_row_values_or_metadata(
    tmp_path, caplog, monkeypatch
):
    sentinel = "private-row-value.example.com"
    table = pa.table({"hostname": [sentinel]}).replace_schema_metadata(
        {"description": sentinel}
    )
    path = tmp_path / "input.parquet"
    pq.write_table(table, path)
    monkeypatch.setattr("core.storage.connection.get_db_manager", Mock())
    service = IngestionService()
    service.db_service = Mock()
    service.db_service.bulk_create_findings.return_value = {"imported": 1, "skipped": 0}
    with caplog.at_level(logging.INFO):
        stats = service.ingest_parquet_file(path)
    assert stats["findings_imported"] == 1
    assert "schema=generic rows=1 columns={'hostname': 'string'}" in caplog.text
    assert sentinel not in caplog.text
