"""An uploaded export, streamed to a temp file under its size cap.

Shared by the ingestion router and the Parallel Run ticket upload; it lives in
core because core must not import the deployables under ``services``.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import HTTPException, UploadFile

from core.config import get_settings

MAX_UPLOAD_SIZE_BYTES = get_settings().max_upload_size_mb * 1024 * 1024
# A history import holds every row in memory, so it takes the smaller cap.
MAX_HISTORY_UPLOAD_BYTES = min(
    MAX_UPLOAD_SIZE_BYTES, get_settings().max_in_memory_import_mb * 1024 * 1024
)

EXTENSION_FORMATS = {
    ".json": "json",
    ".csv": "csv",
    ".jsonl": "jsonl",
    ".ndjson": "jsonl",
    ".parquet": "parquet",
}


async def spool_upload(
    file: UploadFile, suffix: str, limit: int = MAX_UPLOAD_SIZE_BYTES
) -> Path:
    """Stream an upload to a temp file, enforcing the size cap as it goes."""

    with tempfile.NamedTemporaryFile(
        mode="wb", delete=False, suffix=suffix
    ) as temp_file:
        temp_path = Path(temp_file.name)
        total_size = 0
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            total_size += len(chunk)
            if total_size > limit:
                temp_file.close()
                temp_path.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=413,
                    detail=f"File too large. Maximum upload size is {limit // (1024*1024)}MB.",
                )
            temp_file.write(chunk)
    return temp_path
