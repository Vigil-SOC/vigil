"""One .tar.gz writer for the archives the console downloads (#5813)."""

from __future__ import annotations

import io
import tarfile
from typing import Iterable, Tuple


def tar_gz(files: Iterable[Tuple[str, str]], mtime: float = 0) -> bytes:
    """``(path, text)`` pairs as a .tar.gz of 0644 files, each stamped ``mtime``."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, text in files:
            data = text.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, mtime
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()
