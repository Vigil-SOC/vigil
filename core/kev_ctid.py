"""CTID's mapping of KEV entries to ATT&CK techniques (#5999), shipped as
``data/kev_ctid.json`` (reduced by ``scripts/kev_ctid_refresh.py``; Apache-2.0, see
``data/NOTICE``). Nothing is fetched at runtime. The file is a dated snapshot: an entry
CISA added after its release is unmapped, and reads ``unmapped_text()``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional

SHIPPED = Path(__file__).resolve().parent.parent / "data" / "kev_ctid.json"


class Mapped(NamedTuple):
    exploitation: List[str]  # the technique(s) the flaw is exploited through
    other: List[str]  # its primary and secondary impact techniques


_cache: dict = {}


def _doc() -> dict:
    mtime = SHIPPED.stat().st_mtime
    if _cache.get("mtime") != mtime:
        _cache.update(mtime=mtime, doc=json.loads(SHIPPED.read_bytes()))
    return _cache["doc"]


def release() -> Dict[str, str]:
    """The ATT&CK version the mapping was made on and CTID's dates, as the file holds them."""
    doc = _doc()
    return {k: doc[k] for k in ("attackVersion", "frameworkVersion", "lastUpdate")}


def mapped(cve: str) -> Optional[Mapped]:
    """The techniques CTID ties to ``cve``, or None when CTID doesn't map it."""
    found = _doc()["mappings"].get(cve.strip().upper())
    return Mapped(found["exploitation"], found["other"]) if found else None


def unmapped_text() -> str:
    return f"not mapped (CTID, {release()['frameworkVersion']})"
