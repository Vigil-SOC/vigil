"""The example sites Vigil ships (``data/site-examples/<kind>/``, #7210).

Loading the sample alerts applies the matching example as ``site.applied``
with revision ``example:<kind>``, when nothing else is declared. It is written
in the shape a console apply writes (``core.site_proposal.apply``), so every
reader of the site sees it, and clearing the samples clears it again. A real
revision is never replaced or cleared here.
"""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from core.config import REPO_ROOT
from core.intent import declared_dir
from core.site import (
    SITE_APPLIED_KEY,
    SITE_DIR_NAME,
    applied_site,
    declared,
    parse_site,
)
from core.time import utcnow

EXAMPLES_DIR = REPO_ROOT / "data" / "site-examples"
EXAMPLE_PREFIX = "example:"


def is_example(row: Optional[Dict[str, Any]]) -> bool:
    return str((row or {}).get("revision") or "").startswith(EXAMPLE_PREFIX)


def example_path(kind: str) -> str:
    return f"data/site-examples/{kind}/"


def _files(kind: str) -> list[Tuple[str, str]]:
    folder: Path = EXAMPLES_DIR / kind
    return [
        (f"{SITE_DIR_NAME}/{p.name}", p.read_text("utf-8"))
        for p in sorted(folder.glob("*.md"))
    ]


@contextmanager
def _held():
    """A session holding the site proposal's lock, so a console apply cannot
    land between reading ``site.applied`` and writing it."""
    from sqlalchemy import text

    from core.site_proposal import _LOCK
    from core.storage.connection import get_db_manager

    with get_db_manager().session_scope() as session:
        session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK})
        yield session
    applied_site(fresh=True)


def _write(session, username: str, value: Dict[str, Any], reason: str) -> None:
    from core.storage.config_service import get_config_service

    ok = get_config_service(username).set_system_config(
        key=SITE_APPLIED_KEY,
        value=value,
        description="Vigil's example site, applied with the sample alerts",
        config_type="intent",
        change_reason=reason,
        session=session,
    )
    if not ok:
        raise RuntimeError(f"{SITE_APPLIED_KEY} was not written")


def apply_example(kind: str, username: str) -> Tuple[bool, Optional[str]]:
    """Apply ``example:<kind>`` when no site is applied and no directory is
    declared. ``(applied, why not)``; the same example again writes nothing."""
    with _held() as session:
        return _apply(session, kind, username)


def _apply(session, kind: str, username: str) -> Tuple[bool, Optional[str]]:
    revision = f"{EXAMPLE_PREFIX}{kind}"
    row = applied_site(fresh=True)
    if row.get("revision") == revision:
        return True, None
    if declared_dir() is not None:
        return False, (
            "A declared directory is set (VIGIL_INTENT_DIR), so the site comes "
            f"from it. Read the example at {example_path(kind)}"
        )
    if declared(row):
        what = (
            f"The {row['revision'].removeprefix(EXAMPLE_PREFIX)} example"
            if is_example(row)
            else f"Site revision {row['revision']}"
        )
        return False, (
            f"{what} is applied, so the {kind} example was not. Read it at "
            f"{example_path(kind)}"
        )
    files = _files(kind)
    items = parse_site(files)
    digest = hashlib.sha256()
    for name, body in files:
        digest.update(name.encode() + b"\0" + body.encode("utf-8") + b"\0")
    count = sum(len(v) for v in items.values())
    reason = f"site revision {revision} applied by {username} ({count} item(s) from {len(files)} file(s))"
    _write(
        session,
        username,
        {
            "directory": None,
            "revision": revision,
            "hash": digest.hexdigest(),
            "state": "ok",
            "reason": reason,
            "applied_at": utcnow().isoformat(),
            "items": items,
            "files": [{"file": n, "text": t} for n, t in files],
            "rejected": None,
        },
        reason,
    )
    return True, None


def clear_example(username: str) -> bool:
    """Clear ``site.applied`` when, re-read now, it still holds an example."""
    with _held() as session:
        row = applied_site(fresh=True)
        # A row with a directory is the daemon's, whatever revision it still holds.
        if not is_example(row) or row.get("directory"):
            return False
        reason = f"site revision {row['revision']} cleared with the sample alerts by {username}"
        _write(
            session,
            username,
            {"directory": None, "state": "none", "reason": reason},
            reason,
        )
        return True
