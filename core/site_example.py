"""The example sites Vigil ships (``data/site-examples/<kind>/``, #7210).

Loading the sample alerts applies the matching example as ``site.applied``
with revision ``example:<kind>``, when nothing else is declared. It is written
in the shape a console apply writes (``core.site_proposal.apply``), so every
reader of the site sees it, and clearing the samples clears it again. A real
revision is never replaced or cleared here.

Loading and clearing the whole example (the sample alerts with the site) is
here too: ``POST/DELETE /api/ingest/sample-alerts`` and the setup guide's
``load_example`` and ``clear_example`` tools both call it (#7213). A refusal is
:class:`SampleRefused`, carrying the status the route answers with.
"""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Optional, Tuple

from core.config import REPO_ROOT, is_demo_mode
from core.ingestion.sample_alerts import (
    SAMPLE_DATA_SOURCE,
    SAMPLE_KINDS,
    build_sample_alerts,
    sample_count,
    sample_ids,
)
from core.ingestion.triage_signal import signal_new_findings
from core.intent import declared_dir
from core.site import (
    SITE_APPLIED_KEY,
    SITE_DIR_NAME,
    applied_site,
    declared,
    parse_site,
)
from core.time import utcnow

if TYPE_CHECKING:
    from core.storage.models import User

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


def _write(
    session,
    username: str,
    value: Dict[str, Any],
    reason: str,
    via: Optional[str] = None,
) -> None:
    from core.storage.config_service import get_config_service

    ok = get_config_service(username).set_system_config(
        key=SITE_APPLIED_KEY,
        value=value,
        description="Vigil's example site, applied with the sample alerts",
        config_type="intent",
        change_reason=reason,
        session=session,
        via=via,
    )
    if not ok:
        raise RuntimeError(f"{SITE_APPLIED_KEY} was not written")


def apply_example(
    kind: str, username: str, via: Optional[str] = None
) -> Tuple[bool, Optional[str]]:
    """Apply ``example:<kind>`` when no site is applied and no directory is
    declared. ``(applied, why not)``; the same example again writes nothing."""
    with _held() as session:
        return _apply(session, kind, username, via)


def _apply(
    session, kind: str, username: str, via: Optional[str] = None
) -> Tuple[bool, Optional[str]]:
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
        via,
    )
    return True, None


def clear_example(username: str, via: Optional[str] = None) -> bool:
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
            via,
        )
        return True


class SampleRefused(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def sample_db():
    """The database the sample alerts live in. Demo mode reads its own
    in-memory set, so stored samples would never show up there."""
    if is_demo_mode():
        raise SampleRefused(
            409, "Turn demo mode off first. Sample alerts are stored in your database."
        )
    from core.storage.service import DatabaseService

    return DatabaseService()


def sample_status(db) -> Dict[str, Any]:
    """How many sample alerts are stored, which sets, the example site applied,
    and how many memory rows practice wrote."""
    from core.memory.practice_sweep import learned

    ids = db.finding_ids_from_source(SAMPLE_DATA_SOURCE)
    kinds = [k for k in SAMPLE_KINDS if ids & set(sample_ids(k))]
    row = applied_site(fresh=True)
    return {
        "loaded": len(ids),
        "total": sum(sample_count(k) for k in kinds or ["office"]),
        "kinds": kinds,
        "example_site": (
            row["revision"].removeprefix(EXAMPLE_PREFIX) if is_example(row) else None
        ),
        "learned": learned(SAMPLE_DATA_SOURCE),
    }


def load_example(kind: str, user: User, via: Optional[str] = None) -> Dict[str, Any]:
    """Store the office or plant sample alerts as findings, and apply the
    matching example site when no site is applied and no directory is
    declared, as ``user``. Loading again while they are there adds nothing."""
    db = sample_db()
    alerts = build_sample_alerts(kind)
    result = db.bulk_create_findings(alerts)
    if result.get("errors"):
        raise SampleRefused(
            503, result.get("first_error") or "Sample alerts could not be saved"
        )
    if result.get("imported"):
        signal_new_findings(a["finding_id"] for a in alerts)
    applied, why = apply_example(kind, user.username, via=via)
    return {
        **sample_status(db),
        "site_applied": applied,
        "site_not_applied_reason": why,
    }


def clear_example_data(user: User, via: Optional[str] = None) -> Dict[str, Any]:
    """Delete the sample alerts and the cases that held only them, what
    practice wrote to memory, and the example site when it is the one applied,
    as ``user``. Refused while a sample case has a live investigation."""
    from core.memory.practice_sweep import sweep_cleared_cases
    from core.storage.config_service import get_config_service

    db = sample_db()
    # Also removes what practice taught memory, in the same transaction.
    result = db.delete_findings_from_source(SAMPLE_DATA_SOURCE, sweep_cleared_cases)
    live = result["live"]
    if live:
        plural = "s" if len(live) != 1 else ""
        raise SampleRefused(
            409,
            f"a sample case has {len(live)} live investigation{plural} "
            f"({', '.join(live)}); kill or finish them first",
        )
    get_config_service(user_id=str(user.user_id)).record_audit(
        config_type="findings",
        config_key=SAMPLE_DATA_SOURCE,
        action="delete",
        old_value={
            "findings": result["findings"],
            "cases": result["cases"],
            "memory": result["swept"],
        },
        new_value=None,
        change_reason=f"Sample alerts cleared via {via or 'API'}",
        via=via,
    )
    return {
        "findings_deleted": result["findings"],
        "cases_deleted": result["cases"],
        "restricted_cases_kept": result["kept"],
        "example_site_cleared": clear_example(user.username, via=via),
        "memory_deleted": result["swept"],
        "learned_deleted": sum(result["swept"].values()),
    }
