"""Vigil's dated copy of CISA's Known Exploited Vulnerabilities catalog (#5914).

The shipped copy is ``data/kev.json``: CISA's feed reduced to ``dateReleased``,
the source file's SHA-256 and, per entry, ``cveID``, ``dateAdded`` and
``knownRansomwareCampaignUse``. A newer copy an administrator uploads, or the
opt-in daily download fetches, is held in one ``system_config`` row. The copy in
effect is whichever of the two has the later ``dateReleased``, so a newer file
shipped with an upgrade is never hidden by an older upload. Every copy, shipped
or not, goes through ``reduce``: one parser and one set of refusals.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import event, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from core.auth import trail_events
from core.platform import notices
from core.storage.models import SystemConfig, User
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

KEY = "kev.copy"  # the held copy
SWITCH_KEY = "kev.download"  # the daily download switch and its last check
SHIPPED = Path(__file__).resolve().parent.parent / "data" / "kev.json"
# Fixed: CISA's own feed, never a mirror, never configurable.
FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA's file is about 2 MB; under the default request-body cap.
MAX_BYTES = 8 * 1024 * 1024
STALE_DAYS = 30
FUTURE_SLACK = timedelta(days=1)
SETTINGS_LINK = "/settings?section=data&tab=kev"
# Advisory lock: one change of copy at a time, so none is compared with a stale one.
# Distinct from the daily pass's (5914), so an upload never waits on a fetch.
COPY_LOCK = 59141
FIELDS = ("cveID", "dateAdded", "knownRansomwareCampaignUse")
CHANGED = "kev.copy_changed"
SHIPPED_SOURCE, UPLOADED, DOWNLOADED = "shipped", "uploaded", "downloaded"

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class Refused(ValueError):
    """A copy Vigil will not hold; the message is the reason."""


def _released(value) -> datetime:
    if not isinstance(value, str):
        raise Refused("dateReleased is missing")
    try:
        found = datetime.fromisoformat(value)
    except ValueError:
        raise Refused(f"dateReleased {value!r} is not a date and time") from None
    if found.tzinfo is None:
        found = found.replace(tzinfo=timezone.utc)
    return found.astimezone(timezone.utc)


def parse(raw: bytes) -> dict:
    """CISA's JSON bytes, reduced. The SHA-256 is that of ``raw``."""
    if len(raw) > MAX_BYTES:
        raise Refused(f"The file is over {MAX_BYTES // 2**20} MB")
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise Refused("The file is not JSON") from None
    return reduce(doc, hashlib.sha256(raw).hexdigest())


def reduce(doc, sha256: str) -> dict:
    """Validate a catalog and keep only the three fields per entry.

    Refused: a missing ``dateReleased``, ``count`` or ``vulnerabilities``, an
    entry missing one of ``FIELDS``, a CVE ID not shaped ``CVE-YYYY-NNNN``, a
    ``count`` that is not the number of entries, or a release more than a day
    ahead of now. Unknown fields are accepted and dropped."""
    if not isinstance(doc, dict):
        raise Refused("The file is not a KEV catalog (expected a JSON object)")
    for field in ("dateReleased", "count", "vulnerabilities"):
        if field not in doc:
            raise Refused(f"The catalog has no {field}")
    released = _released(doc["dateReleased"])
    if released > datetime.now(timezone.utc) + FUTURE_SLACK:
        raise Refused(f"dateReleased {released:%Y-%m-%d} is in the future")
    entries = doc["vulnerabilities"]
    if not isinstance(entries, list):
        raise Refused("vulnerabilities is not a list")
    kept = []
    for n, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise Refused(f"Entry {n} is not an object")
        for field in FIELDS:
            if not isinstance(entry.get(field), str):
                raise Refused(f"Entry {n} has no {field}")
        if not _CVE.match(entry["cveID"]):
            raise Refused(f"Entry {n} has a bad CVE ID: {entry['cveID'][:40]!r}")
        try:
            date.fromisoformat(entry["dateAdded"])
        except ValueError:
            raise Refused(f"Entry {n} ({entry['cveID']}) has a bad dateAdded") from None
        kept.append({f: entry[f] for f in FIELDS})
    count = doc["count"]
    if not isinstance(count, int) or isinstance(count, bool) or count != len(kept):
        raise Refused(f"count is {count!r} but the catalog has {len(kept)} entries")
    return {
        "dateReleased": released.isoformat().replace("+00:00", "Z"),
        "sha256": sha256,
        "count": count,
        "vulnerabilities": kept,
    }


_shipped: dict = {}


def shipped() -> dict:
    """The shipped file, through ``reduce``; reread when the file changes."""
    mtime = SHIPPED.stat().st_mtime
    if _shipped.get("mtime") != mtime:
        doc = json.loads(SHIPPED.read_bytes())
        _shipped.update(mtime=mtime, copy=reduce(doc, doc.get("sha256", "")))
    return _shipped["copy"]


def _row(session: Session, key: str) -> dict:
    row = session.get(SystemConfig, key)
    return dict(row.value or {}) if row else {}


def _write(session: Session, key: str, value: dict, description: str) -> None:
    session.execute(
        insert(SystemConfig)
        .values(key=key, value=value, description=description, config_type="kev")
        .on_conflict_do_update(index_elements=["key"], set_={"value": value})
    )


def effective(session: Session) -> dict:
    """The copy in effect: the held row unless the shipped file is as new or newer.

    Carries ``arrived`` (shipped / uploaded / downloaded), ``arrived_at``,
    ``arrived_by`` and ``removed`` besides the copy itself."""
    ship = shipped()
    held = _row(session, KEY)
    if held.get("vulnerabilities") and _released(held["dateReleased"]) > _released(
        ship["dateReleased"]
    ):
        return held
    # A return to shipped keeps its own stamp (and removals) for this release.
    stamp = (
        held
        if held.get("arrived") == SHIPPED_SOURCE
        and held.get("dateReleased") == ship["dateReleased"]
        else {}
    )
    return {
        **ship,
        "arrived": SHIPPED_SOURCE,
        "arrived_at": stamp.get("arrived_at"),
        "arrived_by": stamp.get("arrived_by"),
        "removed": stamp.get("removed"),
    }


def is_stale(released: str) -> bool:
    return datetime.now(timezone.utc) - _released(released) > timedelta(days=STALE_DAYS)


def stale_text(released: str) -> str:
    return (
        f"Vigil's KEV copy was released {_released(released):%Y-%m-%d}; "
        "entries CISA added since are missing"
    )


def staleness(session: Session) -> Optional[str]:
    """For later callers: the stale text when the copy in effect is stale, else None."""
    released = effective(session)["dateReleased"]
    return stale_text(released) if is_stale(released) else None


def _lock(session: Session) -> None:
    session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": COPY_LOCK})


def _diff(before: dict, after: dict) -> tuple[int, int]:
    old = {v["cveID"] for v in before["vulnerabilities"]}
    new = {v["cveID"] for v in after["vulnerabilities"]}
    return len(new - old), len(old - new)


def _refresh_after_commit(session: Session) -> None:
    """A copy change starts a KEV results refresh once it is committed (#5915)."""

    def start(_session) -> None:
        from core.reporting import kev_hosts

        kev_hosts.start()

    event.listen(session, "after_commit", start, once=True)


def _record(session: Session, actor: str, copy: dict, added: int, removed: int):
    trail_events.record(
        session,
        CHANGED,
        actor=actor,
        release=copy["dateReleased"],
        count=copy["count"],
        sha256=copy["sha256"],
        arrived=copy["arrived"],
        added=added,
        removed=removed,
    )


def replace(session: Session, copy: dict, arrived: str, actor: str) -> dict:
    """Hold ``copy`` (from ``reduce``) when it is newer than the copy in effect.

    Refused when the same release or older. Records the change on the trail
    with the added and removed counts against the copy it replaces."""
    _lock(session)
    current = effective(session)
    held, offered = _released(current["dateReleased"]), _released(copy["dateReleased"])
    if offered <= held:
        # Two releases on one day are told apart by their time.
        shape = "%Y-%m-%d" if held.date() != offered.date() else "%Y-%m-%d %H:%M UTC"
        raise Refused(
            f"Vigil already holds the release of {held:{shape}}; this file is "
            f"{'the same release' if offered == held else 'older'} ({offered:{shape}})"
        )
    added, removed = _diff(current, copy)
    held = {
        **copy,
        "arrived": arrived,
        "arrived_at": utcnow().isoformat(),
        "arrived_by": actor,
        "added": added,
        "removed": removed,
    }
    _write(session, KEY, held, "KEV catalog: the held copy")
    _record(session, actor, held, added, removed)
    _refresh_after_commit(session)
    return held


def return_to_shipped(session: Session, actor: str) -> dict:
    """Drop the held copy and use the shipped file; refused when it is already in use."""
    _lock(session)
    current = effective(session)
    if current["arrived"] == SHIPPED_SOURCE:
        raise Refused("Vigil already uses the shipped copy")
    ship = shipped()
    added, removed = _diff(current, ship)
    stamp = {
        "dateReleased": ship["dateReleased"],
        "arrived": SHIPPED_SOURCE,
        "arrived_at": utcnow().isoformat(),
        "arrived_by": actor,
        "added": added,
        "removed": removed,
    }
    _write(session, KEY, stamp, "KEV catalog: returned to the shipped copy")
    _record(session, actor, {**ship, "arrived": SHIPPED_SOURCE}, added, removed)
    _refresh_after_commit(session)
    return effective(session)


def switch(session: Session) -> dict:
    return _row(session, SWITCH_KEY)


def set_download(session: Session, enabled: bool, actor: str) -> dict:
    """Turn the daily download on or off, recording who and when."""
    _patch(
        session, {"enabled": enabled, "set_by": actor, "set_at": utcnow().isoformat()}
    )
    trail_events.record(session, "kev.download_switched", actor=actor, enabled=enabled)
    return switch(session)


def _patch(session: Session, patch: dict) -> None:
    """Merge ``patch`` into the switch row: a toggle and a pass never undo each other."""
    stmt = insert(SystemConfig).values(
        key=SWITCH_KEY,
        value=patch,
        description="KEV catalog: download",
        config_type="kev",
    )
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=["key"],
            set_={"value": SystemConfig.value.op("||")(stmt.excluded.value)},
        )
    )


def _z(stamp: Optional[str]) -> Optional[str]:
    """A stored naive-UTC stamp, marked as UTC for the console."""
    return f"{stamp}Z" if stamp and not stamp.endswith("Z") else stamp


def _name(session: Session, principal: Optional[str]) -> Optional[str]:
    """A person's username for the console; the system and machines as stored."""
    user = session.get(User, principal) if principal else None
    return user.username if user else principal


def status(session: Session) -> dict:
    copy = effective(session)
    released = copy["dateReleased"]
    state = switch(session)
    for key in ("set_at", "checked_at"):
        state[key] = _z(state.get(key))
    state["set_by"] = _name(session, state.get("set_by"))
    return {
        "date_released": released,
        "count": copy["count"],
        "sha256": copy["sha256"],
        "arrived": copy["arrived"],
        "arrived_at": _z(copy.get("arrived_at")),
        "arrived_by": _name(session, copy.get("arrived_by")),
        "removed": copy.get("removed"),
        "age_days": (datetime.now(timezone.utc) - _released(released)).days,
        "stale": is_stale(released),
        "stale_text": stale_text(released) if is_stale(released) else None,
        "shipped_date_released": shipped()["dateReleased"],
        "download": state,
    }


def warning(user: User) -> list[dict[str, str]]:
    """The bell's condition, for a holder of ``platform.write``."""
    from core.auth.permissions import missing_permission

    if missing_permission(user.user_id, "platform.write") is not None:
        return []
    with unit_of_work() as session:
        found = staleness(session)
    return [{"message": f"{found}.", "link": SETTINGS_LINK}] if found else []


def register() -> None:
    notices.CONDITIONS.append(warning)


# The daily download, run by services/api/kev.py under its advisory lock.


def download_due(session: Session, interval: timedelta) -> bool:
    """Switched on and not checked within ``interval``. Off makes no network call."""
    state = switch(session)
    if not state.get("enabled"):
        return False
    checked = state.get("checked_at")
    return not checked or utcnow() - datetime.fromisoformat(checked) >= interval


def _fetch() -> bytes:
    import httpx

    # HTTPS with certificate checks; no redirects, so nothing but CISA's host answers.
    with httpx.Client(timeout=60.0, verify=True, follow_redirects=False) as client:
        with client.stream("GET", FEED_URL) as res:
            res.raise_for_status()
            body = bytearray()
            for chunk in res.iter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise Refused(f"The feed is over {MAX_BYTES // 2**20} MB")
            return bytes(body)


def download(session: Session) -> Optional[str]:
    """One fetch of CISA's feed through the same validation as an upload.

    A release Vigil already holds is a quiet no-op. A refused copy goes on the
    trail; a fetch error is logged. Either is kept on the switch row for the
    console. Returns the outcome."""
    error = outcome = None
    try:
        copy = parse(_fetch())
    except Refused as exc:
        error, outcome = str(exc), "refused"
        trail_events.record(
            session, "kev.download_refused", actor="system", reason=error
        )
        logger.warning("KEV download refused: %s", error)
    except Exception as exc:  # noqa: BLE001 - the next pass tries again
        error, outcome = f"{type(exc).__name__}: {exc}"[:300], "failed"
        logger.warning("KEV download failed: %s", error)
    else:
        if _released(copy["dateReleased"]) <= _released(
            effective(session)["dateReleased"]
        ):
            outcome = "current"
        else:
            replace(session, copy, DOWNLOADED, "system")
            outcome = "replaced"
    _patch(
        session,
        {"checked_at": utcnow().isoformat(), "outcome": outcome, "error": error},
    )
    return outcome
