"""Vigil's known-exploited catalogs: CISA's KEV (#5914) and any added beside it (#7366).

The shipped copy is ``data/kev.json``: CISA's feed reduced to ``dateReleased``,
the source file's SHA-256 and, per entry, ``cveID``, ``dateAdded`` and
``knownRansomwareCampaignUse``. A newer copy an administrator uploads, or the
opt-in daily download fetches, is held in one ``system_config`` row. CISA's
copy in effect is whichever of the two has the later ``dateReleased``, so a
newer file shipped with an upgrade is never hidden by an older upload. Every
CISA-shaped copy, shipped or not, goes through ``reduce``.

An added catalog is one ``system_config`` row ``kev.catalog.<lower-case name>``
holding a reduced copy (CISA-shaped, or a set of GCVE BCP-07 assertions through
``reduce_bcp07``), its address, download switch and last download. ``effective``
is the one place catalogs merge: every consumer reads its ``vulnerabilities``.

``This site`` (#7368) is the row ``kev.catalog.this site``: a log of one-CVE adds
and removals by people and runs, and a BCP-07 ``copy`` computed from it, so it
merges like any catalog. It has no file, address or download.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import cast, delete, event, select, text, update
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.orm import Session

from core.auth import trail_events
from core.platform import notices
from core.storage.models import SystemConfig, User
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

KEY = "kev.copy"  # the held copy
SWITCH_KEY = "kev.download"  # the daily download switch, its address and last check
SHIPPED = Path(__file__).resolve().parent.parent / "data" / "kev.json"
# CISA's feed: the default address, which an admin can change and reset.
FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# Per uploaded file and per downloaded response; CISA's file is about 2 MB.
MAX_BYTES = 8 * 1024 * 1024
MAX_PAGES = 64
# Distinct CVE IDs, acting plus held, across every catalog.
MAX_IDS = 10_000
STALE_DAYS = 30
FUTURE_SLACK = timedelta(days=1)
SETTINGS_LINK = "/settings?section=data&tab=kev"
# Advisory lock: one change of copy at a time, so none is compared with a stale one.
# Distinct from the daily pass's (5914), so an upload never waits on a fetch.
COPY_LOCK = 59141
FIELDS = ("cveID", "dateAdded", "knownRansomwareCampaignUse")
CHANGED = "kev.copy_changed"
CATALOG_CHANGED = "kev.catalog_changed"
SITE_ADDED, SITE_REMOVED = "kev.site_added", "kev.site_removed"
SHIPPED_SOURCE, UPLOADED, DOWNLOADED = "shipped", "uploaded", "downloaded"
CATALOG_PREFIX = "kev.catalog."
CISA_NAME, SITE_NAME = "CISA KEV", "This site"
RESERVED = {CISA_NAME.lower(), SITE_NAME.lower()}
CISA_SHAPE, BCP07 = "cisa", "bcp-07"
# Exploited true with no reason or ``confirmed`` acts; any other reason is held.
ACTING = (None, "confirmed")
PERSON, AGENT = "person", "agent"
SOURCE_KINDS = ("case", "finding", "vulnerability record", "note")
MAX_REASON = 500

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_EPOCH = datetime.min.replace(tzinfo=timezone.utc)


class Refused(ValueError):
    """A copy or change Vigil will not take; the message is the reason."""


class Missing(Refused):
    """No catalog by that name."""


class Exists(Refused):
    """A catalog by that name already exists."""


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


def _iso(when: datetime) -> str:
    return when.isoformat().replace("+00:00", "Z")


def _json(raw: bytes):
    if len(raw) > MAX_BYTES:
        raise Refused(f"The file is over {MAX_BYTES // 2**20} MB")
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise Refused("The file is not JSON") from None


def parse(raw: bytes) -> dict:
    """CISA's JSON bytes, reduced. The SHA-256 is that of ``raw``."""
    return reduce(_json(raw), hashlib.sha256(raw).hexdigest())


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
        "dateReleased": _iso(released),
        "sha256": sha256,
        "count": count,
        "vulnerabilities": kept,
    }


# --- GCVE BCP-07 assertions ---------------------------------------------------------


def _cve(value) -> Optional[str]:
    found = value.strip().upper() if isinstance(value, str) else ""
    return found if _CVE.match(found) else None


def _alts(value) -> Iterator:
    """``altId``: a string, or a list of strings or of objects carrying the id."""
    for alt in value if isinstance(value, list) else [value]:
        if isinstance(alt, dict):
            alt = alt.get("id") or alt.get("altId") or alt.get("value")
        yield alt


def _instant(value) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        found = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (found if found.tzinfo else found.replace(tzinfo=timezone.utc)).astimezone(
        timezone.utc
    )


def reduce_bcp07(doc, sha256: str) -> dict:
    """A set of BCP-07 assertions, reduced to per-CVE ``reason`` and ``date``.

    The set is an array, or an object with the array under ``data``; a page of a
    larger set is refused. Per CVE the newest assertion (``status_updated_at``,
    else ``asserted_at``) speaks; a withdrawn or exploited-false one is counted,
    not held. No description, score or evidence is kept."""
    records = doc
    if isinstance(doc, dict):
        records = doc.get("data")
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        count, page = meta.get("count"), meta.get("page")
        if isinstance(page, int) and page > 1:
            raise Refused(
                f"This is page {page} of a paged set; part of a catalog is never held"
            )
        if (
            isinstance(records, list)
            and isinstance(count, int)
            and count > len(records)
        ):
            raise Refused(
                f"This is one page of a paged set ({len(records)} of {count} "
                "assertions); download it from its address instead"
            )
    if not isinstance(records, list):
        raise Refused("The file is not a set of BCP-07 assertions")
    if not records:
        raise Refused("The file holds no assertions")
    newest: dict[str, tuple] = {}
    unmatchable: set[str] = set()
    for n, rec in enumerate(records, 1):
        vuln = rec.get("vulnerability") if isinstance(rec, dict) else None
        status = rec.get("status") if isinstance(rec, dict) else None
        if not (
            isinstance(vuln, dict)
            and isinstance(vuln.get("vulnId"), str)
            and isinstance(status, dict)
            and isinstance(status.get("exploited"), bool)
        ):
            raise Refused(
                f"Record {n} is not a BCP-07 assertion "
                "(it needs vulnerability.vulnId and a true or false status.exploited)"
            )
        cve = _cve(vuln["vulnId"]) or next(
            filter(None, map(_cve, _alts(vuln.get("altId")))), None
        )
        if cve is None:
            unmatchable.add(vuln["vulnId"][:80])
            continue
        stamps = (
            rec.get("timestamps") if isinstance(rec.get("timestamps"), dict) else {}
        )
        asserted = _instant(stamps.get("asserted_at"))
        updated = _instant(status.get("status_updated_at"))
        reason = status.get("status_reason")
        reason = (
            (reason.strip().lower()[:40] or None) if isinstance(reason, str) else None
        )
        order = updated or asserted or _EPOCH
        if cve not in newest or order >= newest[cve][0]:
            newest[cve] = (order, status["exploited"], reason, asserted or updated)
    entries, withdrawn = [], 0
    for cve, (_, exploited, reason, when) in sorted(newest.items()):
        if not exploited or reason == "withdrawn":
            withdrawn += 1
        else:
            entries.append(
                {"cveID": cve, "reason": reason, "date": when and _iso(when)}
            )
    latest = max((o for o, *_ in newest.values()), default=_EPOCH)
    return {
        "format": BCP07,
        "sha256": sha256,
        "assertions": len(records),
        "newest": _iso(latest) if latest != _EPOCH else None,
        "withdrawn": withdrawn,
        "unmatchable": len(unmatchable),
        "entries": entries,
    }


def reduce_any(doc, sha256: str) -> dict:
    """An added catalog's file: CISA's shape through ``reduce``, else BCP-07."""
    if isinstance(doc, dict) and ("vulnerabilities" in doc or "dateReleased" in doc):
        return {**reduce(doc, sha256), "format": CISA_SHAPE}
    if isinstance(doc, list) or (isinstance(doc, dict) and "data" in doc):
        return reduce_bcp07(doc, sha256)
    raise Refused(
        "The file is neither a CISA KEV catalog nor a set of BCP-07 assertions"
    )


def parse_any(raw: bytes) -> dict:
    return reduce_any(_json(raw), hashlib.sha256(raw).hexdigest())


# --- storage and the merged copy ----------------------------------------------------

_shipped: dict = {}


def shipped() -> dict:
    """The shipped file, through ``reduce``; reread when the file changes."""
    mtime = SHIPPED.stat().st_mtime
    if _shipped.get("mtime") != mtime:
        doc = json.loads(SHIPPED.read_bytes())
        _shipped.update(mtime=mtime, copy=reduce(doc, doc.get("sha256", "")))
    return _shipped["copy"]


def _row(session: Session, key: str) -> dict:
    # A column select, never the identity map: rows here are written by upsert.
    value = session.execute(
        select(SystemConfig.value).where(SystemConfig.key == key)
    ).scalar()
    return dict(value or {})


def _catalogs(session: Session) -> list[dict]:
    """Every added catalog's row, by key."""
    rows = session.execute(
        select(SystemConfig.value)
        .where(SystemConfig.key.startswith(CATALOG_PREFIX, autoescape=True))
        .order_by(SystemConfig.key)
    ).scalars()
    return [dict(v) for v in rows if v]


def _write(session: Session, key: str, value: dict, description: str) -> None:
    session.execute(
        insert(SystemConfig)
        .values(key=key, value=value, description=description, config_type="kev")
        .on_conflict_do_update(index_elements=["key"], set_={"value": value})
    )


def _cisa(session: Session) -> dict:
    """CISA's copy in effect: the held row unless the shipped file is as new or newer.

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


def _items(copy: Optional[dict]) -> Iterator[tuple]:
    """A copy's (CVE, reason, date, ransomware use) per entry; CISA's shape always acts."""
    copy = copy or {}
    if copy.get("format") == BCP07:
        for e in copy["entries"]:
            yield e["cveID"], e.get("reason"), e.get("date"), None
    else:
        for e in copy.get("vulnerabilities", []):
            yield e["cveID"], None, e["dateAdded"], e["knownRansomwareCampaignUse"]


def _ids(copy: Optional[dict]) -> set[str]:
    return {cve for cve, *_ in _items(copy)}


def _merge(sources: list[tuple[str, dict]]) -> tuple[list, list]:
    """(acting, held) across ``(name, copy)`` pairs, CISA's first so its dates lead."""
    acting: dict[str, dict] = {}
    held: dict[str, dict] = {}
    for name, copy in sources:
        for cve, reason, when, ransomware in _items(copy):
            if reason in ACTING:
                entry = acting.setdefault(
                    cve,
                    {
                        "cveID": cve,
                        "dateAdded": (when or "")[:10],
                        "knownRansomwareCampaignUse": ransomware or "Unknown",
                        "catalogs": [],
                    },
                )
                if ransomware == "Known":
                    entry["knownRansomwareCampaignUse"] = "Known"
                # Only a CISA-shaped copy states ransomware use; record which one did.
                item = {"name": name, "date": when}
                if ransomware:
                    item["ransomware"] = ransomware
                entry["catalogs"].append(item)
            else:
                held.setdefault(cve, {"cveID": cve, "catalogs": []})["catalogs"].append(
                    {"name": name, "date": when, "reason": reason}
                )
    return list(acting.values()), [h for c, h in held.items() if c not in acting]


def named(copy: dict) -> bool:
    """Whether any catalog beside CISA's lists an entry: only then do lines name catalogs,
    so with CISA's alone every line reads as before."""
    return any(
        c["name"] != CISA_NAME
        for e in copy["vulnerabilities"] + copy.get("held", [])
        for c in e["catalogs"]
    )


def listed_by(entry: dict) -> str:
    """``CISA KEV (2024-01-01), ENISA (2026-12-25)``: each catalog with its date."""
    return ", ".join(
        f"{c['name']} ({(c.get('date') or 'undated')[:10]})" for c in entry["catalogs"]
    )


def names(entry: dict) -> str:
    return ", ".join(c["name"] for c in entry["catalogs"])


def ransomware_use(entry: dict, by_name: bool = True) -> str:
    """``Known`` or ``Unknown`` as a CISA-shaped catalog states it (``Known (<names>)``
    with ``by_name``); ``not stated by <names>`` when none that lists it states it."""
    stated = [c for c in entry["catalogs"] if c.get("ransomware")]
    known = [c["name"] for c in stated if c["ransomware"] == "Known"]
    if known:
        return f"Known ({', '.join(known)})" if by_name else "Known"
    return "Unknown" if stated else f"not stated by {names(entry)}"


def _sources(session: Session, cisa: dict, skip: str = "", extra=None) -> list:
    out = [(CISA_NAME, cisa)]
    for row in _catalogs(session):
        if row.get("copy") and row["name"].lower() != skip:
            out.append((row["name"], row["copy"]))
    return out + ([extra] if extra else [])


def effective(session: Session) -> dict:
    """The merged copy every consumer reads.

    CISA's ``dateReleased``, ``count``, ``sha256`` and arrival stay at the top.
    ``vulnerabilities`` holds acting entries only, each with ``catalogs``
    (``[{name, date}]``); ``held`` the entries only asserted with another
    reason; ``release`` is a fingerprint over both sets of IDs."""
    cisa = _cisa(session)
    acting, held = _merge(_sources(session, cisa))
    fingerprint = hashlib.sha256(
        (
            ",".join(sorted(e["cveID"] for e in acting))
            + "|"
            + ",".join(sorted(e["cveID"] for e in held))
        ).encode()
    ).hexdigest()[:16]
    return {**cisa, "vulnerabilities": acting, "held": held, "release": fingerprint}


def _ceiling(session: Session, sources: list) -> None:
    ids = set().union(*(_ids(copy) for _, copy in sources))
    if len(ids) > MAX_IDS:
        raise Refused(
            f"Together the catalogs would hold {len(ids):,} distinct CVE IDs, "
            f"over the {MAX_IDS:,} Vigil holds"
        )


def is_stale(released: str) -> bool:
    return datetime.now(timezone.utc) - _released(released) > timedelta(days=STALE_DAYS)


def stale_text(released: str) -> str:
    return (
        f"Vigil's KEV copy was released {_released(released):%Y-%m-%d}; "
        "entries CISA added since are missing"
    )


def _catalog_date(row: dict) -> Optional[str]:
    """A BCP-07 catalog's date is its last upload or download; a CISA-shaped one's, its release."""
    copy = row.get("copy") or {}
    if copy.get("format") == CISA_SHAPE:
        return copy["dateReleased"]
    return row.get("arrived_at") if copy else None


def _catalog_stale(row: dict) -> Optional[str]:
    when = None if row.get("site") else _catalog_date(row)
    if when and is_stale(when):
        return (
            f"The {row['name']} catalog was last updated {_released(when):%Y-%m-%d}; "
            "entries it added since are missing"
        )
    return None


def staleness(session: Session) -> Optional[str]:
    """Each stale catalog's text, CISA's first; None when none is stale."""
    released = _cisa(session)["dateReleased"]
    found = [stale_text(released)] if is_stale(released) else []
    found += filter(None, map(_catalog_stale, _catalogs(session)))
    return "; ".join(found) or None


def _lock(session: Session) -> None:
    session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": COPY_LOCK})


def _diff(before: dict, after: dict) -> tuple[int, int]:
    old, new = _ids(before), _ids(after)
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
    """Hold ``copy`` (from ``reduce``) as CISA's when it is newer than the one in effect.

    Refused when the same release or older. Records the change on the trail
    with the added and removed counts against the copy it replaces."""
    _lock(session)
    current = _cisa(session)
    held, offered = _released(current["dateReleased"]), _released(copy["dateReleased"])
    if offered <= held:
        # Two releases on one day are told apart by their time.
        shape = "%Y-%m-%d" if held.date() != offered.date() else "%Y-%m-%d %H:%M UTC"
        raise Refused(
            f"Vigil already holds the release of {held:{shape}}; this file is "
            f"{'the same release' if offered == held else 'older'} ({offered:{shape}})"
        )
    _ceiling(session, _sources(session, copy))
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
    current = _cisa(session)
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


def check_url(url: Optional[str]) -> str:
    """An address Vigil will download from: ``https://`` with a host. Refused before saving."""
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme.lower() != "https" or not parts.netloc:
        raise Refused("The address must start with https://")
    if len(url) > 2000:
        raise Refused("The address is over 2,000 characters")
    return url


def set_address(session: Session, url: Optional[str], actor: str) -> dict:
    """CISA's download address; None puts back ``FEED_URL``."""
    url = check_url(url) if url is not None else None
    _patch(session, {"url": url})
    trail_events.record(
        session,
        "kev.address_changed",
        actor=actor,
        url=url or FEED_URL,
        reset=url is None,
    )
    return switch(session)


def _patch(session: Session, patch: dict, key: str = SWITCH_KEY) -> None:
    """Merge ``patch`` into a row: a toggle and a pass never undo each other.
    A catalog row is only updated, so a patch never brings back a removed one."""
    if key != SWITCH_KEY:
        session.execute(
            update(SystemConfig)
            .where(SystemConfig.key == key)
            .values(value=SystemConfig.value.op("||")(cast(patch, JSONB)))
        )
        return
    stmt = insert(SystemConfig).values(
        key=key,
        value=patch,
        description=(
            "KEV catalog: download" if key == SWITCH_KEY else f"KEV catalog: {key}"
        ),
        config_type="kev",
    )
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=["key"],
            set_={"value": SystemConfig.value.op("||")(stmt.excluded.value)},
        )
    )


# --- added catalogs -----------------------------------------------------------------


def _key(name: str) -> str:
    return CATALOG_PREFIX + name.lower()


def clean_name(name: Optional[str]) -> str:
    """A new catalog's name: unique ignoring case, never changed; two are reserved."""
    name = " ".join((name or "").split())
    if not name:
        raise Refused("A catalog needs a name")
    if len(name) > 64:
        raise Refused("A catalog's name is at most 64 characters")
    if "/" in name:
        raise Refused("A catalog's name cannot hold a /")
    if name.lower() in RESERVED:
        raise Refused(f"{name!r} is a reserved name")
    return name


def _catalog(session: Session, name: str) -> tuple[str, dict]:
    name = " ".join((name or "").split())
    if name.lower() == SITE_NAME.lower():
        raise Refused(
            f"{SITE_NAME!r} takes one CVE at a time; it has no file or address"
        )
    key = _key(name)
    row = _row(session, key)
    if not row:
        raise Missing(f"There is no catalog named {name!r}")
    return key, row


def _record_catalog(
    session: Session, actor: str, name: str, change: str, added=0, removed=0, **more
) -> None:
    trail_events.record(
        session,
        CATALOG_CHANGED,
        actor=actor,
        catalog=name,
        change=change,
        added=added,
        removed=removed,
        **more,
    )
    _refresh_after_commit(session)


def add_catalog(
    session: Session,
    name: str,
    actor: str,
    copy: Optional[dict] = None,
    url: Optional[str] = None,
    enabled: bool = False,
) -> dict:
    """A new catalog from a file (``parse_any``), an address, or both."""
    name = clean_name(name)
    url = check_url(url) if url else None
    if copy is None and url is None:
        raise Refused("A catalog needs a file or an address")
    if enabled and url is None:
        raise Refused("A download needs an address")
    _lock(session)
    key = _key(name)
    if existing := _row(session, key):
        raise Exists(f"A catalog named {existing.get('name', name)!r} already exists")
    now = utcnow().isoformat()
    value = {"name": name, "created_at": now, "created_by": actor, "url": url}
    value.update(enabled=enabled, set_by=actor, set_at=now)
    if copy is not None:
        _ceiling(session, _sources(session, _cisa(session), extra=(name, copy)))
        value.update(copy=copy, arrived=UPLOADED, arrived_at=now, arrived_by=actor)
    _write(session, key, value, f"KEV catalog: {name}")
    _record_catalog(session, actor, name, "added", len(_ids(copy)), 0, url=url)
    return value


def _take(session: Session, key: str, row: dict, copy: dict, arrived: str, actor: str):
    """Hold ``copy`` as the catalog's; returns (added, removed). Under ``COPY_LOCK``."""
    held = row.get("copy")
    if (
        copy["format"] == CISA_SHAPE
        and (held or {}).get("format") == CISA_SHAPE
        and _released(copy["dateReleased"]) <= _released(held["dateReleased"])
    ):
        raise Refused(
            f"The {row['name']} catalog already holds the release of "
            f"{held['dateReleased'][:10]}; this file is not newer"
        )
    _ceiling(
        session,
        _sources(
            session, _cisa(session), skip=row["name"].lower(), extra=(row["name"], copy)
        ),
    )
    stamp = {"copy": copy, "arrived": arrived, "arrived_at": utcnow().isoformat()}
    _patch(session, {**stamp, "arrived_by": actor}, key)
    return _diff(held or {}, copy)


def replace_catalog(session: Session, name: str, copy: dict, actor: str) -> dict:
    """A new file for a catalog. A BCP-07 set always replaces; a CISA-shaped one only when newer."""
    _lock(session)
    key, row = _catalog(session, name)
    added, removed = _take(session, key, row, copy, UPLOADED, actor)
    _record_catalog(session, actor, row["name"], "replaced", added, removed)
    return _row(session, key)


def set_catalog_address(session: Session, name: str, url: str, actor: str) -> dict:
    url = check_url(url)
    _lock(session)
    key, row = _catalog(session, name)
    _patch(session, {"url": url}, key)
    _record_catalog(session, actor, row["name"], "address", url=url)
    return _row(session, key)


def set_catalog_download(
    session: Session, name: str, enabled: bool, actor: str
) -> dict:
    _lock(session)
    key, row = _catalog(session, name)
    if enabled and not row.get("url"):
        raise Refused(f"The {row['name']} catalog has no address to download from")
    _patch(
        session,
        {"enabled": enabled, "set_by": actor, "set_at": utcnow().isoformat()},
        key,
    )
    _record_catalog(session, actor, row["name"], "download", enabled=enabled)
    return _row(session, key)


def remove_catalog(session: Session, name: str, actor: str) -> None:
    if " ".join((name or "").split()).lower() in RESERVED:
        raise Refused(f"{name!r} cannot be removed")
    _lock(session)
    key, row = _catalog(session, name)
    session.execute(delete(SystemConfig).where(SystemConfig.key == key))
    _record_catalog(
        session, actor, row["name"], "removed", 0, len(_ids(row.get("copy")))
    )


# --- This site: one CVE at a time (#7368) -------------------------------------------

SITE_KEY = _key(SITE_NAME)


def caller_kind(kind: str = PERSON) -> dict:
    """A run when the bound claims name a run or an agent (a hunt's, an investigation's,
    triage's or chat's), whatever person they act for; else ``kind`` as the door judged it.
    """
    from core.auth.tool_principal import current_claims

    claims = current_claims()
    if claims is not None and (claims.run_id or claims.agent_id):
        return {"kind": AGENT, "run_id": claims.run_id, "agent_id": claims.agent_id}
    return {"kind": kind}


def _site(session: Session) -> dict:
    """The row; on an install nobody has added to yet, the empty list it starts as."""
    return _row(session, SITE_KEY) or {"name": SITE_NAME, "site": True, "log": []}


def site_entries(row: dict) -> dict[str, dict]:
    """Per CVE, its newest add, with ``removed`` set when a removal followed it."""
    out: dict[str, dict] = {}
    for e in row.get("log", []):
        if e["act"] == "add":
            out[e["cve"]] = {**e, "removed": None}
        elif e["cve"] in out:
            out[e["cve"]]["removed"] = e
    return out


def _site_copy(entries: dict[str, dict]) -> dict:
    """The BCP-07 copy ``effective`` merges: each CVE added and not removed, confirmed."""
    kept = [
        {"cveID": cve, "reason": None, "date": e["at"]}
        for cve, e in sorted(entries.items())
        if not e["removed"]
    ]
    return {
        "format": BCP07,
        "sha256": "",
        "assertions": len(kept),
        "newest": max((e["date"] for e in kept), default=None),
        "withdrawn": 0,
        "unmatchable": 0,
        "entries": kept,
    }


def _site_cve(cve: Optional[str]) -> str:
    found = _cve(cve)
    if found is None:
        raise Refused(f"{str(cve)[:40]!r} is not a CVE ID (CVE-YYYY-NNNN)")
    return found


def _text(value: Optional[str], what: str, limit: int) -> str:
    value = " ".join((value or "").split())
    if not value:
        raise Refused(f"An entry on {SITE_NAME}'s list needs {what}")
    if len(value) > limit:
        raise Refused(f"{what[0].upper()}{what[1:]} is at most {limit} characters")
    return value


def _save_site(session: Session, row: dict, event: dict, actor: str) -> dict:
    entries = site_entries({"log": row["log"] + [event]})
    copy = _site_copy(entries)
    if event["act"] == "add":
        _ceiling(
            session,
            _sources(
                session, _cisa(session), skip=SITE_NAME.lower(), extra=(SITE_NAME, copy)
            ),
        )
    now = event["at"]
    value = {**row, "log": row["log"] + [event], "copy": copy}
    value.update(arrived="added", arrived_at=now, arrived_by=actor)
    _write(session, SITE_KEY, value, f"KEV catalog: {SITE_NAME}")
    # The release fingerprint changes, so the pass this starts reads every source again.
    _refresh_after_commit(session)
    return entries[event["cve"]]


def _host_read(read: bool) -> str:
    """What the add's refresh does, in the answer's words. It is never waited for.
    ``read``: another catalog listed the CVE already, so the sources read it already."""
    from core.reporting import kev_hosts
    from core.reporting.checks import KEV
    from core.reporting.enablement import disabled_module_ids

    if KEV.id in disabled_module_ids():
        return "not started: the KEV module is switched off"
    set_up = [label for s, label in kev_hosts.SOURCES.items() if kev_hosts._set_up(s)]
    if not set_up:
        return "not started: no host source is set up"
    if read:
        return (
            f"not needed: {', '.join(set_up)} already read this CVE, which another "
            "catalog lists. Read the CVE's state for the result"
        )
    return (
        f"started: {', '.join(set_up)} will be read again for this CVE once the add "
        "is saved; the add does not wait for it. Read the CVE's state for the result"
    )


def site_add(
    session: Session,
    cve: str,
    actor: str,
    reason: str,
    source_kind: str,
    source: str,
    kind: str = PERSON,
) -> dict:
    """Put one CVE on ``This site``'s list; it acts as a confirmed entry. Refused for a
    run when a person removed it; a person may add it back."""
    cve = _site_cve(cve)
    reason = _text(reason, "a reason", MAX_REASON)
    if source_kind not in SOURCE_KINDS:
        raise Refused(f"The source is one of: {', '.join(SOURCE_KINDS)}")
    note = source_kind == "note"
    source = _text(
        source,
        "the note's text" if note else f"the {source_kind}'s id",
        2000 if note else 200,
    )
    by = caller_kind(kind)
    _lock(session)
    before = effective(session)
    read = any(e["cveID"] == cve for e in before["vulnerabilities"] + before["held"])
    row = _site(session)
    current = site_entries(row).get(cve)
    if current and not current["removed"]:
        raise Exists(
            f"{cve} is already on {SITE_NAME}'s list, added {current['at'][:10]}"
        )
    if current and by["kind"] == AGENT:
        gone = current["removed"]
        raise Refused(
            f"A person removed {cve} from {SITE_NAME}'s list on {gone['at'][:10]} "
            f"(why: {gone['why']}); an agent does not add it back, a person may"
        )
    event = {
        "act": "add",
        "cve": cve,
        "by": actor,
        **by,
        "at": _iso(datetime.now(timezone.utc)),
    }
    event.update(
        reason=reason, source={"kind": source_kind, ("text" if note else "id"): source}
    )
    added = _save_site(session, row, event, actor)
    trail_events.record(
        session,
        SITE_ADDED,
        actor=actor,
        catalog=SITE_NAME,
        cve=cve,
        by_kind=by["kind"],
        run_id=by.get("run_id"),
        agent_id=by.get("agent_id"),
        source_kind=source_kind,
    )
    entry = next(e for e in effective(session)["vulnerabilities"] if e["cveID"] == cve)
    return {
        "cve": cve,
        "added": _site_view(session, added),
        "catalogs": [c["name"] for c in entry["catalogs"]],
        "host_read": _host_read(read),
    }


def site_remove(
    session: Session, cve: str, actor: str, why: str, kind: str = PERSON
) -> dict:
    """Take one CVE off ``This site``'s list, with why. Only a person does."""
    cve = _site_cve(cve)
    why = _text(why, "why it is removed", MAX_REASON)
    if caller_kind(kind)["kind"] == AGENT:
        raise Refused(f"Only a person removes an entry from {SITE_NAME}'s list")
    _lock(session)
    row = _site(session)
    current = site_entries(row).get(cve)
    if not current or current["removed"]:
        raise Missing(f"{cve} is not on {SITE_NAME}'s list")
    event = {
        "act": "remove",
        "cve": cve,
        "by": actor,
        "at": _iso(datetime.now(timezone.utc)),
        "why": why,
    }
    removed = _save_site(session, row, event, actor)
    trail_events.record(session, SITE_REMOVED, actor=actor, catalog=SITE_NAME, cve=cve)
    return {"cve": cve, "entry": _site_view(session, removed)}


def _site_view(session: Session, entry: dict) -> dict:
    """One CVE's add (and removal) for an answer: who by name, and whether a person or a run."""
    out = {
        "added_by": _name(session, entry["by"]),
        "added_by_kind": entry["kind"],
        "run_id": entry.get("run_id"),
        "agent_id": entry.get("agent_id"),
        "added_at": entry["at"],
        "reason": entry["reason"],
        "source": entry["source"],
        "removed": None,
    }
    if gone := entry.get("removed"):
        out["removed"] = {
            "by": _name(session, gone["by"]),
            "at": gone["at"],
            "why": gone["why"],
        }
    return out


def site_entry(session: Session, cve: str) -> Optional[dict]:
    """``This site``'s newest add of ``cve`` (and its removal, if any), or None."""
    found = site_entries(_site(session)).get(cve)
    return _site_view(session, found) if found else None


# --- status -------------------------------------------------------------------------


def _z(stamp: Optional[str]) -> Optional[str]:
    """A stored naive-UTC stamp, marked as UTC for the console."""
    return (
        f"{stamp}Z" if stamp and not stamp.endswith("Z") and "+" not in stamp else stamp
    )


def _name(session: Session, principal: Optional[str]) -> Optional[str]:
    """A person's username for the console; the system and machines as stored."""
    user = session.get(User, principal) if principal else None
    return user.username if user else principal


def _download_state(session: Session, row: dict) -> dict:
    return {
        "enabled": bool(row.get("enabled")),
        "url": row.get("url"),
        "set_by": _name(session, row.get("set_by")),
        "set_at": _z(row.get("set_at")),
        "checked_at": _z(row.get("checked_at")),
        "outcome": row.get("outcome"),
        "error": row.get("error"),
    }


def _catalog_status(session: Session, row: dict) -> dict:
    copy = row.get("copy") or {}
    acting = held = 0
    for _, reason, *_ in _items(copy):
        acting, held = (acting + 1, held) if reason in ACTING else (acting, held + 1)
    stale = _catalog_stale(row)
    when = _catalog_date(row)
    newest = copy.get("newest") if copy.get("format") == BCP07 else None
    if copy.get("format") == CISA_SHAPE:
        newest = max((e["dateAdded"] for e in copy["vulnerabilities"]), default=None)
    return {
        "name": row["name"],
        "format": copy.get("format"),
        "arrived": row.get("arrived"),
        "arrived_at": _z(row.get("arrived_at")),
        "arrived_by": _name(session, row.get("arrived_by")),
        "date": _z(when),
        "newest": newest,
        "acting": acting,
        "held": held,
        "withdrawn": copy.get("withdrawn", 0),
        "unmatchable": copy.get("unmatchable", 0),
        "url": row.get("url"),
        "download": _download_state(session, row),
        "stale": stale is not None,
        "stale_text": stale,
        "site": _site_counts(row) if row.get("site") else None,
    }


def _site_counts(row: dict) -> dict:
    """``This site``'s adds by people and by runs, and the entries a person removed."""
    log = row.get("log", [])
    adds = [e for e in log if e["act"] == "add"]
    return {
        "adds_by_people": sum(e["kind"] == PERSON for e in adds),
        "adds_by_agents": sum(e["kind"] == AGENT for e in adds),
        "removed": sum(1 for e in site_entries(row).values() if e["removed"]),
    }


def status(session: Session) -> dict:
    copy = _cisa(session)
    released = copy["dateReleased"]
    state = switch(session)
    for key in ("set_at", "checked_at"):
        state[key] = _z(state.get(key))
    state["set_by"] = _name(session, state.get("set_by"))
    state["url"] = state.get("url") or FEED_URL
    cisa = {
        "name": CISA_NAME,
        "format": CISA_SHAPE,
        "arrived": copy["arrived"],
        "arrived_at": _z(copy.get("arrived_at")),
        "arrived_by": _name(session, copy.get("arrived_by")),
        "date": released,
        "newest": max((e["dateAdded"] for e in copy["vulnerabilities"]), default=None),
        "acting": copy["count"],
        "held": 0,
        "withdrawn": 0,
        "unmatchable": 0,
        "url": state["url"],
        "download": {**state, "enabled": bool(state.get("enabled"))},
        "stale": is_stale(released),
        "stale_text": stale_text(released) if is_stale(released) else None,
    }
    return {
        "date_released": released,
        "count": copy["count"],
        "sha256": copy["sha256"],
        "arrived": copy["arrived"],
        "arrived_at": cisa["arrived_at"],
        "arrived_by": cisa["arrived_by"],
        "removed": copy.get("removed"),
        "age_days": (datetime.now(timezone.utc) - _released(released)).days,
        "stale": cisa["stale"],
        "stale_text": cisa["stale_text"],
        "shipped_date_released": shipped()["dateReleased"],
        "download": state,
        # CISA's first, the added catalogs, then This site, which every install has.
        "catalogs": [cisa]
        + [_catalog_status(session, r) for r in _catalogs(session) if not r.get("site")]
        + [_catalog_status(session, _site(session))],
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


# --- the daily download, run by services/api/kev.py under its advisory lock ---------


def _due(state: dict, interval: timedelta) -> bool:
    """Switched on and not checked within ``interval``. Off makes no network call."""
    if not state.get("enabled"):
        return False
    checked = state.get("checked_at")
    return not checked or utcnow() - datetime.fromisoformat(checked) >= interval


def download_due(session: Session, interval: timedelta) -> bool:
    return _due(switch(session), interval)


def _fetch(url: str) -> bytes:
    import httpx

    # HTTPS with certificate checks; no redirects, so only the named host answers.
    check_url(url)
    with httpx.Client(timeout=60.0, verify=True, follow_redirects=False) as client:
        with client.stream("GET", url) as res:
            res.raise_for_status()
            body = bytearray()
            for chunk in res.iter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise Refused(f"A response is over {MAX_BYTES // 2**20} MB")
            return bytes(body)


def _page(url: str, n: int) -> str:
    """``url`` with ``page=n``, its other query parameters kept."""
    parts = urlsplit(url)
    query = [
        (k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != "page"
    ]
    return urlunsplit(parts._replace(query=urlencode(query + [("page", str(n))])))


def _fetch_set(url: str) -> tuple[str, object]:
    """(SHA-256, document) at ``url``. A paged BCP-07 set is followed by ``page=N``
    until it holds ``metadata.count`` assertions, at most ``MAX_PAGES`` pages;
    any page failing refuses the whole set."""
    raw = _fetch(url)
    doc, digest = _json(raw), hashlib.sha256(raw)
    meta = doc.get("metadata") if isinstance(doc, dict) else None
    data = doc.get("data") if isinstance(doc, dict) else None
    count = meta.get("count") if isinstance(meta, dict) else None
    if not (isinstance(data, list) and isinstance(count, int) and count > len(data)):
        return digest.hexdigest(), doc
    if isinstance(meta.get("page"), int) and meta["page"] > 1:
        raise Refused(
            f"The address names page {meta['page']}; give the set's first page"
        )
    records, page = list(data), 1
    while len(records) < count:
        page += 1
        if page > MAX_PAGES:
            raise Refused(f"The set is over {MAX_PAGES} pages ({count:,} assertions)")
        raw = _fetch(_page(url, page))
        more = _json(raw)
        more = more.get("data") if isinstance(more, dict) else None
        if not isinstance(more, list) or not more:
            raise Refused(
                f"Page {page} held no assertions; {len(records)} of {count} arrived"
            )
        records += more
        digest.update(raw)
    return digest.hexdigest(), records


def download(session: Session) -> Optional[str]:
    """One fetch of CISA's feed through the same validation as an upload.

    A release Vigil already holds is a quiet no-op. A refused copy goes on the
    trail; a fetch error is logged. Either is kept on the switch row for the
    console. Returns the outcome."""
    error = outcome = None
    try:
        copy = parse(_fetch(switch(session).get("url") or FEED_URL))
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
        if _released(copy["dateReleased"]) <= _released(_cisa(session)["dateReleased"]):
            outcome = "current"
        else:
            try:
                with session.begin_nested():
                    replace(session, copy, DOWNLOADED, "system")
                outcome = "replaced"
            except Refused as exc:
                error, outcome = str(exc), "refused"
                logger.warning("KEV download refused: %s", error)
    _patch(
        session,
        {"checked_at": utcnow().isoformat(), "outcome": outcome, "error": error},
    )
    return outcome


def fetch_catalogs(session: Session, interval: timedelta) -> list[tuple]:
    """Each added catalog switched on and due, fetched and reduced before any lock is
    taken, so no upload waits on a fetch. Returns (row, copy or (outcome, error))."""
    out = []
    for row in _catalogs(session):
        if not row.get("url") or not _due(row, interval):
            continue
        try:
            out.append((row, reduce_any(*reversed(_fetch_set(row["url"])))))
        except Refused as exc:
            out.append((row, ("refused", str(exc))))
        except Exception as exc:  # noqa: BLE001 - the next pass tries again
            out.append((row, ("failed", f"{type(exc).__name__}: {exc}"[:300])))
    return out


def _take_download(
    session: Session, fetched: dict, copy
) -> tuple[Optional[str], Optional[str]]:
    if isinstance(copy, tuple):
        return copy
    _lock(session)
    key = _key(fetched["name"])
    row = _row(session, key)
    # Removed, switched off or re-addressed during the fetch: not this copy.
    if not row or not row.get("enabled") or row.get("url") != fetched["url"]:
        return None, None
    held = row.get("copy") or {}
    if (
        copy["format"] == CISA_SHAPE
        and held.get("format") == CISA_SHAPE
        and _released(copy["dateReleased"]) <= _released(held["dateReleased"])
    ):
        return "current", None
    added, removed = _take(session, key, row, copy, DOWNLOADED, "system")
    _record_catalog(session, "system", row["name"], "downloaded", added, removed)
    return "replaced", None


def take_catalogs(session: Session, fetched: list[tuple]) -> dict[str, str]:
    """Hold what ``fetch_catalogs`` brought, each on its own savepoint: one failing is
    logged and kept as its outcome, and the pass moves on."""
    out = {}
    for row, copy in fetched:
        name = row["name"]
        try:
            with session.begin_nested():
                outcome, error = _take_download(session, row, copy)
        except Refused as exc:  # e.g. the ceiling
            outcome, error = "refused", str(exc)
        except Exception as exc:  # noqa: BLE001 - the others still run
            outcome, error = "failed", f"{type(exc).__name__}: {exc}"[:300]
        if outcome is None:
            continue
        if outcome in ("refused", "failed"):
            logger.warning("KEV download of %s %s: %s", name, outcome, error)
        try:
            with session.begin_nested():
                if outcome == "refused":
                    trail_events.record(
                        session,
                        "kev.download_refused",
                        actor="system",
                        catalog=name,
                        reason=error,
                    )
                patch = {
                    "checked_at": utcnow().isoformat(),
                    "outcome": outcome,
                    "error": error,
                }
                _patch(session, patch, _key(name))
        except Exception:  # noqa: BLE001 - the others still run
            logger.exception("KEV download outcome of %s not stored", name)
        out[name] = outcome
    return out
