"""Which KEV entries each host carries, per source, kept current (#5915).

The store is ``kev_host_entries``; each source's last complete read, hosts
covered and last failure sit in one ``system_config`` row (``KEY``). A complete
read replaces that source's rows in one transaction; a failed one leaves them.
Rows are matched against the copy in effect when served, so a copy change needs
no rewrite, only a re-read (the copy may carry new IDs). A source whose last
complete read is over 7 days old is neither served nor kept. While the module
is switched off nothing is served and nothing is read.

The refresh runs in the KEV task (services/api/kev.py) daily, and on a trigger:
a copy change (``core.kev.replace`` / ``return_to_shipped``), a save of the
Wazuh, CrowdStrike or Defender integration, and the module being switched on. Passes serialise on
``LOCK``; a pass reads a source only when it is due, so two never read twice.

Each source is one plain function returning ``Rows`` or ``NotRead``
(``core/integrations/kev_rows.py``): Wazuh's indexer, CrowdStrike Spotlight and
Defender's advanced hunting (#5918). A source is read when it is switched on.
No host name or CVE ID goes into a log, a reason, a trail entry or the report
record.
"""

from __future__ import annotations

import json
import logging
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any, Iterator, Optional

from sqlalchemy import Text
from sqlalchemy import case as sql_case
from sqlalchemy import column, func, or_, text, true
from sqlalchemy.orm import Session

from core import kev, site
from core.integrations import health
from core.integrations.crowdstrike import vulnerabilities as crowdstrike_vulns
from core.integrations.kev_rows import DETECTED, NotRead, fold
from core.integrations.microsoft_defender import vulnerabilities as defender_vulns
from core.integrations.wazuh import vulnerabilities as wazuh_vulns
from core.reporting.analytics_service import _EVIDENCE_ONLY, rank_entities
from core.reporting.checks import KEV, KEV_FOLLOW
from core.reporting.enablement import disabled_module_ids
from core.reporting.kev_follow import Follow
from core.storage.connection import get_db_manager
from core.storage.models import Finding
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

KEY = "kev.sources"
# Advisory lock for a refresh pass. Distinct from the download's (5914) and the copy's (59141).
LOCK = 59151
KEEP = timedelta(days=7)
DAILY = timedelta(days=1)
WAZUH = "wazuh"
CROWDSTRIKE = "crowdstrike"
DEFENDER = "microsoft-defender"
# Each source's label and reader, in report order.
SOURCES = {WAZUH: "Wazuh", CROWDSTRIKE: "CrowdStrike", DEFENDER: "Defender"}
_READERS = {
    WAZUH: wazuh_vulns.read,
    CROWDSTRIKE: crowdstrike_vulns.read,
    DEFENDER: defender_vulns.read,
}
# Carried on every result of a source not yet run against a real tenant.
_UNVERIFIED = {
    CROWDSTRIKE: crowdstrike_vulns.UNVERIFIED,
    DEFENDER: defender_vulns.UNVERIFIED,
}
# What "covered" counts, per source.
_COVERED = {
    WAZUH: "hosts Wazuh's last complete read covered",
    CROWDSTRIKE: "hosts with a CrowdStrike sensor",
    DEFENDER: "devices onboarded to Defender",
}
_NONE_COVERED = {
    WAZUH: "Wazuh holds no vulnerability state for any host",
    CROWDSTRIKE: "CrowdStrike lists no host with a sensor",
    DEFENDER: "Defender lists no onboarded device",
}

PASS = "pass"
FAIL = "fail"
NOT_CHECKED = "not_checked"
_SETUP_ID = "kev.setup"
NO_SOURCE = (
    "not checked: no source; set up Wazuh 4.8 or a later 4.x with its indexer "
    "credential, CrowdStrike, or Microsoft Defender"
)
_UNREAD = "not checked: could not read which source is set up"


# --- state ------------------------------------------------------------------


def states(session: Session) -> dict[str, dict]:
    row = session.execute(
        text("SELECT value FROM system_config WHERE key = :k"), {"k": KEY}
    ).scalar()
    return dict(row or {})


def _patch(session: Session, source: str, patch: dict) -> None:
    """Merge ``patch`` into one source's state; a trigger and a pass never undo each other."""
    session.execute(
        text(
            "INSERT INTO system_config (key, value, description, config_type) "
            "VALUES (:k, jsonb_build_object(:s, CAST(:p AS jsonb)), "
            "'KEV results: each source''s last read', 'kev') "
            "ON CONFLICT (key) DO UPDATE SET value = system_config.value || "
            "jsonb_build_object(:s, COALESCE(system_config.value -> :s, '{}'::jsonb) "
            "|| CAST(:p AS jsonb))"
        ),
        {"k": KEY, "s": source, "p": json.dumps(patch)},
    )


def _now(session: Session) -> str:
    """The database's clock, so stamps from two processes compare."""
    return (
        session.execute(text("SELECT now() AT TIME ZONE 'utc'"))
        .scalar_one()
        .isoformat()
    )


def _at(stamp: Optional[str]) -> Optional[datetime]:
    return datetime.fromisoformat(stamp) if stamp else None


def _z(stamp: str) -> str:
    return f"{stamp}Z" if not stamp.endswith("Z") else stamp


def _time(stamp: str) -> str:
    return f"{datetime.fromisoformat(stamp):%Y-%m-%d %H:%M} UTC"


# --- the refresh --------------------------------------------------------------


def _set_up(source: str) -> bool:
    # The same "switched on" the report's sources (health) use.
    return health.switched_on(source)


def _check_id(source: str) -> str:
    return "kev.defender" if source == DEFENDER else f"kev.{source}"


def _due(state: dict, release: str, now: datetime, interval: timedelta) -> bool:
    started = _at(state.get("started_at"))
    if started is None:
        return True
    requested = _at(state.get("requested_at"))
    return (
        (requested is not None and requested >= started)
        or state.get("attempt_release") != release
        or now - started >= interval * 0.9
    )


def _prune(session: Session) -> None:
    """A source whose last complete read is past 7 days keeps no rows."""
    now = datetime.fromisoformat(_now(session))
    for source, state in states(session).items():
        done = _at(state.get("complete_at"))
        if done is not None and now - done > KEEP:
            session.execute(
                text("DELETE FROM kev_host_entries WHERE source = :s"), {"s": source}
            )


@contextmanager
def _lock() -> Iterator[None]:
    """``LOCK`` at session level, outside a transaction: a read can outlast the
    idle-in-transaction timeout, which would end a transaction lock mid-read."""
    engine = get_db_manager().engine
    if engine is None:
        raise RuntimeError("Database not initialized")
    with engine.connect() as conn:
        conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": LOCK})
        conn.commit()
        try:
            yield
        finally:
            conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK})
            conn.commit()


def refresh(interval: timedelta = DAILY) -> None:
    """One pass under ``LOCK``: prune, then read each set-up source that is due."""
    with _lock():
        with unit_of_work() as session:
            _prune(session)
        if KEV.id in disabled_module_ids():
            return
        for source, read in _READERS.items():
            if _set_up(source):
                _refresh_source(source, read, interval)


def _refresh_source(source: str, read, interval: timedelta) -> None:
    with unit_of_work() as session:
        copy = kev.effective(session)
        now = _now(session)
        state = states(session).get(source, {})
        if not _due(state, copy["release"], datetime.fromisoformat(now), interval):
            return
        _patch(
            session,
            source,
            {"started_at": now, "attempt_release": copy["release"]},
        )
    cves = _read_ids(copy)
    try:
        found = read(cves)
    except Exception as exc:  # noqa: BLE001 - not checked; the next pass tries again
        # The type only: a message could carry a host name or CVE ID.
        logger.error("KEV refresh of %s failed: %s", source, type(exc).__name__)
        found = NotRead(f"{SOURCES[source]} could not be read")
    try:
        _store(source, copy["release"], found, copy["dateReleased"])
    except Exception as exc:  # noqa: BLE001 - its parameters are host names and CVE IDs
        logger.error("KEV refresh of %s not stored: %s", source, type(exc).__name__)
        return
    if isinstance(found, NotRead):
        logger.warning("KEV refresh of %s not checked: %s", source, found.reason)
    else:
        logger.info("KEV refresh of %s complete", source)


def _store(source: str, release: str, found, released: str = "") -> None:
    """A complete read replaces the source's rows in one transaction; a failed one leaves them."""
    with unit_of_work() as session:
        if isinstance(found, NotRead):
            _patch(
                session,
                source,
                {"failure": found.reason, "failed_at": _now(session)},
            )
            return
        session.execute(
            text("DELETE FROM kev_host_entries WHERE source = :s"), {"s": source}
        )
        if found.rows:
            session.execute(
                text(
                    "INSERT INTO kev_host_entries "
                    "(source, host, short_name, device_id, cve_id, vendor_state) "
                    "VALUES (:source, :host, :short, :device, :cve, :state)"
                ),
                [
                    {
                        "source": source,
                        "host": host,
                        "short": fold(host)[1],
                        "device": device,
                        "cve": cve,
                        "state": state,
                    }
                    for host, device, cve, state in found.rows
                ],
            )
        _patch(
            session,
            source,
            {
                "complete_at": _now(session),
                "complete_release": release,
                # CISA's release the read was against, for the check's words.
                "complete_released": released,
                "covered": found.covered,
                # Registered hosts the read didn't cover: a count, never names.
                "uncovered": found.uncovered,
                "failure": None,
                "failed_at": None,
            },
        )


def request(sources: Optional[list[str]] = None) -> None:
    """Ask for a read of ``sources`` (None: every one) now, and start a pass
    without waiting for it.

    For an integration save and the module being switched on. The request is
    stored first, so whichever process holds the lock next reads once."""
    with unit_of_work() as session:
        for source in sources or SOURCES:
            _patch(session, source, {"requested_at": _now(session)})
    start()


def start() -> None:
    """A pass in its own thread; the caller (a request, a commit hook) never waits."""

    def run() -> None:
        try:
            refresh()
        except Exception as exc:  # noqa: BLE001 - the daily pass tries again
            logger.error("KEV refresh pass failed: %s", type(exc).__name__)

    threading.Thread(target=run, name="kev-refresh", daemon=True).start()


# --- the report module ----------------------------------------------------------


def _check(check_id: str, outcome: str, reason: str, evidence: dict) -> dict[str, Any]:
    return {
        "id": check_id,
        "module": KEV.id,
        "outcome": outcome,
        "reason": reason,
        "evidence": {k: v for k, v in evidence.items() if v not in (None, "", [])},
    }


def _n(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _counts(session: Session, source: str, copy: dict) -> dict[str, int]:
    """Totals for the copy in effect: no CVE, no host. Same-name devices count once."""
    known = {
        e["cveID"]
        for e in copy["vulnerabilities"]
        if e["knownRansomwareCampaignUse"] == "Known"
    }
    rows = session.execute(
        text(
            "SELECT host, cve_id, vendor_state FROM kev_host_entries "
            "WHERE source = :s AND cve_id = ANY(:cves)"
        ),
        # Acting entries only: a held one is shown, never counted.
        {"s": source, "cves": [e["cveID"] for e in copy["vulnerabilities"]]},
    ).all()
    detected = [(h, c) for h, c, s in rows if s == DETECTED]
    entries = {c for _, c in detected}
    # Set aside by the vendor, by its label; an entry also detected elsewhere is counted there.
    set_aside: dict[str, set[str]] = {}
    for _, c, s in rows:
        if s != DETECTED and c not in entries:
            set_aside.setdefault(s, set()).add(c)
    by_id = {e["cveID"]: e for e in copy["vulnerabilities"]}
    known_by = {
        c["name"]
        for cve in entries & known
        for c in by_id[cve]["catalogs"]
        if c.get("ransomware") == "Known"
    }
    return {
        "entries": len(entries),
        "hosts": len({h for h, _ in detected}),
        "ransomware": len(entries & known),
        "known_by": ", ".join(sorted(known_by)) or "a catalog",
        "set_aside": sum(len(c) for c in set_aside.values()),
        "set_aside_as": {label: len(c) for label, c in sorted(set_aside.items())},
    }


def _copy_notes(session: Session, copy: dict) -> tuple[str, dict]:
    stale = kev.staleness(session)
    removed = copy.get("removed")
    parts = [
        f"Vigil's KEV copy: the release of {copy['dateReleased'][:10]} "
        f"({copy['arrived']})."
    ]
    if stale:
        parts.append(f"{stale}.")
    if removed:
        parts.append(f"This copy removed {_n(removed, 'entry', 'entries')}.")
    added = [
        f"{r['name']} ({(kev._catalog_date(r) or 'undated')[:10]})"
        for r in kev._catalogs(session)
        if r.get("copy")
    ]
    if added:
        parts.append(f"Catalogs beside CISA KEV: {', '.join(added)}.")
    return " ".join(parts), {
        "release": copy["dateReleased"],
        "arrived": copy["arrived"],
        "stale": stale,
        "removed": removed or None,
        "catalogs": added or None,
    }


def source_check(session: Session, source: str) -> dict[str, Any]:
    """One source's check from its last complete read, matched against the copy in effect."""
    check_id, label = _check_id(source), SOURCES[source]
    state = states(session).get(source, {})
    copy = kev.effective(session)
    notes, copy_evidence = _copy_notes(session, copy)
    unverified = _UNVERIFIED.get(source)
    if unverified:
        notes = f"{notes} {unverified[0].upper()}{unverified[1:]}."
    done: Optional[str] = state.get("complete_at")
    now = datetime.fromisoformat(_now(session))
    fresh = done is not None and now - datetime.fromisoformat(done) <= KEEP
    failed_since = state.get("failure") and (
        done is None or state.get("failed_at", "") > done
    )
    evidence: dict[str, Any] = dict(copy_evidence, unverified=unverified)
    current = state.get("complete_release") == copy["release"]
    totals = ""
    if done is not None and fresh and current:
        counts = _counts(session, source, copy)
        set_aside_as = counts.pop("set_aside_as")
        known_by = counts.pop("known_by")
        evidence.update(counts, covered=state.get("covered"), refreshed_at=_z(done))
        evidence["set_aside"] = counts["set_aside"] or None
        evidence["uncovered"] = state.get("uncovered") or None
        totals = (
            f"{_n(counts['entries'], 'KEV entry', 'KEV entries')} on "
            f"{counts['hosts']} of the {state.get('covered') or 0} "
            f"{_COVERED[source]}; {counts['ransomware']} of them "
            f"{known_by + ' marks' if kev.named(copy) else 'CISA marks'} "
            "as used in ransomware campaigns (Known)."
        )
        for vendor_label, count in set_aside_as.items():
            totals += f" {count} more {vendor_label}."
        if state.get("uncovered"):
            totals += (
                f" {_n(state['uncovered'], 'host', 'hosts')} not covered by "
                f"{label}'s sensor, not counted."
            )
        totals += (
            f" As {label} reports it, from its own CVE data. Devices sharing a name "
            f"count once. Read {_time(done)}."
        )
    if failed_since:
        last = f"; last complete read {_time(done)}" if done else ""
        reason = f"not checked: {state['failure']}{last}."
        if totals:
            reason += f" That read: {totals}"
        return _check(check_id, NOT_CHECKED, f"{reason} {notes}", evidence)
    if done is None:
        started = state.get("started_at")
        reason = (
            f"not checked: not read yet: first read started {_time(started)}"
            if started
            else "not checked: not read yet"
        )
        return _check(check_id, NOT_CHECKED, f"{reason}. {notes}", evidence)
    if not fresh:
        return _check(
            check_id,
            NOT_CHECKED,
            f"not checked: last complete read {_time(done)}. {notes}",
            evidence,
        )
    if not current:
        # Read against another copy: it asked the source about other CVE IDs.
        evidence["refreshed_at"] = _z(done)
        return _check(
            check_id,
            NOT_CHECKED,
            "not checked: not read against Vigil's current KEV copy yet; last "
            f"complete read {_time(done)} against the release of "
            f"{str(state.get('complete_released') or state.get('complete_release'))[:10]}. {notes}",
            evidence,
        )
    if not state.get("covered"):
        return _check(
            check_id,
            NOT_CHECKED,
            f"not checked: {_NONE_COVERED[source]}. {notes}",
            evidence,
        )
    outcome = FAIL if evidence["ransomware"] else PASS
    return _check(check_id, outcome, f"{totals} {notes}", evidence)


def produce(sources: Optional[list], health_failed: bool) -> list[dict[str, Any]]:
    """One check per source switched on; with none, one not-checked line."""
    if health_failed or sources is None:
        return [_check(_SETUP_ID, NOT_CHECKED, _UNREAD, {})]
    on = {row.get("source_id") for row in sources if row.get("switched_on")}
    try:
        # The refresh's own test too: a polled source's row ignores its MCP switch.
        set_up = [source for source in SOURCES if source in on and _set_up(source)]
    except Exception as exc:  # noqa: BLE001 - the report still completes
        logger.error("day1 KEV sources not read: %s", type(exc).__name__)
        return [_check(_SETUP_ID, NOT_CHECKED, _UNREAD, {})]
    if not set_up:
        return [_check(_SETUP_ID, NOT_CHECKED, NO_SOURCE, {})]
    out = []
    for source in set_up:
        # Each on its own: one source that can't be read never hides another.
        try:
            with unit_of_work() as session:
                out.append(source_check(session, source))
        except Exception as exc:  # noqa: BLE001 - the report still completes
            logger.error("day1 KEV check %s: %s", source, type(exc).__name__)
            out.append(
                _check(
                    _check_id(source),
                    NOT_CHECKED,
                    "not checked: KEV results could not be read",
                    {"unverified": _UNVERIFIED.get(source)},
                )
            )
    return out


# --- the per-entry list, read when viewed (#5916) ----------------------------------

NEEDS = "findings.read"


def present(
    session: Session,
    modules: list[str],
    hidden: set[str],
    user_id: str,
    daemon: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Each source's entries and hosts, read from the store for this reader.
    ``daemon`` is the background service's state, read on view, for the hunt and draft words.

    Never stored: no CVE ID or host name enters the record. Without
    ``findings.read`` only the permission it needs is returned."""
    from core.auth.permissions import missing_permission

    if KEV.id not in modules or KEV.id in hidden or KEV.id in disabled_module_ids():
        return None
    if missing_permission(user_id, NEEDS, session) is not None:
        return {"needs": NEEDS, "sources": []}
    out = []
    follow = Follow(session, user_id, daemon)
    for source, label in SOURCES.items():
        try:
            # A savepoint: a failed read here leaves the rest of the view's session usable.
            with session.begin_nested():
                state = states(session).get(source)
                if state is None or not _set_up(source):
                    continue
                out.append(_present_source(session, source, label, state, follow))
        except Exception as exc:  # noqa: BLE001 - the report still shows
            logger.error("KEV list of %s not read: %s", source, type(exc).__name__)
            out.append(
                {
                    "source": source,
                    "label": label,
                    "not_checked": " ".join(
                        filter(
                            None,
                            [
                                "not checked: KEV results could not be read.",
                                _UNVERIFIED.get(source),
                            ],
                        )
                    ),
                    "unverified": _UNVERIFIED.get(source),
                }
            )
    return {"needs": None, "sources": out}


def _unserved(
    session: Session, source: str, state: dict, copy: dict, now: datetime
) -> Optional[str]:
    """The check's serve rules: a read over 7 days old, against another copy, or
    covering no host serves nothing; why, in the check's words. None: served."""
    done: Optional[str] = state.get("complete_at")
    if (
        done is None
        or now - datetime.fromisoformat(done) > KEEP
        or state.get("complete_release") != copy["release"]
        or not state.get("covered")
    ):
        return source_check(session, source)["reason"]
    return None


def _present_source(
    session: Session, source: str, label: str, state: dict, follow: Follow
) -> dict:
    copy = kev.effective(session)
    done: Optional[str] = state.get("complete_at")
    now = datetime.fromisoformat(_now(session))
    body: dict[str, Any] = {
        "source": source,
        "label": label,
        "unverified": _UNVERIFIED.get(source),
    }
    if why := _unserved(session, source, state, copy, now):
        body["not_checked"] = why
        return body
    notes, _ = _copy_notes(session, copy)
    known = {
        e["cveID"]
        for e in copy["vulnerabilities"]
        if e["knownRansomwareCampaignUse"] == "Known"
    }
    rows = _rows(session, source, copy, held=True)
    acting = {e["cveID"]: e for e in copy["vulnerabilities"]}
    held = {e["cveID"]: e for e in copy.get("held", [])}
    named = kev.named(copy)
    grouped: dict[tuple[str, str], list[dict]] = {}
    for cve, vendor_state, host, short in rows:
        # A held entry is shown with its word, beside the vendor's set-aside ones.
        if cve in held:
            vendor_state = _held_word(held[cve], vendor_state)
        grouped.setdefault((cve, vendor_state), []).append(
            {"host": host, "short_name": short, "source": label}
        )
    entries = [
        {
            "cve": cve,
            "ransomware": cve in known,
            "state": vendor_state,
            "hosts": sorted(hosts, key=lambda h: h["host"]),
            **_named(acting.get(cve) or held[cve], named, cve in held),
        }
        for (cve, vendor_state), hosts in grouped.items()
    ]
    # Ransomware-Known first, then by host count.
    entries.sort(key=lambda e: (not e["ransomware"], -len(e["hosts"]), e["cve"]))
    detected = [e for e in entries if e["state"] == DETECTED and e["cve"] in acting]
    if KEV_FOLLOW.id in disabled_module_ids():
        # The KEV counts stay; techniques and coverage are follow-through's own reads.
        body["follow_off"] = "follow-through is switched off"
    else:
        try:
            # Read live, on the detected entries only: a set-aside one gains nothing.
            with session.begin_nested():
                follow.attach(detected)
        except Exception as exc:  # noqa: BLE001 - the list still shows without it
            logger.error(
                "KEV follow-through of %s not read: %s", source, type(exc).__name__
            )
            body["follow_not_read"] = "follow-through could not be read"
    body.update(
        refreshed_at=_z(done),
        release=copy["dateReleased"],
        copy_notes=notes,
        covered=state.get("covered") or 0,
        uncovered=state.get("uncovered"),
        entries=detected,
        other=[e for e in entries if e["state"] != DETECTED or e["cve"] in held],
    )
    ranked = _rank(session, copy, rows)
    body.update(
        hosts=ranked[:SHOWN],
        hosts_more=max(0, len(ranked) - SHOWN),
        findings_days=FINDINGS_DAYS,
        findings_since=_z((now - timedelta(days=FINDINGS_DAYS)).isoformat()),
        not_read=NOT_READ_INPUTS,
    )
    return body


# --- the ranking of hosts (#6000) ---------------------------------------------------

FINDINGS_DAYS = 30
SHOWN = 50
NOT_READ_INPUTS = "not read: no per-host EDR, MFA or cloud-control read exists"


def _held_word(entry: dict, vendor_state: str) -> str:
    """A held entry's words, as its catalogs assert it, then the vendor's label if any:
    ``suspected (ENISA)`` or ``suspected (ENISA), under evaluation in Wazuh``."""
    word = ", ".join(
        f"{c.get('reason') or 'held'} ({c['name']})" for c in entry["catalogs"]
    )
    return word if vendor_state == DETECTED else f"{word}, {vendor_state}"


def _named(entry: dict, named: bool, held: bool = False) -> dict:
    """An entry's catalogs and ransomware words, only while a catalog beside CISA's is held."""
    if not named:
        return {}
    out = {"listed_by": kev.listed_by(entry), "held": held}
    if not held:
        out["ransomware_use"] = kev.ransomware_use(entry)
    return out


def _read_ids(copy: dict) -> list[str]:
    """The IDs a source is read for: acting and held entries (#7366)."""
    return [e["cveID"] for e in copy["vulnerabilities"] + copy.get("held", [])]


def _rows(session: Session, source: str, copy: dict, held: bool = False) -> list:
    """A source's rows for the acting entries; with ``held``, the held ones too."""
    cves = _read_ids(copy) if held else [e["cveID"] for e in copy["vulnerabilities"]]
    return session.execute(
        text(
            "SELECT DISTINCT cve_id, vendor_state, host, short_name "
            "FROM kev_host_entries WHERE source = :s AND cve_id = ANY(:cves)"
        ),
        {"s": source, "cves": cves},
    ).all()


def _findings(session: Session, hosts: dict[str, str]) -> dict[str, dict]:
    """Per store host (name -> short name), the findings of the last
    ``FINDINGS_DAYS`` days naming it in ``entity_context`` (``hostnames``,
    ``hostname``), scored by ``rank_entities``' weights. One query; probes left
    out as analytics leaves them. Folded as the section folds: a full name finds
    the full name or its short label, a short name the short name."""
    names = set(hosts) | set(hosts.values())
    listed = sql_case(
        (
            func.jsonb_typeof(Finding.entity_context["hostnames"]) == "array",
            Finding.entity_context["hostnames"],
        ),
        else_=func.jsonb_build_array(),
    ).op("||")(func.jsonb_build_array(Finding.entity_context["hostname"].astext))
    field = (
        func.jsonb_array_elements_text(listed)
        .table_valued(column("value", Text))
        .lateral()
    )
    name = func.lower(func.btrim(field.c.value))
    sightings = (
        session.query(Finding.severity, name, func.count())
        .select_from(Finding)
        .join(field, true())
        .filter(
            Finding.created_at >= func.now() - timedelta(days=FINDINGS_DAYS),
            _EVIDENCE_ONLY,
            or_(name.in_(names), func.split_part(name, ".", 1).in_(names)),
        )
        .group_by(Finding.severity, name)
        .all()
    )
    by_host: dict[str, list[str]] = {}
    by_short: dict[str, list[str]] = {}
    for host, short in hosts.items():
        by_host.setdefault(host, []).append(host)
        by_short.setdefault(short, []).append(host)
    rows = []
    for severity, found, count in sightings:
        full, short = fold(found)
        targets = (
            by_host.get(full, []) + by_host.get(short, [])
            if full != short
            else by_short.get(short, [])
        )
        rows += [(severity, host, count) for host in dict.fromkeys(targets)]
    return {e["entity"]: e for e in rank_entities(rows, len(rows) + 1)}


def _rank(session: Session, copy: dict, rows: list) -> list[dict]:
    """A served source's hosts carrying a detected entry, in order: one with a
    ransomware-Known entry, then the detected entry count, then the findings
    score, then name. It only orders; it closes and decides nothing.

    A vendor-labelled entry shows on its host with the vendor's label and is not
    ranked. No permission check, so a machine caller can use it; ``present``
    holds the gate and the served check."""
    by_id = {e["cveID"]: e for e in copy["vulnerabilities"]}
    held = {e["cveID"]: e for e in copy.get("held", [])}
    named = kev.named(copy)
    detected: dict[str, set[str]] = {}
    aside: dict[str, dict[str, str]] = {}
    shorts: dict[str, str] = {}
    for cve, vendor_state, host, short in rows:
        if cve in held:  # a held entry: shown on its host with its word, never ranked
            aside.setdefault(host, {})[cve] = _held_word(held[cve], vendor_state)
            continue
        if cve not in by_id:
            continue
        shorts[host] = short
        if vendor_state == DETECTED:
            detected.setdefault(host, set()).add(cve)
        else:
            aside.setdefault(host, {})[cve] = vendor_state
    if not detected:
        return []
    scores = _findings(session, {h: shorts[h] for h in detected})
    declared = site.applied_site()
    out = []
    for host, cves in detected.items():
        # Ransomware-Known first, then most recently added.
        ordered = sorted(cves, key=lambda c: (by_id[c]["dateAdded"], c), reverse=True)
        ordered.sort(key=lambda c: by_id[c]["knownRansomwareCampaignUse"] != "Known")
        found = scores.get(host, {})
        jewel = site.crown_jewel([f"host:{host}"], declared)
        out.append(
            {
                "host": host,
                "short_name": shorts[host],
                "ransomware": any(
                    by_id[c]["knownRansomwareCampaignUse"] == "Known" for c in cves
                ),
                "entries": [
                    {
                        "cve": c,
                        "ransomware": by_id[c]["knownRansomwareCampaignUse"] == "Known",
                        **{
                            k: v
                            for k, v in _named(by_id[c], named).items()
                            if k != "held"
                        },
                    }
                    for c in ordered
                ],
                # Not ranked; an entry also detected on the host counts there.
                "other": [
                    {
                        "cve": c,
                        "state": st,
                        **(
                            {"listed_by": kev.listed_by(by_id.get(c) or held[c])}
                            if named
                            else {}
                        ),
                    }
                    for c, st in sorted(aside.get(host, {}).items())
                    if c not in cves
                ],
                "findings": {
                    k: found.get(k, 0)
                    for k in ("count", "critical", "high", "medium", "low")
                },
                "score": found.get("riskScore", 0),
                # Beside the host; not in the order.
                "crown_jewel": jewel["name"] if jewel else None,
            }
        )
    out.sort(key=_order)
    return out


def _order(h: dict, source: str = "") -> tuple:
    return (not h["ransomware"], -len(h["entries"]), -h["score"], h["host"], source)


def follow_off() -> Optional[str]:
    """Why KEV follow-through is stopped, or None: the KEV module or ``kev.follow_through``
    is switched off. The gaps run raises no KEV gap and the offer pass offers nothing;
    runs in flight finish."""
    off = disabled_module_ids()
    if KEV.id in off:
        return "the KEV module is off"
    return "KEV follow-through is off" if KEV_FOLLOW.id in off else None


def _served(session: Session) -> Iterator[tuple[str, dict]]:
    """Each source the section serves, with the KEV copy in effect: set up, with a
    complete read within 7 days against this copy that covered a host."""
    copy = kev.effective(session)
    now = datetime.fromisoformat(_now(session))
    every = states(session)
    for source in SOURCES:
        state = every.get(source)
        if state is None or not _set_up(source):
            continue
        if not _unserved(session, source, state, copy, now):
            yield source, copy


def detected_entries(session: Session) -> list[dict]:
    """The detected entries on any served host, one per CVE: its hosts, whichever source
    saw them. The shape ``Follow.attach`` reads. No permission check: a machine caller.
    """
    hosts: dict[str, set[str]] = {}
    for source, copy in _served(session):
        for cve, vendor_state, host, _ in _rows(session, source, copy):
            if vendor_state == DETECTED:
                hosts.setdefault(cve, set()).add(host)
    return [
        {"cve": cve, "hosts": [{"host": h} for h in sorted(found)]}
        for cve, found in sorted(hosts.items())
    ]


def ranked_pairs(session: Session) -> list[dict[str, str]]:
    """Every served source's (source, host, CVE) pairs in rank order, for the hunt
    launcher: each source ranked inside its own block, the blocks merged by the
    same key. Nothing for a source the section would not serve, or while the
    module or its follow-through is off (``follow_off``), so it never names a pair
    the section would not show. No permission check: the caller is a machine."""
    if follow_off():
        return []
    ranked = []
    for source, copy in _served(session):
        ranked += [
            (source, h) for h in _rank(session, copy, _rows(session, source, copy))
        ]
    ranked.sort(key=lambda sh: _order(sh[1], sh[0]))
    return [
        {"source": source, "host": h["host"], "cve": e["cve"]}
        for source, h in ranked
        for e in h["entries"]
    ]


# --- an alert's hosts, joined beside the entity-facts read (#5917) -----------------

OFF = "KEV results switched off"
NOT_READ = "not read yet"
CUT = 20


def _kept(fields: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in fields.items() if v not in (None, "", [])}


def _age(seconds: float) -> str:
    minutes = max(0, int(seconds // 60))
    if minutes < 60:
        return f"{minutes}m"
    hours = minutes // 60
    return f"{hours}h{minutes % 60:02d}m" if hours < 48 else f"{hours // 24}d"


def host_results(pairs: list[tuple[str, str]]) -> list[dict[str, Any]]:
    """Per ``host:`` key in ``pairs`` (key, value as spelled) and per source set up,
    its KEV result from the store: ``key``, ``value``, ``label``, ``fields`` and
    ``at`` (the read's ``complete_at``, else the database's now; naive UTC).

    Each result's ``kev`` field is exactly one of: how many entries it carries
    (listed in ``entries``), the source's not-checked reason, "read <date>, no
    KEV entries", "not read yet", or "KEV results switched off". Inform only:
    nothing branches on it. Blocking: call off the loop."""
    hosts = [(k, v) for k, v in pairs if k.split(":", 1)[0] == "host" and v.strip()]
    set_up = [s for s in SOURCES if _set_up(s)]
    if not hosts or not set_up:
        return []
    off = KEV.id in disabled_module_ids()
    out: list[dict[str, Any]] = []
    with unit_of_work() as session:
        now = datetime.fromisoformat(_now(session))
        copy = None if off else kev.effective(session)
        every = states(session)
        for source in set_up:
            label = f"{SOURCES[source]} KEV"
            state = every.get(source, {})
            done = state.get("complete_at")
            why = (
                OFF
                if copy is None
                else (
                    NOT_READ
                    if done is None
                    else _unserved(session, source, state, copy, now)
                )
            )
            if why:
                at = datetime.fromisoformat(done) if done and copy else now
                out += [
                    {
                        "key": k,
                        "value": v,
                        "label": label,
                        "fields": _kept(
                            {"kev": why, "unverified": _UNVERIFIED.get(source)}
                        ),
                        "at": at,
                    }
                    for k, v in hosts
                ]
                continue
            out += _host_entries(session, source, label, state, copy, hosts, now)
    return out


def _host_line(entry: dict, named: bool) -> str:
    """``CVE (ransomware: Known)`` as before; with a catalog beside CISA's, its catalogs
    and ransomware words: ``CVE (listed by CISA KEV (2024-01-01); ransomware use: …)``.
    """
    cve = entry["cveID"]
    if named:
        return (
            f"{cve} (listed by {kev.listed_by(entry)}; "
            f"ransomware use: {kev.ransomware_use(entry)})"
        )
    return (
        f"{cve} (ransomware: Known)"
        if entry["knownRansomwareCampaignUse"] == "Known"
        else cve
    )


def _host_entries(
    session: Session,
    source: str,
    label: str,
    state: dict,
    copy: dict,
    hosts: list[tuple[str, str]],
    now: datetime,
) -> list[dict[str, Any]]:
    """A served source's rows for each alert host, folded as the store's key is: a
    full name finds the full name or its short label, a short name the short name."""
    notes, _ = _copy_notes(session, copy)
    done = datetime.fromisoformat(state["complete_at"])
    read = f"{_time(state['complete_at'])}, {_age((now - done).total_seconds())} ago"
    by_id = {e["cveID"]: e for e in copy["vulnerabilities"]}
    held = {e["cveID"]: e for e in copy.get("held", [])}
    named = kev.named(copy)
    none = f"read {_time(state['complete_at'])}, no KEV entries"
    common = {
        "release": copy["dateReleased"][:10],
        "copy": notes,
        # Only while a catalog beside CISA's is held, so a CISA-only line reads as before.
        "catalogs": (
            [kev.CISA_NAME]
            + [r["name"] for r in kev._catalogs(session) if r.get("copy")]
            if named
            else None
        ),
        "unverified": _UNVERIFIED.get(source),
    }
    out = []
    for key, value in hosts:
        # The key's value: defanged and trimmed, where the alert's spelling may not be.
        host, short = fold(key.partition(":")[2])
        match = "host IN (:host, :short)" if host != short else "short_name = :short"
        rows = session.execute(
            text(
                "SELECT DISTINCT host, cve_id, vendor_state FROM kev_host_entries "
                f"WHERE source = :s AND cve_id = ANY(:cves) AND {match}"
            ),
            {"s": source, "cves": [*by_id, *held], "host": host, "short": short},
        ).all()
        found: dict[str, list[tuple[str, str]]] = {}
        for name, cve, vendor_state in rows:
            found.setdefault(name, []).append((cve, vendor_state))
        if not found:
            out.append(
                {
                    "key": key,
                    "value": value,
                    "label": label,
                    "at": done,
                    "fields": _kept({"kev": none, **common}),
                }
            )
            continue
        # Two store hosts on one short name: each with its full name, never one picked.
        ambiguous = f"ambiguous: {', '.join(sorted(found))}" if len(found) > 1 else None
        for name in sorted(found):
            detected = {c for c, st in found[name] if st == DETECTED and c in by_id}
            # Ransomware-Known first, then most recently added.
            ranked = sorted(
                detected, key=lambda c: (by_id[c]["dateAdded"], c), reverse=True
            )
            ranked.sort(key=lambda c: by_id[c]["knownRansomwareCampaignUse"] != "Known")
            # The vendor set these aside: each with its label, never a match.
            set_aside = sorted(
                {
                    f"{c} ({st})"
                    for c, st in found[name]
                    if st != DETECTED and c not in detected and c not in held
                }
            )
            # Held by its catalogs with a weaker word: listed as set aside, never counted.
            set_aside += sorted(
                {
                    f"{c} ({_held_word(held[c], st)})"
                    for c, st in found[name]
                    if c in held
                }
            )
            fields: dict[str, Any] = {
                "kev": (
                    _n(len(ranked), "KEV entry", "KEV entries") if ranked else none
                ),
                "read": read,
                "ambiguous": ambiguous,
                "host": name,
                "entries": [_host_line(by_id[c], named) for c in ranked[:CUT]],
                "not_shown": (
                    f"{len(ranked) - CUT} more not shown" if len(ranked) > CUT else None
                ),
                "set_aside": set_aside,
                **common,
            }
            out.append(
                {
                    "key": key,
                    # Ambiguous: each result names its own host, so citations stay apart.
                    "value": name if ambiguous else value,
                    "label": label,
                    "at": done,
                    "fields": _kept(fields),
                }
            )
    return out
