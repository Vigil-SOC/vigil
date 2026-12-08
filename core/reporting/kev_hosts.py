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
Wazuh integration, and the module being switched on. Passes serialise on
``LOCK``; a pass reads a source only when it is due, so two never read twice.

Each source is one plain function returning rows or a reason. CrowdStrike and
Defender (#5918) go beside Wazuh's. No host name or CVE ID goes into a log, a
reason, a trail entry or the report record.
"""

from __future__ import annotations

import json
import logging
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any, Iterator, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

from core import kev
from core.integrations import health
from core.integrations.wazuh import vulnerabilities as wazuh_vulns
from core.reporting.checks import KEV
from core.reporting.enablement import disabled_module_ids
from core.storage.connection import get_db_manager
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

KEY = "kev.sources"
# Advisory lock for a refresh pass. Distinct from the download's (5914) and the copy's (59141).
LOCK = 59151
KEEP = timedelta(days=7)
DAILY = timedelta(days=1)
WAZUH = "wazuh"

PASS = "pass"
FAIL = "fail"
NOT_CHECKED = "not_checked"
_SETUP_ID = "kev.setup"
_WAZUH_ID = "kev.wazuh"
NO_SOURCE = (
    "not checked: no self-hosted source; set up Wazuh 4.8 or a later 4.x with "
    "its indexer credential"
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


def _wazuh_set_up() -> bool:
    # The same "switched on" the report's sources (health) use.
    return health.switched_on(WAZUH)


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
        if _wazuh_set_up():
            _refresh_source(WAZUH, wazuh_vulns.read, interval)


def _refresh_source(source: str, read, interval: timedelta) -> None:
    with unit_of_work() as session:
        copy = kev.effective(session)
        now = _now(session)
        state = states(session).get(source, {})
        if not _due(state, copy["dateReleased"], datetime.fromisoformat(now), interval):
            return
        _patch(
            session,
            source,
            {"started_at": now, "attempt_release": copy["dateReleased"]},
        )
    cves = [entry["cveID"] for entry in copy["vulnerabilities"]]
    try:
        found = read(cves)
    except Exception as exc:  # noqa: BLE001 - not checked; the next pass tries again
        # The type only: a message could carry a host name or CVE ID.
        logger.error("KEV refresh of %s failed: %s", source, type(exc).__name__)
        found = wazuh_vulns.NotRead(f"{source} could not be read")
    try:
        _store(source, copy["dateReleased"], found)
    except Exception as exc:  # noqa: BLE001 - its parameters are host names and CVE IDs
        logger.error("KEV refresh of %s not stored: %s", source, type(exc).__name__)
        return
    if isinstance(found, wazuh_vulns.NotRead):
        logger.warning("KEV refresh of %s not checked: %s", source, found.reason)
    else:
        logger.info("KEV refresh of %s complete", source)


def _store(source: str, release: str, found) -> None:
    """A complete read replaces the source's rows in one transaction; a failed one leaves them."""
    with unit_of_work() as session:
        if isinstance(found, wazuh_vulns.NotRead):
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
                        "short": wazuh_vulns.fold(host)[1],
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
                "covered": len(found.covered),
                # Registered hosts the read didn't cover: a count, never names.
                "uncovered": found.uncovered,
                "failure": None,
                "failed_at": None,
            },
        )


def request() -> None:
    """Ask for a read of every source now, and start a pass without waiting for it.

    For an integration save and the module being switched on. The request is
    stored first, so whichever process holds the lock next reads once."""
    with unit_of_work() as session:
        for source in (WAZUH,):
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
        {"s": source, "cves": [e["cveID"] for e in copy["vulnerabilities"]]},
    ).all()
    detected = [(h, c) for h, c, s in rows if s == wazuh_vulns.DETECTED]
    entries = {c for _, c in detected}
    return {
        "entries": len(entries),
        "hosts": len({h for h, _ in detected}),
        "ransomware": len(entries & known),
        "under_evaluation": len(
            {c for _, c, s in rows if s != wazuh_vulns.DETECTED} - entries
        ),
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
    return " ".join(parts), {
        "release": copy["dateReleased"],
        "arrived": copy["arrived"],
        "stale": stale,
        "removed": removed or None,
    }


def wazuh_check(session: Session) -> dict[str, Any]:
    """Wazuh's check from its last complete read, matched against the copy in effect."""
    state = states(session).get(WAZUH, {})
    copy = kev.effective(session)
    notes, copy_evidence = _copy_notes(session, copy)
    done: Optional[str] = state.get("complete_at")
    now = datetime.fromisoformat(_now(session))
    fresh = done is not None and now - datetime.fromisoformat(done) <= KEEP
    failed_since = state.get("failure") and (
        done is None or state.get("failed_at", "") > done
    )
    evidence: dict[str, Any] = dict(copy_evidence)
    current = state.get("complete_release") == copy["dateReleased"]
    totals = ""
    if done is not None and fresh and current:
        counts = _counts(session, WAZUH, copy)
        evidence.update(counts, covered=state.get("covered"), refreshed_at=_z(done))
        evidence["under_evaluation"] = counts["under_evaluation"] or None
        totals = (
            f"{_n(counts['entries'], 'KEV entry', 'KEV entries')} on "
            f"{counts['hosts']} of the {_n(state.get('covered') or 0, 'host', 'hosts')} "
            f"Wazuh's last complete read covered; {counts['ransomware']} of them "
            "CISA marks as used in ransomware campaigns (Known)."
        )
        if counts["under_evaluation"]:
            totals += f" {counts['under_evaluation']} more under evaluation in Wazuh."
        totals += (
            " As Wazuh reports it, from its own CVE data. Devices sharing a name "
            f"count once. Read {_time(done)}."
        )
    if failed_since:
        last = f"; last complete read {_time(done)}" if done else ""
        reason = f"not checked: {state['failure']}{last}."
        if totals:
            reason += f" That read: {totals}"
        return _check(_WAZUH_ID, NOT_CHECKED, f"{reason} {notes}", evidence)
    if done is None:
        started = state.get("started_at")
        reason = (
            f"not checked: not read yet: first read started {_time(started)}"
            if started
            else "not checked: not read yet"
        )
        return _check(_WAZUH_ID, NOT_CHECKED, f"{reason}. {notes}", evidence)
    if not fresh:
        return _check(
            _WAZUH_ID,
            NOT_CHECKED,
            f"not checked: last complete read {_time(done)}. {notes}",
            evidence,
        )
    if not current:
        # Read against another copy: it asked Wazuh about other CVE IDs.
        evidence["refreshed_at"] = _z(done)
        return _check(
            _WAZUH_ID,
            NOT_CHECKED,
            "not checked: not read against Vigil's current KEV copy yet; last "
            f"complete read {_time(done)} against the release of "
            f"{str(state.get('complete_release'))[:10]}. {notes}",
            evidence,
        )
    if not state.get("covered"):
        return _check(
            _WAZUH_ID,
            NOT_CHECKED,
            f"not checked: Wazuh holds no vulnerability state for any host. {notes}",
            evidence,
        )
    outcome = FAIL if evidence["ransomware"] else PASS
    return _check(_WAZUH_ID, outcome, f"{totals} {notes}", evidence)


def produce(sources: Optional[list], health_failed: bool) -> list[dict[str, Any]]:
    """One check per source set up; with none, one not-checked line."""
    if health_failed or sources is None:
        return [_check(_SETUP_ID, NOT_CHECKED, _UNREAD, {})]
    wazuh_on = any(
        row.get("source_id") == WAZUH and row.get("switched_on") for row in sources
    )
    if not wazuh_on:
        return [_check(_SETUP_ID, NOT_CHECKED, NO_SOURCE, {})]
    try:
        with unit_of_work() as session:
            return [wazuh_check(session)]
    except Exception:  # noqa: BLE001 - the report still completes
        logger.exception("day1 KEV check %s", _WAZUH_ID)
        return [
            _check(
                _WAZUH_ID, NOT_CHECKED, "not checked: KEV results could not be read", {}
            )
        ]


# --- the per-entry list, read when viewed (#5916) ----------------------------------

_SOURCES = {WAZUH: "Wazuh"}
NEEDS = "findings.read"


def present(
    session: Session, modules: list[str], hidden: set[str], user_id: str
) -> Optional[dict[str, Any]]:
    """Each source's entries and hosts, read from the store for this reader.

    Never stored: no CVE ID or host name enters the record. Without
    ``findings.read`` only the permission it needs is returned."""
    from core.auth.permissions import missing_permission

    if KEV.id not in modules or KEV.id in hidden or KEV.id in disabled_module_ids():
        return None
    if missing_permission(user_id, NEEDS, session) is not None:
        return {"needs": NEEDS, "sources": []}
    out = []
    for source, label in _SOURCES.items():
        try:
            # A savepoint: a failed read here leaves the rest of the view's session usable.
            with session.begin_nested():
                state = states(session).get(source)
                if state is None or (source == WAZUH and not _wazuh_set_up()):
                    continue
                out.append(_present_source(session, source, label, state))
        except Exception as exc:  # noqa: BLE001 - the report still shows
            logger.error("KEV list of %s not read: %s", source, type(exc).__name__)
            out.append(
                {
                    "source": source,
                    "label": label,
                    "not_checked": "not checked: KEV results could not be read",
                }
            )
    return {"needs": None, "sources": out}


def _unserved(
    session: Session, state: dict, copy: dict, now: datetime
) -> Optional[str]:
    """The check's serve rules: a read over 7 days old, against another copy, or
    covering no host serves nothing; why, in the check's words. None: served."""
    done: Optional[str] = state.get("complete_at")
    if (
        done is None
        or now - datetime.fromisoformat(done) > KEEP
        or state.get("complete_release") != copy["dateReleased"]
        or not state.get("covered")
    ):
        return wazuh_check(session)["reason"]
    return None


def _present_source(session: Session, source: str, label: str, state: dict) -> dict:
    copy = kev.effective(session)
    done: Optional[str] = state.get("complete_at")
    now = datetime.fromisoformat(_now(session))
    body: dict[str, Any] = {"source": source, "label": label}
    if why := _unserved(session, state, copy, now):
        body["not_checked"] = why
        return body
    notes, _ = _copy_notes(session, copy)
    known = {
        e["cveID"]
        for e in copy["vulnerabilities"]
        if e["knownRansomwareCampaignUse"] == "Known"
    }
    rows = session.execute(
        text(
            "SELECT DISTINCT cve_id, vendor_state, host, short_name "
            "FROM kev_host_entries WHERE source = :s AND cve_id = ANY(:cves)"
        ),
        {"s": source, "cves": [e["cveID"] for e in copy["vulnerabilities"]]},
    ).all()
    grouped: dict[tuple[str, str], list[dict]] = {}
    for cve, vendor_state, host, short in rows:
        grouped.setdefault((cve, vendor_state), []).append(
            {"host": host, "short_name": short, "source": label}
        )
    entries = [
        {
            "cve": cve,
            "ransomware": cve in known,
            "state": vendor_state,
            "hosts": sorted(hosts, key=lambda h: h["host"]),
        }
        for (cve, vendor_state), hosts in grouped.items()
    ]
    # Ransomware-Known first, then by host count.
    entries.sort(key=lambda e: (not e["ransomware"], -len(e["hosts"]), e["cve"]))
    body.update(
        refreshed_at=_z(done),
        release=copy["dateReleased"],
        copy_notes=notes,
        covered=state.get("covered") or 0,
        uncovered=state.get("uncovered"),
        entries=[e for e in entries if e["state"] == wazuh_vulns.DETECTED],
        other=[e for e in entries if e["state"] != wazuh_vulns.DETECTED],
    )
    return body


# --- an alert's hosts, joined beside the entity-facts read (#5917) -----------------

OFF = "KEV results switched off"
NOT_READ = "not read yet"
CUT = 20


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
    set_up = [s for s in _SOURCES if s != WAZUH or _wazuh_set_up()]
    if not hosts or not set_up:
        return []
    off = KEV.id in disabled_module_ids()
    out: list[dict[str, Any]] = []
    with unit_of_work() as session:
        now = datetime.fromisoformat(_now(session))
        copy = None if off else kev.effective(session)
        every = states(session)
        for source in set_up:
            label = f"{_SOURCES[source]} KEV"
            state = every.get(source, {})
            done = state.get("complete_at")
            why = (
                OFF
                if copy is None
                else NOT_READ if done is None else _unserved(session, state, copy, now)
            )
            if why:
                at = datetime.fromisoformat(done) if done and copy else now
                out += [
                    {
                        "key": k,
                        "value": v,
                        "label": label,
                        "fields": {"kev": why},
                        "at": at,
                    }
                    for k, v in hosts
                ]
                continue
            out += _host_entries(session, source, label, state, copy, hosts, now)
    return out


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
    none = f"read {_time(state['complete_at'])}, no KEV entries"
    common = {"release": copy["dateReleased"][:10], "copy": notes}
    out = []
    for key, value in hosts:
        # The key's value: defanged and trimmed, where the alert's spelling may not be.
        host, short = wazuh_vulns.fold(key.partition(":")[2])
        match = "host IN (:host, :short)" if host != short else "short_name = :short"
        rows = session.execute(
            text(
                "SELECT DISTINCT host, cve_id, vendor_state FROM kev_host_entries "
                f"WHERE source = :s AND cve_id = ANY(:cves) AND {match}"
            ),
            {"s": source, "cves": list(by_id), "host": host, "short": short},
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
                    "fields": {"kev": none, **common},
                }
            )
            continue
        # Two store hosts on one short name: each with its full name, never one picked.
        ambiguous = f"ambiguous: {', '.join(sorted(found))}" if len(found) > 1 else None
        for name in sorted(found):
            detected = {c for c, st in found[name] if st == wazuh_vulns.DETECTED}
            # Ransomware-Known first, then most recently added.
            ranked = sorted(
                detected, key=lambda c: (by_id[c]["dateAdded"], c), reverse=True
            )
            ranked.sort(key=lambda c: by_id[c]["knownRansomwareCampaignUse"] != "Known")
            other = sorted(
                {c for c, st in found[name] if st != wazuh_vulns.DETECTED} - detected
            )
            fields: dict[str, Any] = {
                "kev": (
                    _n(len(ranked), "KEV entry", "KEV entries") if ranked else none
                ),
                "read": read,
                "ambiguous": ambiguous,
                "host": name,
                "entries": [
                    (
                        f"{c} (ransomware: Known)"
                        if by_id[c]["knownRansomwareCampaignUse"] == "Known"
                        else c
                    )
                    for c in ranked[:CUT]
                ],
                "not_shown": (
                    f"{len(ranked) - CUT} more not shown" if len(ranked) > CUT else None
                ),
                # The vendor set these aside: labelled, never a match.
                "under_evaluation_in_wazuh": other,
                **common,
            }
            out.append(
                {
                    "key": key,
                    # Ambiguous: each result names its own host, so citations stay apart.
                    "value": name if ambiguous else value,
                    "label": label,
                    "at": done,
                    "fields": {
                        k: v for k, v in fields.items() if v not in (None, "", [])
                    },
                }
            )
    return out
