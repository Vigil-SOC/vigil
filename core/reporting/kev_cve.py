"""One CVE's known-exploited state (#7368): "are we exposed to this CVE".

The one read ``GET /api/kev/cves/{cve}`` and the ``get_kev_cve_state`` MCP tool
share: the catalogs listing it (``This site``'s add with who and why), per set-up
host source the hosts carrying it and that source's last complete read, whether a
working rule names it, and its hunt state. Host names only with ``names`` (the
caller holds ``findings.read``); without it, counts. A source not read, or not
read against the copy in effect, says "not checked: <reason>", never no hosts.
Nothing is stored and nothing is started.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

from core import kev
from core.integrations.kev_rows import DETECTED
from core.reporting import kev_hosts
from core.reporting.checks import KEV
from core.reporting.enablement import disabled_module_ids

logger = logging.getLogger(__name__)

UNLISTED = (
    "not checked: no catalog lists this CVE, so no host source is read for it; "
    "add it to This site's list to start a read"
)


def _catalogs(copy: dict, cve: str) -> tuple[list[dict], bool]:
    """The catalogs listing ``cve`` with each one's status and date; and whether it acts."""
    for e in copy["vulnerabilities"]:
        if e["cveID"] == cve:
            return [{**c, "status": "confirmed"} for c in e["catalogs"]], True
    for e in copy.get("held", []):
        if e["cveID"] == cve:
            return [
                {"name": c["name"], "date": c["date"], "status": c["reason"]}
                for c in e["catalogs"]
            ], False
    return [], False


def _sources(session: Session, cve: str, copy: dict, read: bool, names: bool) -> list:
    """Per set-up source: its hosts carrying ``cve`` and its read time, or why not checked."""
    off = KEV.id in disabled_module_ids()
    now = datetime.fromisoformat(kev_hosts._now(session))
    every = kev_hosts.states(session)
    out = []
    for source, label in kev_hosts.SOURCES.items():
        if not kev_hosts._set_up(source):
            continue
        body: dict[str, Any] = {"source": source, "label": label}
        if unverified := kev_hosts._UNVERIFIED.get(source):
            body["unverified"] = unverified
        state = every.get(source) or {}
        why = (
            f"not checked: {kev_hosts.OFF}"
            if off
            else (
                UNLISTED
                if not read
                else kev_hosts._unserved(session, source, state, copy, now)
            )
        )
        if why:
            out.append({**body, "not_checked": why})
            continue
        rows = session.execute(
            text(
                "SELECT DISTINCT host, vendor_state FROM kev_host_entries "
                "WHERE source = :s AND cve_id = :c ORDER BY host"
            ),
            {"s": source, "c": cve},
        ).all()
        detected = sorted({h for h, st in rows if st == DETECTED})
        # The vendor set these aside: each with its label, never a match.
        aside = sorted({(h, st) for h, st in rows if st != DETECTED})
        body.update(
            read_at=kev_hosts._z(state["complete_at"]),
            hosts=len(detected),
            set_aside=len(aside),
        )
        if names:
            body["host_names"] = detected
            body["set_aside_hosts"] = [{"host": h, "state": st} for h, st in aside]
        out.append(body)
    return out


def _rule(cve: str) -> dict:
    from core.detections.inventory.catalog import covered_cves

    try:
        named = cve in covered_cves({cve})
    except Exception as exc:  # noqa: BLE001 - the rest of the state still shows
        logger.error("KEV CVE rule read failed: %s", type(exc).__name__)
        return {"named": None, "not_checked": "not checked: rules could not be read"}
    return {"named": named}


def _hunt(
    session: Session,
    cve: str,
    hosts: list[str],
    names: bool,
    reader: Optional[str],
    daemon: Optional[str],
) -> dict:
    """Per host carrying it, the offer pass's own words for its hold, as the Day 1
    list words it (``Follow.attach``); counts by the hold's reason."""
    from core.config import get_settings
    from core.integrations.readiness import DESKTOP_LINE
    from core.reporting.kev_hunts import daemon_wait, hunt_states
    from core.time import utcnow

    if off := kev_hosts.follow_off():
        return {"not_checked": f"not hunted: {off}"}
    if get_settings().vigil_desktop_app:
        return {"not_checked": DESKTOP_LINE}
    if not hosts:
        return {"not_checked": "not hunted: no served host carries it"}
    holds, results = hunt_states(
        session, [(cve, h) for h in hosts], utcnow(), reader=reader if names else None
    )
    wait = daemon_wait(daemon)
    due = f"waiting: {wait}" if wait else "due: the next offer pass offers it"
    counts: dict[str, int] = {}
    per_host = []
    for (_, host), held in holds.items():
        reason = held.reason if held is not None else due
        counts[reason] = counts.get(reason, 0) + 1
        if names:
            per_host.append(
                {
                    "host": host,
                    "state": str(held) if held is not None else due,
                    "result": results.get((cve, host)),
                }
            )
    return {"by_reason": counts, **({"hosts": per_host} if names else {})}


def state(
    session: Session,
    cve: str,
    names: bool,
    reader: Optional[str] = None,
    daemon: Optional[str] = None,
) -> dict:
    """One CVE's state. ``names``: host names (``findings.read``); ``reader``, a
    user id, links each concluded hunt's Case that reader may read; ``daemon``, the
    background service's state when read (None makes no claim about it)."""
    found = kev._cve(cve)
    if found is None:
        raise kev.Refused(f"{str(cve)[:40]!r} is not a CVE ID (CVE-YYYY-NNNN)")
    copy = kev.effective(session)
    catalogs, acting = _catalogs(copy, found)
    sources = _sources(session, found, copy, bool(catalogs), names)
    # Detected hosts on served sources, one per name whichever source saw it.
    detected = {
        h
        for (h,) in session.execute(
            text(
                "SELECT DISTINCT host FROM kev_host_entries "
                "WHERE source = ANY(:s) AND cve_id = :c AND vendor_state = :d"
            ),
            {
                "s": [s["source"] for s in sources if "read_at" in s],
                "c": found,
                "d": DETECTED,
            },
        )
    }
    return {
        "cve": found,
        # Acts: counted, ranked, hunted and drafted for. Held: listed with another reason.
        "listed": "acting" if acting else ("held" if catalogs else "not listed"),
        "catalogs": catalogs,
        "this_site": kev.site_entry(session, found),
        "sources": sources,
        "no_source": None if sources else kev_hosts.NO_SOURCE,
        "rule": _rule(found),
        "hunt": (
            _hunt(session, found, sorted(detected), names, reader, daemon)
            if acting
            else {"not_checked": "not hunted: no catalog lists it as confirmed"}
        ),
        "host_names": names,
        **({} if names else {"needs": "findings.read for host names"}),
    }
