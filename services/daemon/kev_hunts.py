"""The KEV hunt offer pass (#6001).

An hourly scheduler task. Each pass reads the ranked (source, host, CVE) pairs
(``kev_hosts.ranked_pairs``), and when one CVE has due hosts it offers a single
hunt on the orchestrator's intake: a ``kind="schedule"`` row, priority ``low``,
``trigger_type="kev"``, one claim "<CVE> was exploited on these hosts" on at most
12 of them. It does not launch anything; the drain tick does, under the one shared
scheduled slot. Nothing here ranks, matches a CVE, or stores a host outside the
queued row and the hunt's own Case.

A pass that offers nothing records the one block that stopped it (``kev.hunts.pass``).
Blocks are named here, not refused when the setting is saved.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from sqlalchemy import select

from core import kev
from core.config import get_settings
from core.detections.inventory.catalog import cve_covered
from core.memory.entity_keys import entity_key
from core.memory.hunt_coverage import RETRY, due_at
from core.reporting import kev_hosts
from core.reporting.capped_recheck import (
    investigation_pricing,
    pricing_refusal,
    quota_allows,
)
from core.reporting.checks import KEV
from core.reporting.enablement import disabled_module_ids
from core.reporting.kev_hunts import (
    TRIGGER,
    enabled_by,
    per_day,
    record_pass,
    saved,
)
from core.storage.connection import get_db_manager
from core.storage.intake_queue import insert_intake_trigger
from core.storage.models import (
    IN_FLIGHT_INVESTIGATION_STATUSES,
    PARKED_INVESTIGATION_STATUSES,
    Case,
    IntakeTrigger,
    Investigation,
    SystemConfig,
)
from core.storage.models.episodic import EpisodicCoverageEntry
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow
from core.workflows.enablement import is_enabled
from core.workflows.routing import SCHEDULED_WORKFLOW

logger = logging.getLogger(__name__)

# Hosts on one claim; memory keeps 12 subjects per claim (core/memory/distil.py).
MAX_HOSTS = 12
DAY = timedelta(days=1)
# A run waiting on a person (paused) is not in flight but is not finished either.
_LIVE = (*IN_FLIGHT_INVESTIGATION_STATUSES, "paused")
# Ended without a conclusion: not offered again.
_ENDED = ("failed", "cancelled")
_CVE_FIELDS = ("vulnerabilityName", "vendorProject", "product", "shortDescription")


class _Row(NamedTuple):
    """A queued or launched KEV row, newest first."""

    state: str
    cve: str
    keys: List[str]
    investigation_id: Optional[str]
    decided_at: Optional[datetime]


class _Stop(Exception):
    """The block that ended the pass."""


async def run_pass() -> Dict[str, Any]:
    """The scheduler task. Blocking reads and the insert run in a worker thread."""
    return await asyncio.to_thread(offer_pass)


def offer_pass() -> Dict[str, Any]:
    offered, block = 0, None
    try:
        offered = _offer()
    except _Stop as stop:
        block = str(stop)
    except Exception as e:  # noqa: BLE001 — a failed pass is named, not retried hot
        logger.warning("KEV hunt offer pass failed: %s", e)
        block = f"the pass failed: {type(e).__name__}"
    at = datetime.now(timezone.utc).isoformat()
    try:
        record_pass(at, offered, block)
    except Exception as e:  # noqa: BLE001
        logger.warning("could not record the KEV hunt pass: %s", e)
    if block:
        logger.info("KEV hunt pass offered nothing: %s", block)
    return {"offered": offered, "block": block}


def _offer() -> int:
    limit = per_day()
    if limit <= 0:
        raise _Stop("the KEV hunts per day setting is 0")
    if not is_enabled(SCHEDULED_WORKFLOW):
        raise _Stop("the threat hunt workflow is off")
    if not _orchestrator_on():
        raise _Stop("the orchestrator's automatic runs are off")
    pairs = _ranked()
    if not pairs:
        raise _Stop(_why_no_pairs())
    pricing = pricing_refusal()
    if pricing:
        raise _Stop(f"the threat hunt model is not usable: {pricing}")
    if not quota_allows(_max_cost()):
        raise _Stop("the gateway spend limit remainder is under a run's dollar limit")

    now = utcnow()
    with unit_of_work() as session:
        rows = _rows(session)
        if any(r.state == "queued" for r in rows):
            raise _Stop("a KEV hunt is already queued")
        launched = _launched_since(session, now - DAY)
        if launched >= limit:
            raise _Stop(f"{launched} KEV hunts launched in the last day, the limit")
        due = due_cves(session, pairs, rows, now)
        if due.cves:
            cve, hosts = due.cves[0]
            return _queue(
                cve,
                {h: hosts[h] for h in list(hosts)[:MAX_HOSTS]},
                _open_case(rows, due.invs, due.cases, cve),
            )
        if due.covered == due.total:
            raise _Stop("a rule covers every CVE with a served host")
        raise _Stop("nothing is due: each served pair is covered by a hunt or held")


class Due(NamedTuple):
    """The CVEs a pass could offer, in offer order, each with its due hosts (and
    the sources that saw them). ``covered`` of ``total`` CVEs have a rule."""

    cves: List[Tuple[str, Dict[str, List[str]]]]
    covered: int
    total: int
    invs: Dict[str, tuple]
    cases: Dict[str, str]


def _context(session, rows: List[_Row]):
    """What ``hold`` reads: the launched hunts and their Cases, the hunts' coverage
    entries, and the newest KEV row naming each (CVE, host key)."""
    invs, cases = _hunts(session, rows)
    newest: Dict[Tuple[str, str], _Row] = {}
    for row in rows:  # newest first: the first row naming a pair speaks for it
        for key in row.keys:
            newest.setdefault((row.cve, key), row)
    return invs, cases, _coverage(session, rows), newest


def due_cves(session, pairs: List[Dict[str, str]], rows: List[_Row], now) -> Due:
    """Read-only: the one place due-ness is decided, for the pass and the console panel."""
    invs, cases, coverage, newest = _context(session, rows)
    by_cve: Dict[str, List[dict]] = {}
    for pair in pairs:
        by_cve.setdefault(pair["cve"], []).append(pair)

    out: List[Tuple[str, Dict[str, List[str]]]] = []
    covered = 0
    for cve, group in by_cve.items():
        if cve_covered(cve):
            covered += 1
            continue
        due: Dict[str, List[str]] = {}
        for pair in group:
            key = entity_key("host", pair["host"])
            if key and not hold(cve, key, newest, invs, cases, coverage, now):
                due.setdefault(pair["host"], []).append(pair["source"])
        if due:
            out.append((cve, due))
    return Due(out, covered, len(by_cve), invs, cases)


def hunt_states(
    session, pairs: List[Tuple[str, str]], now, named=cve_covered
) -> Dict[Tuple[str, str], Optional[str]]:
    """Read-only, for the Day 1 Report's list: each (CVE, host)'s hold in the pass's
    own words (``hold``); None is due, a pair the pass would offer. A CVE a rule
    names (``named``) is not hunted at all."""
    invs, cases, coverage, newest = _context(session, _rows(session))
    out: Dict[Tuple[str, str], Optional[str]] = {}
    for cve, host in pairs:
        key = entity_key("host", host)
        out[cve, host] = (
            "not hunted: an active rule names this CVE"
            if named(cve)
            else (
                "not hunted: no usable host name"
                if not key
                else hold(cve, key, newest, invs, cases, coverage, now)
            )
        )
    return out


def _orchestrator_on() -> bool:
    """The row the orchestrator syncs its switch from; no row is the startup config."""
    with unit_of_work() as session:
        row = session.get(SystemConfig, "orchestrator.settings")
        if row is not None and isinstance(row.value, dict):
            return bool(row.value.get("enabled", False))
    return get_settings().orchestrator_enabled


def _limit(name: str, cast, default):
    """One per-investigation limit as saved in ``orchestrator.settings``, else startup config."""
    with unit_of_work() as session:
        row = session.get(SystemConfig, "orchestrator.settings")
        saved = row.value.get(name) if row and isinstance(row.value, dict) else None
    return cast(saved) if saved is not None else default


def _max_cost() -> float:
    """The dollar limit a launched run carries (``Orchestrator._max_cost``)."""
    return _limit(
        "max_cost_per_investigation", float, get_settings().orchestrator_max_cost
    )


def _ranked() -> List[Dict[str, str]]:
    with unit_of_work() as session:
        return kev_hosts.ranked_pairs(session)


def _why_no_pairs() -> str:
    """Why ``ranked_pairs`` is empty: module off, no served source, or nothing detected."""
    if KEV.id in disabled_module_ids():
        return "the KEV module is off"
    with unit_of_work() as session:
        copy = kev.effective(session)
        now = datetime.fromisoformat(kev_hosts._now(session))
        every = kev_hosts.states(session)
        for source, state in every.items():
            if (
                source in kev_hosts.SOURCES
                and kev_hosts._set_up(source)
                and not kev_hosts._unserved(session, source, state, copy, now)
            ):
                return "no served source has a host with a KEV entry"
    return "KEV results are not current"


def _rows(session) -> List[_Row]:
    found = (
        session.query(
            IntakeTrigger.state,
            IntakeTrigger.payload,
            IntakeTrigger.investigation_id,
            IntakeTrigger.decided_at,
        )
        .filter(
            IntakeTrigger.kind == "schedule",
            IntakeTrigger.payload["trigger_type"].astext == TRIGGER,
            IntakeTrigger.state.in_(("queued", "launched")),
        )
        .order_by(IntakeTrigger.id.desc())
        .all()
    )
    rows = []
    for state, payload, inv_id, decided_at in found:
        payload = payload or {}
        subjects = payload.get("hypothesis_subjects")
        keys = [
            k
            for v in (subjects.values() if isinstance(subjects, dict) else [])
            if isinstance(v, list)
            for k in v
            if isinstance(k, str)
        ]
        rows.append(
            _Row(state, str(payload.get("cve") or ""), keys, inv_id, decided_at)
        )
    return rows


def _launched_since(session, since: datetime) -> int:
    return (
        session.query(IntakeTrigger)
        .filter(
            IntakeTrigger.kind == "schedule",
            IntakeTrigger.payload["trigger_type"].astext == TRIGGER,
            IntakeTrigger.state == "launched",
            IntakeTrigger.decided_at >= since,
        )
        .count()
    )


def _hunts(session, rows: List[_Row]) -> Tuple[Dict[str, tuple], Dict[str, str]]:
    """Launched hunts' (status, case_id) by investigation id, and their Cases' status."""
    ids = [r.investigation_id for r in rows if r.investigation_id]
    invs = {
        i: (status, case_id)
        for i, status, case_id in session.query(
            Investigation.investigation_id, Investigation.status, Investigation.case_id
        ).filter(Investigation.investigation_id.in_(ids))
    }
    case_ids = {c for _, c in invs.values() if c}
    cases = dict(
        session.query(Case.case_id, Case.status).filter(Case.case_id.in_(case_ids))
    )
    return invs, cases


def _coverage(
    session, rows: List[_Row]
) -> Dict[Tuple[str, str], List[EpisodicCoverageEntry]]:
    """KEV hunts' coverage entries per (CVE, host key), newest first. Read as Vigil:
    straight off the table, so no restricted Case hides a hunt's entry from it."""
    cve_of = {r.investigation_id: r.cve for r in rows if r.investigation_id}
    out: Dict[Tuple[str, str], List[EpisodicCoverageEntry]] = {}
    if not cve_of:
        return out
    e = EpisodicCoverageEntry
    for entry in session.scalars(
        select(e)
        .where(e.investigation_kind == "hunt", e.investigation_id.in_(list(cve_of)))
        .order_by(e.concluded_at.desc(), e.id.desc())
    ):
        out.setdefault((cve_of[entry.investigation_id], entry.key), []).append(entry)
    return out


def hold(cve, key, newest, invs, cases, coverage, now) -> Optional[str]:
    """Why a pair is not due, or None when it is: its newest KEV hunt is queued or
    running, waits on a person, ended without concluding, is inside ``RETRY`` of its
    launch, or its coverage entries (``due_at``) still stand. No KEV hunt names it:
    due."""
    row = newest.get((cve, key))
    if row is None:
        return None
    if row.state == "queued":
        return "hunt queued"
    status, case_id = invs.get(row.investigation_id, (None, None))
    if status in PARKED_INVESTIGATION_STATUSES:
        return f"hunt {status.replace('_', ' ')}: waiting for a person"
    if status in _LIVE:
        return "hunt running"
    if status in _ENDED:
        return f"hunt {status} without a conclusion"
    if row.decided_at is not None and row.decided_at >= now - RETRY:
        return f"hunted in the last {RETRY.days} days"
    entries = coverage.get((cve, key), [])
    if not entries:
        return None
    # Proven or handed off waits on a person while the hunt's Case is open.
    if entries[0].outcome in ("proven", "handed_off") and cases.get(case_id) not in (
        None,
        "closed",
    ):
        return f"hunt {entries[0].outcome.replace('_', ' ')}: waiting for a person on its Case"
    again = due_at(key, entries)
    return None if again is None else f"hunted: covered until {again:%Y-%m-%d}"


def _open_case(rows, invs, cases, cve) -> Optional[str]:
    """The newest KEV hunt Case on this CVE that is still open, so a re-check adds no Case."""
    for row in rows:
        if row.cve != cve or not row.investigation_id:
            continue
        case_id = invs.get(row.investigation_id, (None, None))[1]
        if case_id and cases.get(case_id) not in (None, "closed"):
            return case_id
    return None


def _queue(cve: str, hosts: Dict[str, List[str]], case_id: Optional[str]) -> int:
    # One line: the claim and its subjects are keyed by the same string, and an
    # ask that names a source or a date range reaches the board as the claim's own.
    claim = (
        f"{cve} was exploited on these hosts. Search each SIEM back through its "
        "retention and name, per source, the dates and hosts you covered."
    )
    keys = [entity_key("host", h) for h in hosts]
    payload: Dict[str, Any] = {
        "workflow_id": SCHEDULED_WORKFLOW,
        "trigger_type": TRIGGER,
        "finding_ids": [],
        "hypothesis": claim,
        "hypothesis_subjects": {claim: keys},
        "document": _document(cve, hosts),
        "cve": cve,
        "enabled_by": enabled_by(),
    }
    if case_id:
        payload["case_id"] = case_id
    with get_db_manager().session_scope() as session:
        insert_intake_trigger(
            session=session, kind="schedule", priority="low", payload=payload
        )
    logger.info("KEV hunt offered to intake: %s on %d hosts", cve, len(hosts))
    return 1


def _document(cve: str, hosts: Dict[str, List[str]]) -> str:
    """The KEV entry and the hosts, as material for the hunt: the brief fences it as data."""
    with unit_of_work() as session:
        entry = next(
            (e for e in kev.effective(session)["vulnerabilities"] if e["cveID"] == cve),
            {},
        )
    lines = [f"CISA KEV entry {cve}, added {entry.get('dateAdded', 'unknown')}"]
    lines += [f"{f}: {entry[f]}" for f in _CVE_FIELDS if entry.get(f)]
    if entry.get("knownRansomwareCampaignUse") == "Known":
        lines.append("Known ransomware campaign use: yes")
    lines += [
        "",
        "Hosts this vulnerability was detected on, with the source that saw it:",
    ]
    lines += [
        f"- {host} ({', '.join(kev_hosts.SOURCES[s] for s in sources)})"
        for host, sources in hosts.items()
    ]
    return "\n".join(lines)


# Due CVEs the panel lists; the rest are counted.
PANEL_CVES = 25


def panel(with_pairs: bool) -> Dict[str, Any]:
    """The console panel's facts. CVE and host names only when ``with_pairs``."""
    from decimal import Decimal, localcontext

    count = per_day()
    cfg = get_settings()
    cost = _max_cost()
    pricing = investigation_pricing()
    now = utcnow()
    row = saved()
    pairs: Optional[Dict[str, Any]] = None
    with unit_of_work() as session:
        launched = _launched_since(session, now - DAY)
    if with_pairs:
        ranked = _ranked()
        pairs = {"covered": 0, "total": 0, "cves": [], "more": 0, "none": None}
        if not ranked:
            pairs["none"] = _why_no_pairs()
        else:
            with unit_of_work() as session:
                due = due_cves(session, ranked, _rows(session), now)
            pairs.update(
                covered=due.covered,
                total=due.total,
                more=max(len(due.cves) - PANEL_CVES, 0),
                cves=[
                    {
                        "place": place,
                        "cve": cve,
                        "host_count": len(hosts),
                        "hosts": [
                            {
                                "host": h,
                                "sources": [kev_hosts.SOURCES[s] for s in sources],
                            }
                            for h, sources in list(hosts.items())[:MAX_HOSTS]
                        ],
                    }
                    for place, (cve, hosts) in enumerate(due.cves[:PANEL_CVES], 1)
                ],
            )
    with localcontext() as ctx:
        ctx.prec = len(str(count)) + 12  # exact for any whole number
        worst = format(
            (Decimal(count) * Decimal(str(cost))).quantize(Decimal("0.01")), "f"
        )
    return {
        # Text beside the number: a browser reads a JSON number above 2^53 inexactly.
        "per_day": count,
        "per_day_text": str(count),
        "set_by": row["by"],
        "set_at": row["at"],
        "limits": {
            "iterations": _limit(
                "max_iterations_per_agent", int, cfg.orchestrator_max_iterations
            ),
            "dollars": cost,
            "seconds": _limit(
                "max_runtime_per_investigation", int, cfg.orchestrator_max_runtime
            ),
        },
        # "exact", "zero" or "unknown"; None when no investigation model is assigned.
        "pricing": pricing,
        "worst_case_dollars": worst,
        "launched_last_day": launched,
        "last_pass": row["last_pass"],
        "pairs": pairs,
    }
