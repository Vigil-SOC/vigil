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
from typing import Any, Dict, List, Optional

from core import kev
from core.config import get_settings
from core.reporting import kev_hosts
from core.reporting.capped_recheck import (
    investigation_pricing,
    pricing_refusal,
    quota_allows,
)
from core.reporting.kev_hunts import (
    TRIGGER,
    due_context,
    due_cves,
    enabled_by,
    host_key,
    host_refusal,
    kev_rows,
    per_day,
    record_pass,
    saved,
)
from core.storage.connection import get_db_manager
from core.storage.intake_queue import insert_intake_trigger
from core.storage.models import (
    IntakeTrigger,
    SystemConfig,
)
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow
from core.workflows.enablement import is_enabled
from core.workflows.routing import SCHEDULED_WORKFLOW

logger = logging.getLogger(__name__)

# Hosts on one claim; memory keeps 12 subjects per claim (core/memory/distil.py).
MAX_HOSTS = 12
DAY = timedelta(days=1)


class _Stop(Exception):
    """The block that ended the pass."""


async def run_pass() -> Dict[str, Any]:
    """The scheduler task. Blocking reads and the insert run in a worker thread;
    the vulnerability record is read on this loop, where the MCP client lives."""
    return await asyncio.to_thread(offer_pass, asyncio.get_running_loop())


def _refused_hosts(pairs: List[Dict[str, str]]) -> Dict[str, str]:
    """``host: reason`` for each distinct host the subject rule refuses."""
    return {
        h: why
        for h in sorted({p["host"] for p in pairs})
        if (why := host_refusal(h)) is not None
    }


def offer_pass(loop: Optional[asyncio.AbstractEventLoop] = None) -> Dict[str, Any]:
    offered, block = 0, None
    try:
        offered = _offer(loop)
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


def _offer(loop: Optional[asyncio.AbstractEventLoop]) -> int:
    if off := kev_hosts.follow_off():
        raise _Stop(off)
    limit = per_day()
    if limit <= 0:
        raise _Stop("the KEV hunts per day setting is 0")
    if not is_enabled(SCHEDULED_WORKFLOW):
        raise _Stop("the threat hunt workflow is off")
    if not orchestrator_on():
        raise _Stop("the orchestrator's automatic runs are off")
    pairs = _ranked()
    if not pairs:
        raise _Stop(_why_no_pairs())
    if bad := _refused_hosts(pairs):
        logger.info(
            "KEV hunt pass: %d hosts left out of the hunt: %s",
            len(bad),
            "; ".join(f"{h!r}: {why}" for h, why in bad.items()),
        )
    pricing = pricing_refusal()
    if pricing:
        raise _Stop(f"the threat hunt model is not usable: {pricing}")
    if not quota_allows(_max_cost()):
        raise _Stop("the gateway spend limit remainder is under a run's dollar limit")

    now = utcnow()
    # A short read, closed before the coverage read and the queue's own commit:
    # an outer transaction left idle across them could be ended by the server's
    # idle-in-transaction timeout and fail on exit after the offer committed.
    with unit_of_work() as session:
        rows = kev_rows(session)
        if any(r.state == "queued" for r in rows):
            raise _Stop("a KEV hunt is already queued")
        launched = _launched_since(session, now - DAY)
        if launched >= limit:
            raise _Stop(f"{launched} KEV hunts launched in the last day, the limit")
        context = due_context(session, rows)
    due = due_cves(context, pairs, now)
    if due.cves:
        cve, hosts = due.cves[0]
        return _queue(
            cve,
            {h: hosts[h] for h in list(hosts)[:MAX_HOSTS]},
            _open_case(rows, due.invs, due.cases, cve),
            loop,
        )
    if due.covered == due.total:
        raise _Stop("a rule covers every CVE with a served host")
    raise _Stop("nothing is due: each served pair is covered by a hunt or held")


def orchestrator_on() -> bool:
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
    if off := kev_hosts.follow_off():
        return off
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


def _open_case(rows, invs, cases, cve) -> Optional[str]:
    """The newest KEV hunt Case on this CVE that is still open, so a re-check adds no Case."""
    for row in rows:
        if row.cve != cve or not row.investigation_id:
            continue
        case_id = invs.get(row.investigation_id, (None, None))[1]
        if case_id and cases.get(case_id) not in (None, "closed"):
            return case_id
    return None


def _queue(
    cve: str,
    hosts: Dict[str, List[str]],
    case_id: Optional[str],
    loop: Optional[asyncio.AbstractEventLoop] = None,
) -> int:
    # One line: the claim and its subjects are keyed by the same string, and an
    # ask that names a source or a date range reaches the board as the claim's own.
    claim = (
        f"{cve} was exploited on these hosts. Search each SIEM back through its "
        "retention and name, per source, the dates and hosts you covered."
    )
    # The claim's subjects and the document name the same hosts.
    hosts = {h: s for h, s in hosts.items() if host_key(h)}
    keys = [host_key(h) for h in hosts]
    entry = _entry(cve)
    payload: Dict[str, Any] = {
        "workflow_id": SCHEDULED_WORKFLOW,
        "trigger_type": TRIGGER,
        "finding_ids": [],
        "hypothesis": claim,
        "hypothesis_subjects": {claim: keys},
        "document": _document(cve, entry, hosts, loop),
        "cve": cve,
        # The catalogs listing it now, for the per-catalog record (#7364).
        "catalogs": [c["name"] for c in entry.get("catalogs", [])],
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


def _entry(cve: str) -> Dict[str, Any]:
    """The acting entry for ``cve`` in the merged copy; empty when it is gone."""
    with unit_of_work() as session:
        return next(
            (e for e in kev.effective(session)["vulnerabilities"] if e["cveID"] == cve),
            {},
        )


def _document(
    cve: str,
    entry: Dict[str, Any],
    hosts: Dict[str, List[str]],
    loop: Optional[asyncio.AbstractEventLoop] = None,
) -> str:
    """The KEV entry, the hosts and the CVE's vulnerability record, as material
    for the hunt: the brief fences it as data."""
    with unit_of_work() as session:
        site = kev.site_entry(session, cve)
    listed = kev.listed_by(entry) if entry.get("catalogs") else "no catalog now"
    lines = [f"Known-exploited entry {cve}, listed by {listed}"]
    if entry.get("knownRansomwareCampaignUse") == "Known":
        known = [c["name"] for c in entry["catalogs"] if c.get("ransomware") == "Known"]
        lines.append(f"Known ransomware campaign use: yes ({', '.join(known)})")
    if site and not site["removed"]:
        # The adder's own words: inside the document the brief fences as data.
        source = site["source"]
        lines += [
            f"Listed by {kev.SITE_NAME}: added {site['added_at'][:10]} by "
            f"{site['added_by']} ({site['added_by_kind']})",
            f"Reason given: {site['reason']}",
            f"Source: {source['kind']} {source.get('id') or source.get('text')}",
        ]
    lines += [
        "",
        "Hosts this vulnerability was detected on, with the source that saw it:",
    ]
    lines += [
        f"- {host} ({', '.join(kev_hosts.SOURCES[s] for s in sources)})"
        for host, sources in hosts.items()
    ]
    lines += ["", *_record_lines(cve, loop)]
    return "\n".join(lines)


# Past the read's own budget, so its per-source "not checked" lines come back first.
_RECORD_MARGIN_S = 3


def _read_record(cve: str, loop: Optional[asyncio.AbstractEventLoop]) -> Dict[str, Any]:
    """``entity_facts.read_vulnerability`` from this worker thread: on ``loop``
    when given (the MCP client's), else on a loop of its own. Never waits past
    the budget; raises TimeoutError there."""
    from core.integrations import entity_facts

    timeout = entity_facts.read_limits().budget_seconds + _RECORD_MARGIN_S
    if loop is None:
        return asyncio.run(
            asyncio.wait_for(entity_facts.read_vulnerability(cve), timeout)
        )
    future = asyncio.run_coroutine_threadsafe(
        entity_facts.read_vulnerability(cve), loop
    )
    try:
        return future.result(timeout)
    except TimeoutError:
        future.cancel()
        raise


def _record_lines(cve: str, loop: Optional[asyncio.AbstractEventLoop]) -> List[str]:
    """The CVE's vulnerability record as plain lines, one block per source. Vigil's
    words on a failure, never the exception's or the server's; never raises."""
    from core.integrations import entity_facts

    try:
        read = _read_record(cve, loop)
    except entity_facts.NotACve:
        return [f"Vulnerability record not read: {cve} is not a CVE ID"]
    except (TimeoutError, asyncio.TimeoutError):
        return ["Vulnerability record not read: the read took longer than its budget"]
    except Exception as e:  # noqa: BLE001 - the offer goes ahead without it
        logger.warning(
            "KEV hunt: %s vulnerability record not read: %s", cve, type(e).__name__
        )
        return [f"Vulnerability record not read: the read failed ({type(e).__name__})"]
    if not read.get("set_up"):
        return ["Vulnerability record: the lookup is not set up"]
    lines = [f"Vulnerability record of {cve}:"]
    for src in read.get("sources", []):
        lines.append(f"{src['label']}, read {src['read_at']}")
        if src.get("unverified"):
            lines.append(f"  {src['unverified']}")
        if "fields" in src:
            for name, value in src["fields"].items():
                shown = ", ".join(map(str, value)) if isinstance(value, list) else value
                # A multi-line value stays indented under its field.
                lines.append(f"  {name}: {shown}".replace("\n", "\n    "))
        else:
            lines.append(f"  {src.get('record', '')}")
    return lines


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
        pairs = {
            "covered": 0,
            "total": 0,
            "cves": [],
            "more": 0,
            "refused": len(_refused_hosts(ranked)),  # hosts the hunt leaves out
            "none": None,
        }
        if not ranked:
            pairs["none"] = _why_no_pairs()
        else:
            with unit_of_work() as session:
                context = due_context(session, kev_rows(session))
                copy = kev.effective(session)
            listed = (
                {e["cveID"]: kev.listed_by(e) for e in copy["vulnerabilities"]}
                if kev.named(copy)
                else {}
            )
            due = due_cves(context, ranked, now)
            pairs.update(
                covered=due.covered,
                total=due.total,
                more=max(len(due.cves) - PANEL_CVES, 0),
                cves=[
                    {
                        "place": place,
                        "cve": cve,
                        "listed_by": listed.get(cve),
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
