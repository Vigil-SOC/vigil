"""The site module (#5213): the declared site against what Wazuh, CrowdStrike
and Defender list.

Seven checks: crown jewels and their declared dependencies heard from, crown
jewels in their zone, owners that resolve to a team, how many listed hosts no
zone covers, declared roles against what systems of record state, and (#6355)
crown jewels with no confirmed decoy and declared decoys not confirmed, both
counts only from ``core.decoys.coverage``. Each declared
item is stored with its state (matched, declared but not observed, not
evaluated), its file and line, and the source and time behind it. No agent
name, address or id is stored, logged or put in a reason: hosts are turned
into Entity Keys, matched through ``core.site.match``, and dropped. Each
switched-on source is read on its own; the checks are not checked only when
none could be read.

Systems of record (#5426): every binding in force whose fact read carries a
``list`` part is paged by ``read_listings`` on the caller's event loop, turned
into Entity Keys there, and counted in the undeclared check: records in no
zone, records sharing no key with a host a sensor listed, and records with
nothing to match on. A listed record is never a sighting for crown jewels.
A listing with a ``role`` path (#5840) also gives each record's stated role,
compared with the declared roles in ``_evaluate`` and dropped with the keys.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import text

from core import site
from core.integrations._base.config import missing, resolve
from core.integrations.crowdstrike.client import CrowdStrikeService
from core.integrations.crowdstrike.descriptor import CROWDSTRIKE
from core.integrations.microsoft_defender.ingestion import MicrosoftDefenderIngestion
from core.memory.entity_keys import normalise_key
from core.reporting.estate import (
    _BUDGET_S,
    ONBOARDED,
    _def_pages,
    _full_access,
    _on,
    _past,
    _stamp,
    _Stop,
    _stop_for,
    _stored,
    _timeout,
    _wazuh_call,
    _wazuh_service,
)
from core.site_traffic import (
    ADMIN_PORTS,
    CLOSED_FOR,
    KEEP_DAYS,
    SERVICES,
    Placer,
)
from core.time import utcnow

logger = logging.getLogger(__name__)

SEEN = "site.crown_jewel_seen"
PLACE = "site.crown_jewel_place"
OWNER = "site.owner"
UNDECLARED = "site.undeclared"
ROLE = "site.role"
DECOY_COVERAGE = "site.decoy_coverage"
DECOY_CONFIRMED = "site.decoy_confirmed"
ADMIN_ACCESS = "site.admin_access"
CHECK_IDS = (
    SEEN,
    PLACE,
    OWNER,
    UNDECLARED,
    ROLE,
    DECOY_COVERAGE,
    DECOY_CONFIRMED,
    ADMIN_ACCESS,
)

PASS = "pass"
FAIL = "fail"
NOT_CHECKED = "not_checked"

MATCHED = "matched"
NOT_OBSERVED = "declared_not_observed"
NOT_EVALUATED = "not_evaluated"

# Past this many hosts in one source its read stops and is not checked.
MAX_AGENTS = 10_000
_HEARD_WITHIN = timedelta(days=7)
# Selector kinds the sources' host lists can match: names and addresses.
_READ_KINDS = frozenset({"host", "ip", "cidr"})
_NAMED = 10  # items a reason names before "and N more"
WINDOW_DAYS = 7  # site traffic read by a run a person starts

_CSF = (
    "https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final"
)
_SP53 = "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"
_CHECKED = "2026-11-26"
_DECOYS_CHECKED = "2026-12-16"
_TRAFFIC_CHECKED = "2026-12-18"
_CSF_NAME = "NIST CSF 2.0"
_SP53_NAME = "NIST SP 800-53 Rev. 5"


def _cite(*refs: tuple[str, str, str]) -> dict[str, str]:
    """The existing citation shape. Shown beside the check, never scored."""
    return {
        "source_id": "; ".join(r[0] for r in refs),
        "clause": "; ".join(r[1] for r in refs),
        "link": "; ".join(r[2] for r in refs),
        "date_checked": _CHECKED,
    }


CITATIONS = {
    SEEN: _cite(
        (_CSF_NAME, "ID.AM-01", _CSF),
        (_CSF_NAME, "ID.AM-05", _CSF),
        (_SP53_NAME, "CM-8", _SP53),
    ),
    PLACE: _cite((_CSF_NAME, "ID.AM-05", _CSF), (_SP53_NAME, "CM-8", _SP53)),
    OWNER: _cite((_SP53_NAME, "CM-8(4)", _SP53)),
    UNDECLARED: _cite((_CSF_NAME, "ID.AM-01", _CSF), (_SP53_NAME, "CM-8(3)", _SP53)),
    ROLE: _cite((_CSF_NAME, "ID.AM-05", _CSF), (_SP53_NAME, "CM-8", _SP53)),
    # SC-26 (Decoys) is the control a decoy implements.
    DECOY_COVERAGE: {
        **_cite((_CSF_NAME, "DE.CM-01", _CSF), (_SP53_NAME, "SC-26", _SP53)),
        "date_checked": _DECOYS_CHECKED,
    },
    DECOY_CONFIRMED: {
        **_cite((_SP53_NAME, "SC-26", _SP53)),
        "date_checked": _DECOYS_CHECKED,
    },
    # AC-17 (Remote Access) is what an undeclared admin-type path to a crown jewel breaks.
    ADMIN_ACCESS: {
        **_cite(
            (_SP53_NAME, "AC-17", _SP53),
            (_CSF_NAME, "PR.AA-05", _CSF),
            (_CSF_NAME, "DE.CM-01", _CSF),
        ),
        "date_checked": _TRAFFIC_CHECKED,
    },
}

# (source id, name, the noun its estate checks use for a host), in read order.
_SOURCES = (
    ("wazuh", "Wazuh", "agents"),
    ("crowdstrike", "CrowdStrike", "endpoints"),
    ("microsoft-defender", "Defender", "endpoints"),
)
_NOUN = {name: noun for _sid, name, noun in _SOURCES}
_NOT_DECLARED = "not checked: no site is declared"
_UNKNOWN_SOURCES = "not checked: could not read which sources are set up"
_NONE_ON = "not checked: none of Wazuh, CrowdStrike or Defender is switched on"


def _noun(name: str) -> str:
    """A sensor's word for a host; a system of record lists records."""
    return _NOUN.get(name, "records")


def _capped(name: str) -> str:
    return (
        f"not checked: {name} lists more than {MAX_AGENTS} {_noun(name)}, "
        "more than this read will page"
    )


def _check(
    check_id: str, outcome: str, reason: str, extra: dict[str, Any]
) -> dict[str, Any]:
    return {
        **_stored(check_id, outcome, reason, extra),
        "citation": CITATIONS[check_id],
    }


def produce(
    sources: Optional[list],
    health_failed: bool,
    listings: Optional[list] = None,
    window_days: int = WINDOW_DAYS,
) -> tuple[list, dict]:
    """The module's checks and its evidence body. ``listings`` is
    :func:`read_listings`' answer, read on the event loop; ``window_days`` the
    days of kept site traffic the links section reads."""
    stamp = _stamp(utcnow())
    row = site.applied_site(fresh=True)
    if not site.declared(row):
        return (
            [_check(c, NOT_CHECKED, _NOT_DECLARED, {}) for c in CHECK_IDS],
            {"not_checked": _NOT_DECLARED, "checked_at": stamp},
        )
    read_sources: list[dict[str, Any]] = []
    hosts: list[dict] = []
    if health_failed or sources is None:
        why: Optional[str] = _UNKNOWN_SOURCES
    else:
        # Each source is read on its own; one failing does not stop the others.
        for source_id, name, _noun in _SOURCES:
            if not _on(sources, source_id):
                continue
            listed, reason = _READS[name]()
            entry: dict[str, Any] = {"source": name, "checked_at": stamp}
            if listed is None:
                logger.error("day1 site read %s: %s", name, reason)
                entry.update(state=NOT_CHECKED, reason=reason)
            else:
                entry.update(state="read", listed=len(listed))
                hosts.extend({**h, "source": name} for h in listed)
            read_sources.append(entry)
        why = _no_source(read_sources)
    if why == _UNKNOWN_SOURCES or why == _NONE_ON:
        logger.error("day1 site read: %s", why)
    checks, evidence = _evaluate(row, hosts, why, stamp, read_sources, listings or [])
    try:
        check, evidence["traffic"] = traffic_section(row, window_days, utcnow())
    except Exception as exc:  # noqa: BLE001 - the rest of the module stands
        logger.error("day1 site traffic: %s", type(exc).__name__)
        reason = "not checked: could not read the kept site traffic"
        check = _check(ADMIN_ACCESS, NOT_CHECKED, reason, {"checked_at": stamp})
        evidence["traffic"] = {"not_checked": reason}
    return [*checks, check], evidence


def _no_source(read_sources: list[dict]) -> Optional[str]:
    """The checks' not-checked reason when no switched-on source was read."""
    if not read_sources:
        return _NONE_ON
    if any(s["state"] == "read" for s in read_sources):
        return None
    if len(read_sources) == 1:
        return read_sources[0]["reason"]
    reasons = "; ".join(
        f"{s['source']}: {s['reason'].removeprefix('not checked: ')}"
        for s in read_sources
    )
    return f"not checked: no switched-on source could be read. {reasons}"


# --- The reads ---------------------------------------------------------------
# Each returns hosts as ``{keys, heard}``, or ``None`` and the not-checked
# reason. Names and addresses become Entity Keys at once and are not kept.


def _guarded(name: str, read) -> tuple[Optional[list[dict]], Optional[str]]:
    try:
        return read(), None
    except _Stop as stop:
        return None, stop.reason
    except Exception:  # noqa: BLE001 - the report still completes
        return None, f"not checked: {name} could not be read"


def _read_wazuh() -> tuple[Optional[list[dict]], Optional[str]]:
    return _guarded("Wazuh", lambda: asyncio.run(_wazuh_agents()))


async def _wazuh_agents() -> list[dict]:
    service = _wazuh_service()
    deadline = time.monotonic() + _BUDGET_S
    try:
        await _full_access(service, deadline)
        left = max(deadline - time.monotonic(), 0.1)
        try:
            raw, capped = await _wazuh_call(
                asyncio.wait_for(service.read_agents(MAX_AGENTS, "id!=000"), left),
                deadline,
                access=False,
            )
        except asyncio.TimeoutError:
            raise _timeout("Wazuh") from None
    finally:
        await service.close()
    if capped:
        raise _Stop(_capped("Wazuh"))
    # The manager is not a host; the query already leaves it out.
    return [_agent(a) for a in raw if str(a.get("id")) != "000"]


def _agent(raw: dict) -> dict:
    heard = None if raw.get("status") == "never_connected" else raw.get("lastKeepAlive")
    return _host([raw.get("name")], raw.get("ip"), heard)


def _read_crowdstrike() -> tuple[Optional[list[dict]], Optional[str]]:
    return _guarded("CrowdStrike", _falcon_hosts)


def _falcon_hosts() -> list[dict]:
    config = resolve(CROWDSTRIKE)
    if missing(config, "client_id", "client_secret"):
        raise _Stop("not checked: CrowdStrike could not be read")
    service = CrowdStrikeService(
        client_id=config["client_id"],
        client_secret=config["client_secret"],
        base_url=config.get("base_url") or "https://api.crowdstrike.com",
        timeout=_BUDGET_S,
    )
    deadline = time.monotonic() + _BUDGET_S
    hosts: list[dict] = []
    offset: Optional[str] = None
    try:
        while True:
            _past(deadline, "CrowdStrike")
            service.timeout = max(deadline - time.monotonic(), 0.1)
            page = service.device_hosts(offset)
            if page["kind"] != "ok":
                if time.monotonic() >= deadline:
                    raise _timeout("CrowdStrike")
                raise _stop_for("CrowdStrike", page["kind"], page["status"])
            if page["total"] > MAX_AGENTS:
                raise _Stop(_capped("CrowdStrike"))
            hosts.extend(
                _host([h["hostname"]], h["local_ip"], h["last_seen"])
                for h in page["hosts"]
            )
            offset = page["next"]
            if not offset or not page["hosts"] or len(hosts) >= page["total"]:
                return hosts
    finally:
        service.session.close()


def _read_defender() -> tuple[Optional[list[dict]], Optional[str]]:
    return _guarded("Defender", _defender_hosts)


def _defender_hosts() -> list[dict]:
    ingestion = MicrosoftDefenderIngestion()
    hosts: list[dict] = []

    def page(odata_filter: str, skip: int, timeout: float) -> tuple[int, int]:
        rows = ingestion.host_machine_page(odata_filter, skip, timeout)
        hosts.extend(_machine(r) for r in rows if isinstance(r, dict))
        if len(hosts) > MAX_AGENTS:
            raise _Stop(_capped("Defender"))
        return len(rows), len(rows)

    deadline = time.monotonic() + _BUDGET_S
    _def_pages(page, ONBOARDED, deadline, [0], first=True)
    return hosts


def _machine(raw: dict) -> dict:
    """``computerDnsName`` is fully qualified; the first label is minted too so a
    declared short ``host:`` name matches, as it does for Wazuh and Falcon."""
    name = str(raw.get("computerDnsName") or "")
    return _host(
        [name, name.partition(".")[0]], raw.get("lastIpAddress"), raw.get("lastSeen")
    )


_READS = {
    "Wazuh": _read_wazuh,
    "CrowdStrike": _read_crowdstrike,
    "Defender": _read_defender,
}


async def read_listings() -> list[dict]:
    """What each bound system of record lists, as Entity Keys per record. Read
    on the caller's event loop because MCP sessions are loop-bound; the report
    thread gets the keys, never a record. Gated on the binding being in force,
    not on integration health."""
    from core.integrations import entity_facts

    try:
        found, blocked = await asyncio.to_thread(entity_facts._plan)
    except Exception as exc:  # noqa: BLE001 - the report still completes
        logger.error("day1 site listings: bindings not read: %s", type(exc).__name__)
        return []
    return [await _listing(s, blocked) for s in found if s.facts.get("list")]


async def _listing(source, blocked: dict) -> dict:
    from core.integrations import bindings, entity_facts

    name = source.label
    entry: dict[str, Any] = {
        "source": name,
        "kind": "system_of_record",
        "checked_at": _stamp(utcnow()),
    }
    deadline = time.monotonic() + _BUDGET_S
    # (keys, the role the record states): both dropped by _evaluate.
    keyed: list[tuple[list[str], Optional[str]]] = []
    nothing = claimed = 0
    try:
        async for first, records, total in entity_facts.list_pages(
            source, blocked, deadline
        ):
            claimed += total if first and total is not None else 0
            for record in records:
                names, addresses, role = bindings.list_keys(
                    source.facts["list"], record
                )
                keys = _host(names, addresses, None)["keys"]
                if keys:
                    keyed.append((keys, role))
                else:
                    nothing += 1
            del records  # nothing from a record outlives its page
            if claimed > MAX_AGENTS or len(keyed) + nothing > MAX_AGENTS:
                raise _Stop(_capped(name))
    except _Stop as stop:
        entry.update(state=NOT_CHECKED, reason=stop.reason)
    except entity_facts.ListStop as stop:
        entry.update(state=NOT_CHECKED, reason=f"not checked: {name}: {stop}")
    except Exception as exc:  # noqa: BLE001 - the report still completes
        logger.error("day1 site listing %s: %s", name, type(exc).__name__)
        entry.update(state=NOT_CHECKED, reason=f"not checked: {name} could not be read")
    else:
        entry.update(
            state="read", listed=len(keyed) + nothing, nothing_to_match=nothing
        )
        entry["keys"] = keyed  # dropped by _evaluate before anything is stored
    entry["role_bound"] = bool(source.facts["list"].get("role"))
    if entry["state"] != "read":
        logger.error("day1 site listing %s: %s", name, entry["reason"])
    return entry


def _host(names: list, ip: Any, heard: Any) -> dict:
    """One host as Entity Keys and a last-heard time; nothing else is kept.
    ``ip`` is one address or a list of them."""
    keys = [normalise_key(f"host:{n}") for n in names if n]
    for one in ip if isinstance(ip, list) else [ip]:
        try:
            if not ipaddress.ip_address(str(one or "")).is_unspecified:
                keys.append(normalise_key(f"ip:{one}"))
        except ValueError:
            pass  # Wazuh's "any" until the agent connects, or no address
    return {"keys": list(dict.fromkeys(k for k in keys if k)), "heard": _at(heard)}


def _at(value: Any) -> Optional[datetime]:
    """A last-seen time, or None for never heard or unreadable."""
    if not value:
        return None
    try:
        at = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    return None if at.year >= 9999 else at


# --- Evaluation --------------------------------------------------------------


def _id(item: dict) -> tuple[str, int]:
    return (item.get("file") or "", int(item.get("line") or 0))


def _where(item: dict) -> str:
    return f"{item.get('file')}:{item.get('line')}"


def _named(items: list[str]) -> str:
    more = len(items) - _NAMED
    text = "; ".join(items[:_NAMED])
    return f"{text}; and {more} more" if more > 0 else text


def _overlaps(a: dict, b: dict) -> bool:
    return any(
        site.selectors_overlap(x, y)
        for x in a.get("selectors") or []
        for y in b.get("selectors") or []
    )


def _unread_reason(item: dict, blind_spots: list[dict]) -> Optional[str]:
    """Why an item is not evaluated even though the read worked."""
    kinds = {s.partition(":")[0] for s in item.get("selectors") or []}
    if not kinds & _READ_KINDS:
        named = ", ".join(f"{k}:" for k in sorted(kinds))
        return f"not checked: no read source lists {named} keys"
    for spot in blind_spots:
        if _overlaps(item, spot):
            return f"not checked: a declared blind spot covers it ({_where(spot)})"
    return None


def _evaluate(
    row: dict,
    hosts: list[dict],
    why: Optional[str],
    stamp: str,
    read_sources: list[dict],
    listings: list[dict],
) -> tuple[list, dict]:
    """Hosts are ``{source, keys, heard}`` from every source read, matched
    through the one matcher; ``why`` is set only when no source was read.
    ``listings`` are systems of record's keys, kept out of ``hosts``."""
    items = row.get("items") or {}
    zones = items.get("zones") or []
    jewels = items.get("crown_jewels") or []
    spots = items.get("blind_spots") or []
    now = datetime.now(timezone.utc)
    read = [s["source"] for s in read_sources if s["state"] == "read"]
    unread = [s["source"] for s in read_sources if s["state"] != "read"]
    sources_line = f" Sources read: {', '.join(read)}." + (
        f" Not read: {', '.join(unread)}." if unread else ""
    )

    # Which hosts (by index) each declared item matches; a crown jewel's
    # dependency (#5840) by (crown jewel, selector), and an administrator the
    # same way: every entry a host matches, as administrators feed no check.
    hits: dict[tuple[str, int], list[int]] = {}
    dep_hits: dict[tuple[tuple[str, int], str], list[int]] = {}
    admin_hits: dict[tuple[tuple[str, int], str], list[int]] = {}

    def add(into: dict, key: Any, index: int) -> None:
        mine = into.setdefault(key, [])
        if index not in mine:
            mine.append(index)

    for index, host in enumerate(hosts):
        for found in site.match(host["keys"], row):
            add(hits, _id(found), index)
        for found in site.jewel_relations(host["keys"], row):
            if found["relation"] == "depends_on":
                add(dep_hits, (_id(found), found["selector"]), index)
        for found in site.jewel_relations(host["keys"], row, every=True):
            if found["relation"] == "administered_by":
                add(admin_hits, (_id(found), found["selector"]), index)

    def seen(index: int) -> bool:
        at = hosts[index]["heard"]
        return at is not None and now - at <= _HEARD_WITHIN

    def state(
        item: dict, *, spots_apply: bool = True, found: Optional[list[int]] = None
    ) -> dict[str, Any]:
        """``found`` gives an entry's own hits; else the item's by file:line."""
        reason = why or _unread_reason(item, spots if spots_apply else [])
        if reason:
            return {"state": NOT_EVALUATED, "reason": reason}
        mine = hits.get(_id(item), []) if found is None else found
        behind = list(dict.fromkeys(hosts[i]["source"] for i in mine)) or read
        body: dict[str, Any] = {
            "state": MATCHED if mine else NOT_OBSERVED,
            "source": ", ".join(behind),
            "checked_at": stamp,
        }
        times = [t for t in (hosts[i]["heard"] for i in mine) if t is not None]
        if times:
            body["heard_at"] = _stamp(max(times))
        return body

    view = _owner_view(row)
    listed: list[dict[str, Any]] = []
    for zone in zones:
        listed.append(_item("zone", zone["name"], zone, state(zone), view))
    for spot in spots:
        listed.append(
            _item("blind_spot", spot.get("what"), spot, state(spot, spots_apply=False))
        )
    for owner in items.get("owners") or []:
        listed.append(_item("owner", owner.get("team"), owner, state(owner)))

    zone_by_name = {z["name"]: z for z in zones}
    unseen: list[str] = []
    outside: list[str] = []
    seen_count = place_count = 0
    skipped: list[str] = []
    for jewel in jewels:
        body = state(jewel)
        label = f"{jewel['name']} ({_where(jewel)})"
        if body["state"] == NOT_EVALUATED:
            skipped.append(f"{label}: {body['reason'].removeprefix('not checked: ')}")
            body["place"] = NOT_EVALUATED
        else:
            mine = [i for i in hits.get(_id(jewel), []) if seen(i)]
            body["seen"] = bool(mine)
            if not mine:
                unseen.append(label)
                body["place"] = "not checked: not heard from within 7 days"
            else:
                seen_count += 1
                body["place"] = _place(jewel, mine, zone_by_name, hits, hosts, spots)
                if body["place"] == "outside":
                    outside.append(f"{label}, zone {jewel['zone']}")
                if body["place"] in ("inside", "outside"):
                    place_count += 1
        listed.append(_item("crown_jewel", jewel["name"], jewel, body, view))
        listed.extend(_entries(jewel, view, state, seen, admin_hits, dep_hits, why))

    # Each crown jewel's dependencies, counted as the crown jewel itself is.
    deps = deps_unseen = 0
    for jewel in jewels:
        for selector in jewel.get("depends_on") or []:
            label = f"{selector}, a dependency of {jewel['name']} ({_where(jewel)})"
            reason = why or _unread_reason({"selectors": [selector]}, spots)
            if reason:
                skipped.append(f"{label}: {reason.removeprefix('not checked: ')}")
                continue
            deps += 1
            if any(seen(i) for i in dep_hits.get((_id(jewel), selector), [])):
                seen_count += 1
            else:
                deps_unseen += 1
                unseen.append(label)

    # Per source: hosts it lists that no declared zone matches.
    zoned = {i for z in zones for i in hits.get(_id(z), [])}
    for entry in read_sources:
        if entry["state"] == "read":
            entry["undeclared"] = sum(
                1
                for i, h in enumerate(hosts)
                if h["source"] == entry["source"] and i not in zoned
            )

    # Per system of record: records in no zone, and records sharing no Entity
    # Key with a host a sensor read lists. The keys are dropped here.
    zone_ids = {_id(z) for z in zones}
    sensor_keys = {k for h in hosts for k in h["keys"]}
    against = [] if why else read
    records: list[dict] = []
    for listing in listings:
        entry = {k: v for k, v in listing.items() if k not in ("keys", "role_bound")}
        if entry["state"] == "read":
            keyed = [keys for keys, _role in listing.get("keys") or []]
            entry["undeclared"] = entry["nothing_to_match"] + sum(
                1
                for keys in keyed
                if not any(_id(f) in zone_ids for f in site.match(keys, row))
            )
            if against:
                entry["matched_against"] = against
                entry["unmatched"] = sum(
                    1 for keys in keyed if not sensor_keys & set(keys)
                )
            else:
                entry["match_not_checked"] = why or _NONE_ON
        records.append(entry)

    checks = [
        _seen_check(
            jewels,
            unseen,
            seen_count,
            skipped,
            why,
            stamp,
            sources_line,
            (deps, deps_unseen),
        ),
        _place_check(jewels, outside, place_count, why, stamp, sources_line),
        _owner_check(view),
        _undeclared_check(read_sources, why, stamp, records),
        _role_check(row, listings, stamp),
        *_decoy_checks(jewels, stamp),
    ]
    evidence = {
        "revision": row.get("revision"),
        "checked_at": stamp,
        "sources": read_sources + records,
        "items": listed,
        # Declared, never observed (#6958): what the case indicator exports leave out.
        "do_not_share": [
            {k: d.get(k) for k in ("selectors", "why", "file", "line")}
            for d in items.get("do_not_share") or []
        ],
    }
    return checks, evidence


_NO_DECOYS = "not checked: no decoys declared"
_PANEL = (
    " A decoy reader sees which in Decoy coverage under Workflows, Threat Hunt,"
    " Decoy leads."
)


def _decoy_checks(jewels: list, stamp: str) -> list[dict]:
    """Counts only, read from ``core.decoys.coverage`` (#6355): report readers
    are a wider group than decoy readers, so no decoy or crown jewel is named.
    Its ``counts`` are the same whoever runs the report."""
    from core.decoys import coverage

    try:
        cov = coverage()
    except Exception as exc:  # noqa: BLE001 - the rest of the module completes
        logger.error("day1 site decoy coverage: %s", type(exc).__name__)
        why = "not checked: could not read decoy coverage"
        return [
            _check(DECOY_COVERAGE, NOT_CHECKED, why, {}),
            _check(DECOY_CONFIRMED, NOT_CHECKED, why, {}),
        ]
    if not cov.get("site_declared"):
        return [
            _check(DECOY_COVERAGE, NOT_CHECKED, _NOT_DECLARED, {}),
            _check(DECOY_CONFIRMED, NOT_CHECKED, _NOT_DECLARED, {}),
        ]
    if not cov.get("decoys_declared"):
        return [
            _check(DECOY_COVERAGE, NOT_CHECKED, _NO_DECOYS, {"checked_at": stamp}),
            _check(DECOY_CONFIRMED, NOT_CHECKED, _NO_DECOYS, {"checked_at": stamp}),
        ]
    counts = cov["counts"]
    total, confirmed = counts["decoys"], counts["confirmed"]
    unconfirmed = total - confirmed
    days = cov.get("confirm_days")
    checks = []
    if not jewels:
        checks.append(
            _check(
                DECOY_COVERAGE,
                NOT_CHECKED,
                "not checked: no crown jewel is declared",
                {"checked_at": stamp},
            )
        )
    else:
        bare = counts["uncovered_crown_jewels"]
        evidence = {"checked": len(jewels), "no_decoy": bare, "checked_at": stamp}
        checks.append(
            _check(
                DECOY_COVERAGE,
                FAIL,
                f"Crown jewels with no confirmed decoy on any path: {bare} of "
                f"{len(jewels)}.{_PANEL}",
                evidence,
            )
            if bare
            else _check(
                DECOY_COVERAGE,
                PASS,
                f"Crown jewels with a confirmed decoy on a path: {len(jewels)} of "
                f"{len(jewels)}.",
                evidence,
            )
        )
    evidence = {"decoys": total, "unconfirmed": unconfirmed, "checked_at": stamp}
    checks.append(
        _check(
            DECOY_CONFIRMED,
            FAIL,
            f"Declared decoys with no read tied to them within {days} days, or "
            f"whose reporter is not on the decoy lead list: {unconfirmed} of "
            f"{total}.{_PANEL}",
            evidence,
        )
        if unconfirmed
        else _check(
            DECOY_CONFIRMED,
            PASS,
            f"Declared decoys confirmed within {days} days: {total} of {total}.",
            evidence,
        )
    )
    return checks


def _place(
    jewel: dict,
    seen_hosts: list[int],
    zones: dict[str, dict],
    hits: dict[tuple[str, int], list[int]],
    hosts: list[dict],
    spots: list[dict],
) -> str:
    """``inside``/``outside`` from whichever sources heard the jewel's host,
    or the reason place is not checked."""
    zone = zones.get(jewel.get("zone") or "")
    if zone is None:
        return "not checked: names no zone"
    if _unread_reason(zone, spots):
        return "not checked: its zone is not evaluated"
    kinds = {
        "ip" if s.startswith("cidr:") else s.partition(":")[0]
        for s in zone.get("selectors") or []
    }
    placeable = [
        i for i in seen_hosts if kinds & {k.partition(":")[0] for k in hosts[i]["keys"]}
    ]
    if not placeable:
        return "not checked: the zone's selectors are of a kind its host does not list"
    inside = set(hits.get(_id(zone), []))
    return "outside" if any(i not in inside for i in placeable) else "inside"


def _owner_view(row: dict) -> Optional[dict]:
    """``site_view``'s owner resolution, or None when teams could not be read."""
    try:
        return site.site_view(row, report=False, proposal=False)
    except Exception as exc:  # noqa: BLE001 - this check only
        logger.error("day1 site check %s: %s", OWNER, type(exc).__name__)
        return None


def _owners_of(item: dict, view: Optional[dict]) -> list[dict]:
    if view is None:
        return []
    for listed in (view.get("zones") or []) + (view.get("crown_jewels") or []):
        if _id(listed) == _id(item):
            return listed.get("owners") or []
    return []


_BY_ACCOUNT = "not checked: declared by account"


def _entries(jewel, view, state, seen, admin_hits, dep_hits, why) -> list[dict]:
    """A crown jewel's administrator and dependency entries (#6524), each with
    its own heard-from state. Evidence only: no check reads them. Only the
    declared selector is kept, never what a sensor listed."""
    teams = None
    if view is not None:
        teams = [o for o in view.get("owners") or [] if o.get("resolved")]
    out: list[dict[str, Any]] = []
    for kind, relation, found in (
        ("administrator", "administered_by", admin_hits),
        ("dependency", "depends_on", dep_hits),
    ):
        for selector in jewel.get(relation) or []:
            entry = {"selectors": [selector]}
            if not why and selector.partition(":")[0] == "user":
                body: dict[str, Any] = {"state": NOT_EVALUATED, "reason": _BY_ACCOUNT}
            else:
                mine = found.get((_id(jewel), selector), [])
                body = state(entry, found=mine)
                if body["state"] != NOT_EVALUATED:
                    body["seen"] = any(seen(i) for i in mine)
            item = {**_item(kind, jewel["name"], jewel, body), "selector": selector}
            if teams is not None:
                item["owners"] = [o["resolved"] for o in teams if _overlaps(entry, o)]
            out.append(item)
    return out


def _item(
    kind: str, name: Any, item: dict, body: dict, view: Optional[dict] = None
) -> dict[str, Any]:
    out = {
        "kind": kind,
        "name": name,
        "file": item.get("file"),
        "line": item.get("line"),
    }
    out.update(body)
    if kind in ("zone", "crown_jewel") and view is not None:
        teams = [o["resolved"] for o in _owners_of(item, view) if o.get("resolved")]
        out["owners"] = teams
    return out


def _seen_check(
    jewels, unseen, seen_count, skipped, why, stamp, sources, deps=(0, 0)
) -> dict:
    if not jewels:
        return _check(SEEN, NOT_CHECKED, "not checked: no crown jewel is declared", {})
    if why:
        return _check(SEEN, NOT_CHECKED, why, {"checked_at": stamp})
    evidence = {
        "checked": seen_count + len(unseen),
        "unseen": len(unseen),
        "checked_at": stamp,
    }
    what = "Crown jewels"
    if deps[0]:
        evidence.update(dependencies=deps[0], dependencies_unseen=deps[1])
        what = "Crown jewels and their dependencies"
    tail = f" Not checked: {_named(skipped)}." if skipped else ""
    if unseen:
        return _check(
            SEEN,
            FAIL,
            f"{what} not heard from within 7 days: {len(unseen)} of "
            f"{evidence['checked']}: {_named(unseen)}.{sources}{tail}",
            evidence,
        )
    if not seen_count:
        return _check(SEEN, NOT_CHECKED, f"not checked: {_named(skipped)}", evidence)
    return _check(
        SEEN,
        PASS,
        f"{what} heard from within 7 days: {seen_count} of {seen_count}."
        f"{sources}{tail}",
        evidence,
    )


def _place_check(jewels, outside, place_count, why, stamp, sources) -> dict:
    if not jewels:
        return _check(PLACE, NOT_CHECKED, "not checked: no crown jewel is declared", {})
    if why:
        return _check(PLACE, NOT_CHECKED, why, {"checked_at": stamp})
    evidence = {"checked": place_count, "outside": len(outside), "checked_at": stamp}
    if outside:
        return _check(
            PLACE,
            FAIL,
            f"Seen crown jewels with a host outside their zone: {len(outside)} of "
            f"{place_count}: {_named(outside)}.{sources}",
            evidence,
        )
    if not place_count:
        return _check(
            PLACE,
            NOT_CHECKED,
            "not checked: no crown jewel was both heard from within 7 days and "
            "placeable in a zone it names",
            evidence,
        )
    return _check(
        PLACE,
        PASS,
        f"Seen crown jewels in the zone they name: {place_count} of {place_count}."
        f"{sources}",
        evidence,
    )


def _owner_check(view: Optional[dict]) -> dict:
    if view is None:
        return _check(OWNER, NOT_CHECKED, "not checked: could not read teams", {})
    owned = [("zone", z) for z in view.get("zones") or []] + [
        ("crown jewel", j) for j in view.get("crown_jewels") or []
    ]
    if not owned:
        return _check(
            OWNER, NOT_CHECKED, "not checked: no zone or crown jewel is declared", {}
        )
    unowned = []
    for kind, item in owned:
        owners = item.get("owners") or []
        if any(o.get("resolved") for o in owners):
            continue
        why = "; ".join(o["unassigned"] for o in owners if o.get("unassigned"))
        unowned.append(
            f"{kind} {item['name']} ({_where(item)}): {why or 'no owner is declared'}"
        )
    evidence = {"checked": len(owned), "unowned": len(unowned)}
    if unowned:
        return _check(
            OWNER,
            FAIL,
            f"Zones and crown jewels with no active team: {len(unowned)} of "
            f"{len(owned)}: {_named(unowned)}.",
            evidence,
        )
    return _check(
        OWNER,
        PASS,
        f"Zones and crown jewels with an active team: {len(owned)} of {len(owned)}.",
        evidence,
    )


_COUNTS = ("agrees", "differs", "not_stated")
_COUNT_WORDS = {"agrees": "agree", "differs": "differ", "not_stated": "not stated"}
_PATTERNS = (
    "Hosts a source does not list are not counted under a role's pattern; a "
    "literal host: selector no record holds counts as not stated."
)


def _role_check(row: dict, listings: list[dict], stamp: str) -> dict:
    """Declared roles against the role each system of record's listed records
    state (#5840). Counts per source only; no host name or role value is kept."""
    roles = (row.get("items") or {}).get("roles") or []
    if not roles:
        return _check(ROLE, NOT_CHECKED, "not checked: no role is declared", {})
    bound = [listing for listing in listings if listing.get("role_bound")]
    if not bound:
        return _check(
            ROLE,
            NOT_CHECKED,
            "not checked: no system of record with a role path is bound",
            {"checked_at": stamp},
        )
    literals = list(
        dict.fromkeys(
            sel
            for r in roles
            for sel in r.get("selectors") or []
            if sel.startswith("host:") and "*" not in sel
        )
    )
    by_source: dict[str, dict[str, Any]] = {}
    unread: list[str] = []
    for listing in bound:
        if listing["state"] != "read":
            unread.append(listing["reason"])
            continue
        counts = dict.fromkeys(_COUNTS, 0)
        held: set[str] = set()
        for keys, stated in listing.get("keys") or []:
            held.update(keys)
            mine = [m for m in site.match(keys, row) if m["kind"] == "roles"]
            if not mine:
                continue
            names = {
                n.casefold() for m in mine for n in [m["name"], *(m.get("also") or [])]
            }
            if not stated:
                counts["not_stated"] += 1
            elif stated.casefold() in names:
                counts["agrees"] += 1
            else:
                counts["differs"] += 1
        counts["not_stated"] += sum(1 for sel in literals if sel not in held)
        by_source[listing["source"]] = {**counts, "checked_at": listing["checked_at"]}
    tail = "".join(f" {r.removeprefix('not checked: ')}." for r in unread)
    if not by_source:
        return _check(
            ROLE, NOT_CHECKED, "not checked:" + tail.rstrip("."), {"checked_at": stamp}
        )
    totals = {c: sum(s[c] for s in by_source.values()) for c in _COUNTS}
    evidence: dict[str, Any] = {**totals, "by_source": by_source, "checked_at": stamp}
    before = _role_before()
    if before:
        evidence["before"] = before
    counts = "; ".join(
        f"{name}: " + ", ".join(f"{s[c]} {_COUNT_WORDS[c]}" for c in _COUNTS)
        for name, s in by_source.items()
    )
    against = ""
    if before:
        against = (
            " Against the run before: "
            + ", ".join(
                f"{_COUNT_WORDS[c]} {totals[c]} (was {before[c]})" for c in _COUNTS
            )
            + "."
        )
    body = f"{counts}.{against} {_PATTERNS}{tail}"
    if totals["differs"]:
        return _check(
            ROLE,
            FAIL,
            f"Hosts whose stated role differs from the declared one: {body}",
            evidence,
        )
    if totals["agrees"]:
        return _check(
            ROLE, PASS, f"Stated roles agree with the declared ones: {body}", evidence
        )
    return _check(
        ROLE,
        NOT_CHECKED,
        f"not checked: no listed record states a role for a host with a declared "
        f"role. {body}",
        evidence,
    )


def _role_before() -> Optional[dict[str, Any]]:
    """The three counts on the previous Day 1 record's role check, if it had them."""
    try:
        prior = latest()
    except Exception as exc:  # noqa: BLE001 - the check stands without it
        logger.error("day1 site check %s: %s", ROLE, type(exc).__name__)
        return None
    for check in (prior or {}).get("checks") or []:
        found = check.get("evidence") or {}
        if check.get("id") == ROLE and all(c in found for c in _COUNTS):
            return {
                **{c: found[c] for c in _COUNTS},
                "record_id": prior["record_id"],
                "recorded_at": prior["recorded_at"],
            }
    return None


def _against(names: list[str]) -> str:
    """The sensors a record is matched against, by name; never "unseen"."""
    listed = names[0] if len(names) == 1 else ", ".join(names[:-1]) + f" or {names[-1]}"
    return f"not matched to a host {listed} lists"


def _undeclared_check(
    read_sources: list[dict], why, stamp, records: Optional[list[dict]] = None
) -> dict:
    """Counts per source read, never the hosts or records. A system of record is
    counted even when no sensor was read; its match count then is not."""
    records = records or []
    got = [r for r in records if r["state"] == "read"]
    # Each count names its source and when it was read; one not read says why.
    tail = "".join(
        (
            f" {r['reason'].removeprefix('not checked: ')}."
            if r["reason"].startswith(f"not checked: {r['source']}")
            else f" {r['source']}: {r['reason']}."
        )
        for r in records
        if r["state"] != "read"
    )
    if why and not got:
        reason = f"{why}.{tail}" if tail else why
        return _check(UNDECLARED, NOT_CHECKED, reason, {"checked_at": stamp})
    read = ([] if why else [s for s in read_sources if s["state"] == "read"]) + got
    listed = sum(s["listed"] for s in read)
    if not listed:
        names = " and ".join(s["source"] for s in read)
        nouns = " or ".join(dict.fromkeys(_noun(s["source"]) for s in read))
        return _check(
            UNDECLARED,
            NOT_CHECKED,
            f"not checked: {names} list{'s' if len(read) == 1 else ''} no {nouns}"
            + (f".{tail}" if tail else ""),
            {"listed": 0, "checked_at": stamp},
        )
    count = sum(s["undeclared"] for s in read)
    by_source: dict[str, dict] = {}
    for s in read:
        by_source[s["source"]] = {"listed": s["listed"], "undeclared": s["undeclared"]}
        if s.get("kind") == "system_of_record":
            by_source[s["source"]].update(
                {k: s[k] for k in ("unmatched", "nothing_to_match") if k in s},
                checked_at=s["checked_at"],
            )
    evidence: dict[str, Any] = {
        "listed": listed,
        "undeclared": count,
        "by_source": by_source,
        "checked_at": stamp,
    }
    if got:
        evidence["nothing_to_match"] = sum(r["nothing_to_match"] for r in got)
    matched = [r for r in got if "unmatched" in r]
    if matched:
        evidence["unmatched"] = sum(r["unmatched"] for r in matched)
    counts = "; ".join(
        f"{s['source']}: {s['undeclared']} of {s['listed']} {_noun(s['source'])}"
        for s in read
    )
    manager = (
        " The Wazuh manager is not counted."
        if any(s["source"] == "Wazuh" for s in read)
        else ""
    )
    match = ""
    for r in got:
        if "unmatched" in r:
            match += (
                f" {r['source']} records {_against(r['matched_against'])}: "
                f"{r['unmatched']} of {r['listed']}; with nothing to match on: "
                f"{r['nothing_to_match']}."
            )
        else:
            match += (
                f" {r['source']} records matched to a sensor's hosts: "
                f"{r['match_not_checked']}; with nothing to match on: "
                f"{r['nothing_to_match']}."
            )
    return _check(
        UNDECLARED,
        FAIL if count else PASS,
        f"Hosts in no declared zone: {counts}.{manager}{match}{tail}",
        evidence,
    )


# --- Site traffic: links between declared ends (#6517) -----------------------
# Reads the totals the daily read keeps (``core.site_traffic``); never a source.

_LINK_LIMIT = 40  # link lines listed before "and N more"
_FAN_OUT = 3  # new undeclared links from one end to this many others are one line
_ADMIN_NAMES = frozenset(ADMIN_PORTS.values())
# Service names two ports share: a port an expected link names is kept apart.
_SHARED = frozenset(
    n for n in set(SERVICES.values()) if list(SERVICES.values()).count(n) > 1
)
_ADDRESS_KINDS = ("ip:", "cidr:")


def _window(window_days: int, now: datetime) -> list[date]:
    """The closed days the section reads, oldest first, capped at KEEP_DAYS."""
    last = (now - CLOSED_FOR).date() - timedelta(days=1)
    n = max(1, min(window_days, KEEP_DAYS))
    return [last - timedelta(days=i) for i in range(n - 1, -1, -1)]


def _label(port: Optional[int], expected_ports: set[int]) -> str:
    """The service a row counts under; unnamed ports fold into "other"."""
    if port is None:
        return "other"
    name = SERVICES.get(port)
    if port in expected_ports:
        return f"{name} {port}" if name in _SHARED else (name or f"port {port}")
    return name or "other"


def _kept(first: date, last: date) -> tuple[list, list, list]:
    """(every kept read state up to ``last``, the window's totals, the earlier
    totals grouped with the first day each was seen)."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        reads = session.execute(
            text(
                "SELECT day, source, state, reason FROM site_traffic_reads "
                "WHERE day <= :last"
            ),
            {"last": last},
        ).all()
        rows = session.execute(
            text(
                "SELECT day, source, from_end, to_end, port, folded, outcome, "
                "direction_known, connections, from_machines, to_machines, "
                "first_seen, last_seen, from_fingerprint, to_fingerprint "
                "FROM site_traffic_totals WHERE day BETWEEN :first AND :last"
            ),
            {"first": first, "last": last},
        ).all()
        earlier = session.execute(
            text(
                "SELECT source, from_end, to_end, port, outcome, from_fingerprint, "
                "to_fingerprint, min(day) AS day FROM site_traffic_totals "
                "WHERE day < :first GROUP BY 1, 2, 3, 4, 5, 6, 7"
            ),
            {"first": first},
        ).all()
    return reads, rows, earlier


def _service_matches(service: Any, label: str, expected_ports: set[int]) -> bool:
    if service == "any":
        return True
    if isinstance(service, int):
        return _label(service, expected_ports) == label
    return label.partition(" ")[0] == service


def _end_selectors(end: str, row: dict) -> Optional[list[str]]:
    """A declared end's selectors; None for ``internet`` and ``undeclared``."""
    kind, _, name = end.partition(":")
    items = row.get("items") or {}
    if kind == "zone":
        found = [z for z in items.get("zones") or [] if z["name"] == name]
        return (found[0].get("selectors") or []) if found else []
    jewels = [j for j in items.get("crown_jewels") or [] if j["name"] == name]
    if kind == "crown_jewel":
        return (jewels[0].get("selectors") or []) if jewels else []
    if kind == "administrators":
        return (jewels[0].get("administered_by") or []) if jewels else []
    return None


def _spots_for(ends: tuple[str, str], row: dict) -> list[str]:
    """The declared blind spots an end's selectors overlap, by what and file:line."""
    out = []
    for spot in (row.get("items") or {}).get("blind_spots") or []:
        for end in ends:
            selectors = _end_selectors(end, row)
            if selectors and _overlaps({"selectors": selectors}, spot):
                out.append(f"{spot.get('what')} ({_where(spot)})")
                break
    return out


def _admin_verdict(jewel: Optional[dict]) -> Optional[str]:
    """None when undeclared admin-type access to ``jewel`` fails; else why not."""
    if jewel is None:
        return "not checked: the crown jewel is no longer declared"
    if "administered_by" not in jewel:
        return "not checked: the crown jewel does not say who administers it"
    if any(not s.startswith(_ADDRESS_KINDS) for s in jewel["administered_by"]):
        return (
            "not checked: a declared administrator has no address to match, and "
            "this could be it"
        )
    return None


def traffic_section(
    row: dict,
    window_days: int,
    now: datetime,
    *,
    limit: Optional[int] = _LINK_LIMIT,
    fan_out: bool = True,
    day_states: bool = False,
) -> tuple[dict, dict[str, Any]]:
    """The ``site.admin_access`` check and the links section, from kept totals.

    A link is one (from end, to end, service, blocked) with each source's counts
    kept apart. No address or machine name is read here: the store holds none.
    The Site map read (#7207) passes ``limit=None`` (every line), ``fan_out=False``
    (no merged fan-out lines) and ``day_states=True`` (each source's state and
    reason per day); the Day 1 Report keeps the defaults.
    """
    stamp = _stamp(now)
    days = _window(window_days, now)
    first, last = days[0], days[-1]
    items = row.get("items") or {}
    jewels = items.get("crown_jewels") or []
    declared = items.get("links") or []
    # Links people say should not be there (#7206) are never cover.
    not_expected = [link for link in declared if link.get("expected") is False]
    cover = [link for link in declared if link.get("expected") is not False]
    expected_ports = {
        link["service"] for link in declared if isinstance(link["service"], int)
    }
    reads, rows, earlier = _kept(first, last)
    fingerprints = Placer(row).fingerprints

    # Per source: each kept day's state, and the window's tally.
    state: dict[str, dict[date, str]] = {}
    for r in reads:
        state.setdefault(r.source, {})[r.day] = r.state
    sources = []
    for name in sorted(state):
        mine = state[name]
        got = [d for d in days if mine.get(d) in ("read", "first_pass_only")]
        unread: dict[str, int] = {}
        for r in reads:
            if r.source == name and first <= r.day <= last and r.state == "not_read":
                unread[r.reason or "not_read"] = (
                    unread.get(r.reason or "not_read", 0) + 1
                )
        missing = len(days) - len(got) - sum(unread.values())
        if missing:
            unread["no_read_yet"] = missing
        entry = {
            "source": name,
            "read": len(got),
            "of": len(days),
            "first_pass_only": sum(1 for d in days if mine.get(d) == "first_pass_only"),
            "not_read": unread,
        }
        if day_states:
            why = {r.day: r.reason for r in reads if r.source == name}
            entry["by_day"] = [
                {
                    "day": d.isoformat(),
                    "state": mine.get(d, "no_read_yet"),
                    **(
                        {"reason": why.get(d) or "not_read"}
                        if mine.get(d) == "not_read"
                        else {}
                    ),
                }
                for d in days
            ]
        sources.append(entry)
    any_read = any(s["read"] for s in sources)
    compared_before = any(d < first for mine in state.values() for d in mine)

    # An end declared differently on a kept day is not compared.
    changed = set()
    for r in [*rows, *earlier]:
        for end, fp in ((r.from_end, r.from_fingerprint), (r.to_end, r.to_fingerprint)):
            if fp != fingerprints.get(end):
                changed.add(end)

    seen_before: dict[tuple, date] = {}
    for r in earlier:
        key = (
            r.source,
            r.from_end,
            r.to_end,
            _label(r.port, expected_ports),
            r.outcome == "blocked",
        )
        seen_before[key] = min(r.day, seen_before.get(key, r.day))

    # (from, to, service, blocked) -> source -> its tally over the window.
    links: dict[tuple, dict[str, dict[str, Any]]] = {}
    for r in rows:
        key = (
            r.from_end,
            r.to_end,
            _label(r.port, expected_ports),
            r.outcome == "blocked",
        )
        per = links.setdefault(key, {}).setdefault(
            r.source,
            {
                "days": set(),
                "connections": 0,
                "by_day": {},
                "ports": {},
                "known": False,
            },
        )
        per["days"].add(r.day)
        per["connections"] += r.connections
        top = per["by_day"].setdefault(r.day, [0, 0])
        top[0], top[1] = max(top[0], r.from_machines), max(top[1], r.to_machines)
        per["known"] = per["known"] or r.direction_known
        if key[2] == "other":
            per["ports"][r.day] = per["ports"].get(r.day, 0) + (r.folded or 1)
        for at, pick in (("first_seen", min), ("last_seen", max)):
            value = getattr(r, at)
            if value is not None:
                per[at] = pick(value, per.get(at, value))

    jewel_by_name = {j["name"]: j for j in jewels}

    def covered(a: str, b: str, service: str, admin: bool) -> bool:
        # Admin-type access to a crown jewel needs the service named, not "any".
        return any(
            link["from"] == a
            and link["to"] == b
            and not (admin and link["service"] == "any")
            and _service_matches(link["service"], service, expected_ports)
            for link in cover
        )

    def unwanted(a: str, b: str, service: str) -> bool:
        return any(
            link["from"] == a
            and link["to"] == b
            and _service_matches(link["service"], service, expected_ports)
            for link in not_expected
        )

    def change(key: tuple, source: str, seen: set[date]) -> tuple[str, Optional[date]]:
        a, b, _service, blocked = key
        if blocked:
            return "blocked", None
        if a in changed or b in changed:
            return "not_compared", None
        before = seen_before.get((source, *key))
        if before is not None:
            return "seen_before", before
        day = min(seen)
        kept = sorted(d for d in state.get(source, {}) if d < day)
        if not kept:
            return "nothing_to_compare", day
        if state[source].get(day) == "first_pass_only":
            return "first_seen_partial", day
        span = (kept[0] + timedelta(days=i) for i in range((day - kept[0]).days))
        if any(state[source].get(d) != "read" for d in span):
            return "first_seen_partial", day
        return "new", day

    lines, blocked_lines, failing, unchecked = [], [], [], []
    for key, per_source in links.items():
        a, b, service, blocked = key
        jewel_name = b.partition(":")[2] if b.startswith("crown_jewel:") else None
        admin = jewel_name is not None and service.partition(" ")[0] in _ADMIN_NAMES
        line: dict[str, Any] = {"from": a, "to": b, "service": service}
        # Direction is not known only when no source could tell it on any day.
        known = any(p["known"] for p in per_source.values())
        administrators = a == f"administrators:{jewel_name}"
        is_covered = administrators or covered(a, b, service, admin)
        if unwanted(a, b, service):
            line["state"] = "not_expected"
        elif administrators:
            line["state"] = "declared"
        elif is_covered:
            line["state"] = "expected"
        else:
            line["state"] = "undeclared"
        if admin:
            line["admin"] = True
        if not known:
            line["direction_known"] = False
        out_sources, changes = [], []
        for source, per in sorted(per_source.items()):
            what, day = change(key, source, per["days"])
            changes.append(what)
            entry: dict[str, Any] = {
                "source": source,
                "days": len(per["days"]),
                "connections": per["connections"],
                # The highest single day, never a sum of days.
                "from_machines": max(v[0] for v in per["by_day"].values()),
                "to_machines": max(v[1] for v in per["by_day"].values()),
                "change": what,
            }
            if what == "seen_before":
                entry["first_kept"] = day.isoformat()
            elif day is not None:
                entry["first_day"] = day.isoformat()
            if per["ports"]:
                entry["other_ports"] = max(per["ports"].values())
            if jewel_name or admin or service.partition(" ")[0] in _ADMIN_NAMES:
                for at in ("first_seen", "last_seen"):
                    if per.get(at):
                        entry[at] = _stamp(per[at].replace(tzinfo=timezone.utc))
            out_sources.append(entry)
        line["sources"] = out_sources
        if len(out_sources) > 1:
            line["may_overlap"] = True
        # New only when no source kept it earlier; any source not compared says so.
        for what in ("not_compared", "seen_before"):
            if what in changes:
                break
        else:
            what = next(
                (
                    w
                    for w in ("new", "first_seen_partial", "nothing_to_compare")
                    if w in changes
                ),
                None,
            )
        if what and what != "seen_before":
            line["change"] = what
        spots = _spots_for((a, b), row)
        if spots:
            line["blind_spots"] = spots
        if blocked:
            line.pop("change", None)
            blocked_lines.append(line)
            continue
        # site.admin_access keeps its meaning: not expected is not cover.
        if admin and not is_covered:
            label = f"{jewel_name} from {a} over {service}"
            if not known:
                line["fails"] = False
                line["why"] = "direction not known"
                unchecked.append(f"{label}: direction not known")
            else:
                why = _admin_verdict(jewel_by_name.get(jewel_name))
                line["fails"] = why is None
                if why:
                    line["why"] = why
                    unchecked.append(f"{label}: {why.removeprefix('not checked: ')}")
                else:
                    jewel = jewel_by_name[jewel_name]
                    seen = ", ".join(
                        f"{s['source']} {s['days']} days" for s in out_sources
                    )
                    failing.append(
                        f"{jewel_name} ({_where(jewel)}) from {a} over {service} ({seen})"
                    )
        lines.append(line)

    def rank(line: dict) -> tuple:
        # Seen links people said should not be there come first of all.
        if line["state"] == "not_expected":
            return (
                -1,
                not line.get("fails"),
                line["from"],
                line["to"],
                line["service"],
            )
        group = {"undeclared": 0, "expected": 1, "declared": 2}[line["state"]]
        if group == 0:
            group = 0 if line.get("admin") else 1 if line.get("change") == "new" else 2
        else:
            group += 2
        return (group, not line.get("fails"), line["from"], line["to"], line["service"])

    lines.sort(key=rank)
    # New undeclared links from one end to many others are one line.
    fans: dict[str, list[dict]] = {}
    for line in lines:
        if (
            line["state"] == "undeclared"
            and not line.get("admin")
            and line.get("change") == "new"
        ):
            fans.setdefault(line["from"], []).append(line)
    merged = []
    done: set[int] = set()
    for line in lines:
        if id(line) in done:
            continue
        group = fans.get(line["from"]) if line in fans.get(line["from"], []) else None
        if fan_out and group and len({g["to"] for g in group}) >= _FAN_OUT:
            done.update(id(g) for g in group)
            merged.append(
                {
                    "from": line["from"],
                    "to_many": sorted({g["to"] for g in group}),
                    "services": sorted({g["service"] for g in group}),
                    "state": "undeclared",
                    "change": "new",
                    "sources": sorted(
                        {s["source"] for g in group for s in g["sources"]}
                    ),
                }
            )
            continue
        merged.append(line)

    expected = [
        _expected_state(link, links, state, days, row, expected_ports) for link in cover
    ]
    section: dict[str, Any] = {
        "window": {
            "first": first.isoformat(),
            "last": last.isoformat(),
            "days": len(days),
        },
        "sources": sources,
        "links": merged[:limit],
        "blocked": blocked_lines[:limit],
        "expected": expected,
        # Declared not expected: "seen" is the notable state here.
        "not_expected": [
            _expected_state(link, links, state, days, row, expected_ports)
            for link in not_expected
        ],
        "checked_at": stamp,
    }
    if window_days > KEEP_DAYS:
        section["window"]["capped_from"] = window_days
    if limit is not None and len(merged) > limit:
        section["left_out"] = len(merged) - limit
    if limit is not None and len(blocked_lines) > limit:
        section["blocked_left_out"] = len(blocked_lines) - limit
    if not compared_before:
        section["nothing_to_compare"] = True
    if not cover:
        section["no_expected"] = True
    if not sources:
        section["not_checked"] = "not checked: no source has read site traffic yet"
    return _admin_check(jewels, failing, unchecked, any_read, len(days), stamp), section


def _expected_state(
    link: dict,
    links: dict[tuple, dict],
    state: dict[str, dict[date, str]],
    days: list[date],
    row: dict,
    expected_ports: set[int],
) -> dict[str, Any]:
    """One declared link: seen, not seen (read and absent), not read, or cannot
    be checked from traffic (an end with no address to match)."""
    out: dict[str, Any] = {
        "from": link["from"],
        "to": link["to"],
        "service": link["service"],
        "file": link["file"],
        "line": link["line"],
    }
    spots = _spots_for((link["from"], link["to"]), row)
    if spots:
        out["blind_spots"] = spots
    for end in (link["from"], link["to"]):
        selectors = _end_selectors(end, row)
        if selectors is not None and not any(
            s.startswith(_ADDRESS_KINDS) for s in selectors
        ):
            out["state"] = "cannot_check"
            out["why"] = f"{end} has no address to match"
            return out
    seen = {
        source: len(per["days"])
        for (a, b, service, blocked), per_source in links.items()
        if a == link["from"]
        and b == link["to"]
        and not blocked
        and _service_matches(link["service"], service, expected_ports)
        for source, per in per_source.items()
    }
    if seen:
        out.update(
            state="seen",
            sources=[{"source": s, "days": n} for s, n in sorted(seen.items())],
        )
        return out
    # The first pass reads crown jewel and admin-type traffic only.
    first_pass = (
        any(
            e.startswith(("crown_jewel:", "administrators:"))
            for e in (link["from"], link["to"])
        )
        or link["service"] in _ADMIN_NAMES
        or link["service"] in ADMIN_PORTS
    )
    counted = ("read", "first_pass_only") if first_pass else ("read",)
    read = [
        {"source": s, "days": n, "of": len(days)}
        for s, mine in sorted(state.items())
        if (n := sum(1 for d in days if mine.get(d) in counted))
    ]
    out.update(state="not_seen" if read else "not_read", sources=read)
    return out


def _admin_check(
    jewels: list, failing: list, unchecked: list, any_read: bool, days: int, stamp: str
) -> dict:
    """Fails only on admin-type access to a crown jewel from no declared
    administrator and no expected link naming it and the service (decision 8)."""
    evidence = {"failing": len(failing), "window_days": days, "checked_at": stamp}
    tail = f" Not checked: {_named(unchecked)}." if unchecked else ""
    if not any_read:
        return _check(
            ADMIN_ACCESS,
            NOT_CHECKED,
            f"not checked: no source read site traffic on any of the last {days} days",
            {"window_days": days, "checked_at": stamp},
        )
    if not jewels:
        return _check(
            ADMIN_ACCESS, NOT_CHECKED, "not checked: no crown jewel is declared", {}
        )
    if failing:
        return _check(
            ADMIN_ACCESS,
            FAIL,
            f"Admin-type access to a crown jewel from no declared administrator: "
            f"{_named(failing)}.{tail}",
            evidence,
        )
    checkable = [j for j in jewels if _admin_verdict(j) is None]
    if not checkable:
        return _check(
            ADMIN_ACCESS,
            NOT_CHECKED,
            "not checked: no crown jewel declares its administrators by address"
            + (f". {_named(unchecked)}" if unchecked else ""),
            evidence,
        )
    return _check(
        ADMIN_ACCESS,
        PASS,
        f"Admin-type access to crown jewels came only from declared administrators "
        f"or expected links: {len(checkable)} of {len(jewels)} crown jewels checked "
        f"over {days} days.{tail}",
        {**evidence, "checked": len(checkable)},
    )


# --- Read surface ------------------------------------------------------------


def latest() -> Optional[dict[str, Any]]:
    """The latest Day 1 record's site checks and evidence, for ``site_view``."""
    from core.reporting.day1 import DAY1_TRIGGERS
    from core.storage.models import ReportRecord
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        for record in (
            session.query(ReportRecord)
            .filter(ReportRecord.trigger.in_(DAY1_TRIGGERS))
            .order_by(ReportRecord.recorded_at.desc())
            .limit(20)
        ):
            if "site" not in (record.modules or []):
                continue
            return {
                "record_id": record.record_id,
                "recorded_at": _stamp(record.recorded_at),
                "checks": [
                    {
                        k: check.get(k)
                        for k in ("id", "outcome", "reason", "evidence", "citation")
                    }
                    for check in record.checks or []
                    if check.get("module") == "site"
                ],
                "evidence": (record.evidence or {}).get("site"),
            }
    return None
