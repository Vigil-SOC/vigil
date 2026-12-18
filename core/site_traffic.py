"""Site traffic (#6516): once a day, totals between declared ends.

Every bound source whose fact read carries a ``traffic`` part is asked for each
whole UTC day once it has been closed for two hours, up to 7 days back, so a
missed day is caught up. Each returned row is placed in memory with the
``core.site`` matchers into declared ends (``zone:<name>``,
``crown_jewel:<name>``, ``administrators:<crown jewel>``) or ``undeclared`` /
``internet``, its distinct machines are counted, and its addresses are dropped.
Only the totals and one read-state row per day and source are stored. Nothing
stored or logged holds an address or a machine name.

It informs only: nothing here raises an alert, opens a case or changes a verdict.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from sqlalchemy import text

from core.time import utcnow

logger = logging.getLogger(__name__)

# Admin-type access (epic #6515, decision 4): RDP, SSH, SMB, WinRM, RPC, VNC.
ADMIN_PORTS: Dict[int, str] = {
    3389: "rdp",
    22: "ssh",
    445: "smb",
    5985: "winrm",
    5986: "winrm",
    135: "rpc",
    5900: "vnc",
}
# Well-known services by port; any other port is "other services".
SERVICES: Dict[int, str] = {
    **ADMIN_PORTS,
    20: "ftp-data",
    21: "ftp",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    69: "tftp",
    80: "http",
    88: "kerberos",
    102: "s7comm",
    110: "pop3",
    123: "ntp",
    137: "netbios",
    139: "netbios",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    465: "smtps",
    502: "modbus",
    514: "syslog",
    587: "smtp-submission",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2404: "iec-104",
    3268: "ldap-gc",
    3306: "mysql",
    4840: "opc-ua",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    20000: "dnp3",
    44818: "ethernet-ip",
    47808: "bacnet",
}

LOCK = 6516  # advisory lock: replicas take turns at the read
CLOSED_FOR = timedelta(hours=2)  # a day is read once closed this long
CATCH_UP_DAYS = 7
KEEP_DAYS = 90
MAX_PORTS = 50  # per end pair per day; the rest fold into one "other" row
CALL_TIMEOUT_S = 120.0
BUDGET_S = 900.0  # the whole run, every source and day
# Not-read reasons a later run asks again; a cut-off or empty day stays as read.
RETRY = ("source_failed", "no_network_index")

_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_BROADCAST = ipaddress.ip_address("255.255.255.255")


class _NotRead(Exception):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason, self.detail = reason, detail


# ---- Placing addresses into declared ends ----------------------------------


def _fingerprint(kind: str, name: str, selectors: List[str]) -> str:
    raw = "\x1f".join([kind, name, *sorted(selectors)])
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


class Placer:
    """The applied site's ends for an address, cached per address in memory."""

    def __init__(self, row: Dict[str, Any]):
        self.row = row
        items = row.get("items") or {}
        self.fingerprints: Dict[str, Optional[str]] = {
            "undeclared": None,
            "internet": None,
        }
        for z in items.get("zones") or []:
            self.fingerprints.setdefault(
                f"zone:{z['name']}",
                _fingerprint("zones", z["name"], z.get("selectors") or []),
            )
        # Administrators by address only: a host or user selector has nothing to match.
        self.admins: List[Tuple[str, List[str]]] = []
        for j in items.get("crown_jewels") or []:
            self.fingerprints.setdefault(
                f"crown_jewel:{j['name']}",
                _fingerprint("crown_jewels", j["name"], j.get("selectors") or []),
            )
            admins = j.get("administered_by") or []
            self.fingerprints.setdefault(
                f"administrators:{j['name']}",
                _fingerprint("administrators", j["name"], admins),
            )
            self.admins.append(
                (j["name"], [s for s in admins if s.startswith(("cidr:", "ip:"))])
            )
        self._cache: Dict[str, Tuple[List[str], Set[str]]] = {}

    def place(self, ip: Any) -> Tuple[List[str], Set[str]]:
        """(the ends the address is in, the crown jewels it administers)."""
        key = f"ip:{ip}"
        hit = self._cache.get(key)
        if hit is not None:
            return hit
        from core import site

        ends: List[str] = []
        for m in site.match([key], self.row):
            if m["kind"] == "zones":
                ends.append(f"zone:{m['name']}")
            elif m["kind"] == "crown_jewels":
                ends.append(f"crown_jewel:{m['name']}")
        if not any(e.startswith("zone:") for e in ends):
            private = ip.is_private or (ip.version == 4 and ip in _CGNAT)
            ends.append("undeclared" if private else "internet")
        admin_of = {
            name
            for name, selectors in self.admins
            if any(site.selector_matches(s, key) for s in selectors)
        }
        self._cache[key] = hit = (list(dict.fromkeys(ends)), admin_of)
        return hit


def _address(value: Any) -> Optional[Any]:
    """The address, or None for one that is no machine's: multicast, broadcast,
    loopback, link-local, unspecified, or not an address."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if (
        ip.is_multicast
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip == _BROADCAST
    ):
        return None
    return ip


def _pairs(placer: Placer, src: Any, dst: Any) -> Iterator[Tuple[str, str]]:
    """Each (from end, to end) a row counts in. A declared administrator's access
    to its own crown jewel is counted apart from its zone; an end to itself
    (traffic inside one zone) is not covered."""
    src_ends, admin_of = placer.place(src)
    dst_ends, _ = placer.place(dst)
    for to_end in dst_ends:
        jewel = (
            to_end[len("crown_jewel:") :] if to_end.startswith("crown_jewel:") else None
        )
        froms = [f"administrators:{jewel}"] if jewel in admin_of else src_ends
        for from_end in froms:
            if from_end != to_end:
                yield from_end, to_end


# ---- Totals in memory -------------------------------------------------------


@dataclass
class _Total:
    connections: int = 0
    sources: Set[Any] = field(default_factory=set)
    destinations: Set[Any] = field(default_factory=set)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    ports: Set[Any] = field(default_factory=set)  # those folded into "other"

    def seen(self, first: Optional[datetime], last: Optional[datetime]) -> None:
        if first and (self.first_seen is None or first < self.first_seen):
            self.first_seen = first
        if last and (self.last_seen is None or last > self.last_seen):
            self.last_seen = last


# (from end, to end, port, outcome, direction known)
Key = Tuple[str, str, Optional[int], Optional[str], bool]


def _time(value: Any) -> Optional[datetime]:
    """An ISO 8601 time or epoch milliseconds (a number, or its text) as naive
    UTC; None for anything else."""
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value)
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            at = datetime.fromtimestamp(value / 1000, tz=timezone.utc)
        else:
            at = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except (ValueError, OverflowError, OSError):
        return None
    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at


def _port(value: Any) -> Optional[int]:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def tally(placer: Placer, records: List[Dict[str, Any]]) -> Dict[Key, _Total]:
    """One pass's rows placed and counted; the addresses live only in the sets."""
    totals: Dict[Key, _Total] = defaultdict(_Total)
    for r in records:
        if r["direction"] == "reply":  # a reply is not a link
            continue
        src, dst = _address(r["source"]), _address(r["destination"])
        if src is None or dst is None:
            continue
        outcome = (
            None
            if r["blocked"] is None
            else "blocked" if r["blocked"] else "not_blocked"
        )
        port = _port(r["port"])
        for from_end, to_end in _pairs(placer, src, dst):
            t = totals[(from_end, to_end, port, outcome, r["direction"] == "opened")]
            t.connections += max(0, r["count"])
            t.sources.add(src)
            t.destinations.add(dst)
            t.seen(_time(r["first_seen"]), _time(r["last_seen"]))
    return totals


def merge(
    first: Dict[Key, _Total], second: Optional[Dict[Key, _Total]]
) -> Dict[Key, _Total]:
    """Counts and machines from the second pass when it was read (it covers all
    traffic, the first pass's included); first and last seen from the first
    pass only. The two are never added."""
    if second is None:
        return first
    for key, t in second.items():
        t.first_seen = t.last_seen = None
        if key in first:
            t.seen(first[key].first_seen, first[key].last_seen)
    # A first-pass row the second did not return (a record landing between them).
    return {**first, **second}


OTHER = -1  # the port of the folded row in memory; stored as null with folded > 0


def fold(totals: Dict[Key, _Total]) -> Dict[Key, _Total]:
    """At most MAX_PORTS ports per end pair: admin-type ports first, then the
    busiest; the rest fold into one OTHER row per outcome."""
    by_pair: Dict[Tuple[str, str], Dict[int, int]] = defaultdict(
        lambda: defaultdict(int)
    )
    for (a, b, port, _, _), t in totals.items():
        if port is not None:
            by_pair[(a, b)][port] += t.connections
    kept = {
        pair: set(
            sorted(ports, key=lambda p: (p not in ADMIN_PORTS, -ports[p], p))[
                :MAX_PORTS
            ]
        )
        for pair, ports in by_pair.items()
    }
    out: Dict[Key, _Total] = {}
    for (a, b, port, outcome, known), t in totals.items():
        folded = port is not None and port not in kept[(a, b)]
        target = out.setdefault(
            (a, b, OTHER if folded else port, outcome, known), _Total()
        )
        if folded:
            target.ports.add(port)
        target.connections += t.connections
        target.sources |= t.sources
        target.destinations |= t.destinations
        target.seen(t.first_seen, t.last_seen)
    return out


# ---- One source, one day ----------------------------------------------------


def _iso(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _crown_addresses(row: Dict[str, Any]) -> List[str]:
    """Every crown jewel's cidr:/ip: selector value, for the first pass."""
    out = []
    for j in (row.get("items") or {}).get("crown_jewels") or []:
        for s in j.get("selectors") or []:
            kind, _, value = s.partition(":")
            if kind in ("cidr", "ip"):
                out.append(value)
    return list(dict.fromkeys(out))


def _network_index(source: Any) -> Optional[str]:
    """The integration field the traffic part's target names; never a default.
    Blocking."""
    from core.integrations._base.config import resolve_fields
    from core.integrations._base.descriptor import iter_descriptors

    field_name = source.facts["traffic"]["target"]["config"]
    for d in iter_descriptors():
        if source.server in d.mcp_server_names:
            value = resolve_fields(d.id, [field_name]).get(field_name)
            return (str(value).strip() or None) if value else None
    return None


async def _pass(
    source: Any,
    calls: List[Dict[str, Any]],
    filled: Dict[str, Any],
    registry: Any,
    deadline: float,
) -> List[Dict[str, Any]]:
    """Every record one pass's calls return; _NotRead when a call fails or the
    answer holds more than the row limit."""
    from core.agents.mcp_tools import MCPFailure, execute_mcp_tool, row_error
    from core.integrations import bindings, entity_facts

    traffic = source.facts["traffic"]
    key = f"{source.server}#traffic"
    limits = entity_facts.DEFAULTS
    records: List[Dict[str, Any]] = []
    for call in calls:
        tool = source.tool_of(call)
        while not entity_facts._take_call(key, limits):
            if time.monotonic() > deadline:
                raise _NotRead("source_failed", "the read's budget ran out")
            await asyncio.sleep(1)
        args = bindings.traffic_args(call, filled)
        if traffic["target"]:
            args[traffic["target"]["arg"]] = filled["target"]
        left = max(0.1, min(CALL_TIMEOUT_S, deadline - time.monotonic()))
        try:
            rows, handled = await execute_mcp_tool(tool, args, left, registry)
            if row_error(rows):
                raise MCPFailure("backend_error", "")
        except MCPFailure as exc:
            # The kind only: a source's error text may echo the query's addresses.
            entity_facts._fail(key, exc.kind, limits)
            raise _NotRead("source_failed", f"{tool} failed ({exc.kind})") from None
        except Exception as exc:  # noqa: BLE001 - a transport error is a failed read
            kind = type(exc).__name__
            entity_facts._fail(key, kind, limits)
            raise _NotRead("source_failed", f"{tool} failed ({kind})") from None
        if not handled:
            raise _NotRead("source_failed", f"{tool} could not be called")
        # An answer without the records list (a query still running) is no read.
        head = rows[0] if isinstance(rows, list) and rows else None
        if not isinstance(bindings._at(head, traffic["rows"]), list):
            raise _NotRead(
                "source_failed", f"{tool} answered with no {traffic['rows']}"
            )
        records += bindings.traffic_records(traffic, rows)
        if len(records) > traffic["limit"]:
            raise _NotRead("cut_off", f"cut off at {traffic['limit']} rows")
    return records


@dataclass
class DayRead:
    state: str  # read | first_pass_only | not_read
    reason: Optional[str] = None
    detail: Optional[str] = None
    totals: Dict[Key, _Total] = field(default_factory=dict)


async def read_day(
    source: Any,
    day: date,
    placer: Placer,
    target: Optional[str],
    registry: Any,
    deadline: float,
) -> DayRead:
    traffic = source.facts["traffic"]
    start = datetime(day.year, day.month, day.day)
    filled: Dict[str, Any] = {
        "from": _iso(start),
        "to": _iso(start + timedelta(days=1) - timedelta(milliseconds=1)),
        # One more than the limit, so a full answer and a cut-off one differ.
        "limit": traffic["limit"] + 1,
        "target": target,
    }
    first_args = {
        **filled,
        "addresses": _crown_addresses(placer.row),
        "ports": sorted(ADMIN_PORTS),
    }
    try:
        first = await _pass(source, traffic["first"], first_args, registry, deadline)
    except _NotRead as exc:
        return DayRead("not_read", exc.reason, exc.detail)
    try:
        second: Optional[List[Dict[str, Any]]] = await _pass(
            source, traffic["second"], filled, registry, deadline
        )
        why = None
    except _NotRead as exc:
        second, why = None, exc
    if not first and second is not None and not second:
        return DayRead("not_read", "no_records", "no network records in the window")
    totals = fold(
        merge(tally(placer, first), None if second is None else tally(placer, second))
    )
    if why is not None:
        return DayRead("first_pass_only", why.reason, why.detail, totals)
    return DayRead("read", totals=totals)


# ---- The store --------------------------------------------------------------


def _due(server: str, days: List[date]) -> Dict[date, Optional[str]]:
    """The days not yet read from ``server``, or not read for a reason worth
    asking again, each with the state stored for it (None for none)."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        rows = session.execute(
            text(
                "SELECT day, state, reason FROM site_traffic_reads "
                "WHERE source = :s AND day = ANY(:days)"
            ),
            {"s": server, "days": days},
        ).all()
    held = {r.day: (r.state, r.reason) for r in rows}
    return {
        d: held[d][0] if d in held else None
        for d in days
        if d not in held or held[d][1] in RETRY
    }


def _store(server: str, day: date, read: DayRead, placer: Placer) -> int:
    """Replace the day's totals and read state for ``server``; the rows written."""
    from core.storage.models import SiteTrafficTotal
    from core.storage.unit_of_work import unit_of_work

    rows = []
    for (a, b, port, outcome, known), t in read.totals.items():
        rows.append(
            SiteTrafficTotal(
                day=day,
                source=server,
                from_end=a,
                to_end=b,
                port=None if port == OTHER else port,
                folded=len(t.ports),
                outcome=outcome,
                direction_known=known,
                connections=t.connections,
                from_machines=len(t.sources),
                to_machines=len(t.destinations),
                first_seen=t.first_seen,
                last_seen=t.last_seen,
                from_fingerprint=placer.fingerprints.get(a),
                to_fingerprint=placer.fingerprints.get(b),
            )
        )
    with unit_of_work() as session:
        params = {"d": day, "s": server}
        session.execute(
            text("DELETE FROM site_traffic_totals WHERE day = :d AND source = :s"),
            params,
        )
        session.add_all(rows)
        session.execute(
            text(
                "INSERT INTO site_traffic_reads (day, source, state, reason, detail, read_at) "
                "VALUES (:d, :s, :state, :reason, :detail, now() AT TIME ZONE 'UTC') "
                "ON CONFLICT (day, source) DO UPDATE SET state = EXCLUDED.state, "
                "reason = EXCLUDED.reason, detail = EXCLUDED.detail, "
                "read_at = EXCLUDED.read_at"
            ),
            {
                **params,
                "state": read.state,
                "reason": read.reason,
                "detail": read.detail,
            },
        )
    return len(rows)


def expire(keep_days: int = KEEP_DAYS) -> int:
    """Remove totals and read states older than ``keep_days``; the rows removed."""
    from core.storage.unit_of_work import unit_of_work

    cutoff = utcnow().date() - timedelta(days=keep_days)
    with unit_of_work() as session:
        n = 0
        for table in ("site_traffic_totals", "site_traffic_reads"):
            n += (
                session.execute(
                    text(f"DELETE FROM {table} WHERE day < :c"), {"c": cutoff}
                ).rowcount
                or 0
            )
    return n


# ---- The run ----------------------------------------------------------------


def closed_days(now: datetime) -> List[date]:
    """The whole UTC days closed for CLOSED_FOR, the latest CATCH_UP_DAYS, oldest first."""
    last = (now - CLOSED_FOR).date() - timedelta(days=1)
    return [last - timedelta(days=i) for i in range(CATCH_UP_DAYS - 1, -1, -1)]


def _plan() -> Tuple[Optional[Dict[str, Any]], List[Any], Dict[str, Any]]:
    """(the applied site, or None when the read skips; the traffic sources; the
    tools a read may not call). Blocking."""
    from core import site
    from core.integrations import entity_facts
    from core.reporting.checks import SITE
    from core.reporting.enablement import disabled_module_ids

    if SITE.id in disabled_module_ids():
        return None, [], {}
    row = site.applied_site(fresh=True)
    items = row.get("items") or {}
    if not site.declared(row) or not (items.get("zones") or items.get("crown_jewels")):
        return None, [], {}
    found, blocked = entity_facts._plan()
    return row, [s for s in found if s.facts.get("traffic")], blocked


def _try_lock():
    from core.storage.connection import get_db_manager

    engine = get_db_manager().engine
    if engine is None:
        return None
    conn = engine.connect()
    try:
        got = conn.execute(
            text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK}
        ).scalar()
        conn.commit()
    except Exception:
        conn.close()
        raise
    if got:
        return conn
    conn.close()
    return None


def _unlock(conn: Any) -> None:
    try:
        conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK})
        conn.commit()
    finally:
        conn.close()


async def _read_source(
    source: Any,
    days: List[date],
    placer: Placer,
    blocked: Dict[str, Any],
    deadline: float,
) -> Dict[str, int]:
    """Read and store each due day of one source; its own failure stays its own."""
    from core.integrations import entity_facts

    out: Dict[str, int] = defaultdict(int)
    due = await asyncio.to_thread(_due, source.server, days)
    if not due:
        return out
    traffic = source.facts["traffic"]
    target, why = None, None
    if traffic["target"]:
        target = await asyncio.to_thread(_network_index, source)
        if not target:
            why = DayRead("not_read", "no_network_index", "no network index named")
    tools = [source.tool_of(c) for c in traffic["first"] + traffic["second"]]
    registry = None
    if why is None and (
        hold := next((blocked[t] for t in tools if t in blocked), None)
    ):
        why = DayRead("not_read", "source_failed", f"not called: {hold[0]}")
    if why is None and (paused := entity_facts._skipped(f"{source.server}#traffic")):
        why = DayRead("not_read", "source_failed", paused)
    if why is None:
        registry, reason = await entity_facts._connect(source.server, deadline)
        if registry is None:
            why = DayRead("not_read", "source_failed", f"not connected ({reason[0]})")
    for day, held in due.items():
        read = why or await read_day(source, day, placer, target, registry, deadline)
        if held == "first_pass_only" and read.state == "not_read":
            continue  # a retry that read less keeps what the first pass kept
        written = await asyncio.to_thread(_store, source.server, day, read, placer)
        out[read.reason or read.state] += 1
        out["rows"] += written
    return out


async def run() -> Optional[Dict[str, Dict[str, int]]]:
    """Read every due day from every traffic source, under the lock; per source,
    days by outcome and rows written. None when skipped or another replica reads."""
    try:
        row, found, blocked = await asyncio.to_thread(_plan)
    except Exception as exc:  # noqa: BLE001 - the next tick asks again
        logger.warning("site traffic not planned: %s", type(exc).__name__)
        return None
    if row is None or not found:
        return None
    conn = await asyncio.to_thread(_try_lock)
    if conn is None:
        return None
    try:
        placer = Placer(row)
        days = closed_days(utcnow())
        deadline = time.monotonic() + BUDGET_S
        results = await asyncio.gather(
            *(_read_source(s, days, placer, blocked, deadline) for s in found),
            return_exceptions=True,
        )
        out: Dict[str, Dict[str, int]] = {}
        for s, r in zip(found, results):
            if isinstance(r, BaseException):
                # One source failing does not stop the others; the type only.
                logger.warning(
                    "site traffic from %s not read: %s", s.server, type(r).__name__
                )
                out[s.server] = {"error": 1}
            else:
                out[s.server] = dict(r)
        return out
    finally:
        await asyncio.to_thread(_unlock, conn)
