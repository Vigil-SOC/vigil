"""Entity facts: what a finding's users, hosts and addresses read as in the
identity providers, EDRs and systems of record bound to answer them.

The single home of the concept (#4741, epic #4719). ``read`` serves unexpired
rows of ``entity_facts`` and fetches the misses from the connected sources
through ``execute_mcp_tool``, inside the limits below; nothing preloads or
prefetches. A source is any tool binding carrying a fact read (#5422,
``core/integrations/bindings.py``), read at read time: its calls, and its fields,
which are the allowlist. Nothing else is stored, and a fact read naming
credentials, auth factors or HR data is refused when it is bound.

Facts inform and nothing branches on them: they go into the triage prompt and
its stored result, never into a gate, ceiling or verdict.

Triage's rows carry no Case (``case_id`` NULL). A run on a Case reads through
``read_keys`` (#4742): it serves that Case's own rows, copies a fresh caseless
row onto the Case before asking a source, and stores what it fetched on the
Case; only a principal that may read the Case reads or writes its rows. The sweep in
``services/daemon/scheduler.py`` calls ``sweep`` to delete expired rows and rows
whose Case closed. One trail entry per read and one per sweep, never per row.

Each read also carries "Declared" rows (#5211): what the applied site revision
(``core/site.py``) declares about every key it names, ``ip:`` keys included. They
come from no source, are never stored or counted, and a key joins the read for
them only when a declared item matched it.

Beside them, each ``host:`` key's KEV results (#5917): what Vigil's KEV store
(``core/reporting/kev_hosts.py``) holds for it per source set up, served by that
store's rules. Like Declared rows they are joined, never stored or counted, absent
from every listing, and never read by a gate or verdict. Hunts' Declared-only
read carries none.

Beside them, each resource key's failing controls (#6150, #6709), read live per
resource from every tool bound to ``failing_controls`` with a ``controls`` part
whose integration is set up, each under its own label, inside the same budget,
call rate and failed-source skip. Joined like KEV rows: never stored or counted,
never read by a gate or verdict, and absent from Hunts' Declared-only read.

An address at a time (#6473): ``read_addresses`` asks every source whose fact
read has an ``at`` part which hosts held an internal address near a time. Live
each time, never stored, counted and paused apart from triage's calls; the
lookup's trail entry keeps it under ``address``, apart from ``sources``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from collections import deque
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from sqlalchemy import text

from core.time import utcnow

logger = logging.getLogger(__name__)

LIMITS_KEY = "entity_facts.limits"
ACTION_READ = "entity_facts.read"
ACTION_SWEEP = "entity_facts.sweep"


@dataclass(frozen=True)
class FactLimits:
    max_keys: int = 10  # entities per read
    calls_per_minute: int = 30  # tool calls per source
    budget_seconds: int = 5  # the whole read, connecting included
    max_rows: int = 10_000  # rows held; the oldest go first at the cap
    ttl_hours: int = 24
    failure_skip_seconds: int = 300  # a source that failed is not asked again


DEFAULTS = FactLimits()
BOUNDS: Dict[str, Tuple[int, int]] = {
    "max_keys": (1, 100),
    "calls_per_minute": (1, 1000),
    "budget_seconds": (1, 60),
    "max_rows": (100, 1_000_000),
    "ttl_hours": (1, 24 * 30),
    "failure_skip_seconds": (0, 3600),
}


def _parse(value: Any) -> FactLimits:
    """The stored value; each field that is not valid reads as its default."""
    if not isinstance(value, dict):
        if value is not None:
            logger.error("%s is not an object; defaults apply", LIMITS_KEY)
        return DEFAULTS
    fields: Dict[str, int] = {}
    for name, (low, high) in BOUNDS.items():
        if name not in value:
            continue
        v = value[name]
        if isinstance(v, int) and not isinstance(v, bool) and low <= v <= high:
            fields[name] = v
        else:
            logger.error(
                "%s.%s=%r is not a whole number from %d to %d; the default applies",
                LIMITS_KEY,
                name,
                v,
                low,
                high,
            )
    return replace(DEFAULTS, **fields)


def read_limits() -> FactLimits:
    """The limits in force, read on each use. Never raises: a failed read is the defaults."""
    from core.storage import config_service

    try:
        return _parse(
            config_service.get_config_service().read_system_config(LIMITS_KEY)
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("%s not read; defaults apply: %s", LIMITS_KEY, exc)
        return DEFAULTS


# ---- Sources: every binding that carries a fact read (#5422) ----


@dataclass(frozen=True)
class Source:
    server: str  # as the MCP catalog names it; rows keep it as ``source``
    label: str  # how the prompt names it, from the fact read
    tool: str  # the bound tool's bare name
    facts: Dict[str, Any]  # the validated fact read (``bindings.fact_read``)
    shipped: bool  # the shipped fact read: reads through a tool nobody classed

    @property
    def kinds(self) -> set:
        return set(self.facts["kinds"])

    def calls(self, kind: str) -> List[Dict[str, Any]]:
        return self.facts["kinds"].get(kind, [])

    def tool_of(self, call: Dict[str, Any]) -> str:
        """The call's catalogue name: a tool of the bound tool's own server."""
        return f"{self.server}_{call['tool'] or self.tool}"

    def tools(self) -> List[str]:
        from core.integrations import bindings

        return [
            f"{self.server}_{t}" for t in bindings.fact_tools(self.facts, self.tool)
        ]


def sources() -> List[Source]:
    """Every server bound now with a fact read, whatever the capability, in
    binding order; the first such tool of a server is its source. Blocking (the
    stored bindings, through their 10 s cache): call off the loop."""
    from core.integrations import bindings

    out: Dict[str, Source] = {}
    for b in bindings.merged().values():
        # A failing-controls tool is read by its own reader (control_sources),
        # a vulnerability record tool by read_vulnerability. A weakness test is
        # never read for facts: its calls are held to test_targets (#7380).
        if (
            not b.facts
            or not b.server
            or b.server in out
            or b.capability in (CONTROLS, VULNERABILITY, bindings.WEAKNESS_TEST)
        ):
            continue
        ship = bindings.shipped().get(b.tool)
        out[b.server] = Source(
            b.server,
            b.facts["label"],
            b.tool[len(b.server) + 1 :],
            b.facts,
            ship is not None and ship.facts == b.facts,
        )
    return list(out.values())


def _plan() -> Tuple[List[Source], Dict[str, "Reason"]]:
    """The sources in force, and each tool a read may not call with why: classed
    reversible or irreversible, or unclassified under a fact read a person wrote."""
    from core.response.ceiling import tool_classes

    found = sources()
    classes = tool_classes([t for s in found for t in s.tools()])
    blocked: Dict[str, Reason] = {}
    for s in found:
        for tool in s.tools():
            effect = classes.get(tool, "read")
            if effect in ("reversible", "irreversible"):
                blocked[tool] = (f"classed_{effect}", f"{tool} is classed {effect}")
            elif effect is None and not s.shipped:
                blocked[tool] = ("unclassified", f"{tool} is not classed")
    return found, blocked


def _clean(facts: Dict[str, Any]) -> Dict[str, Any]:
    """Drop what was left empty."""
    return {k: v for k, v in facts.items() if v not in (None, "", [], {})}


def _not_found(facts: Dict[str, Any]) -> bool:
    return facts.get("found") is False


# ---- Process state: per-source failure skip and call rate (daemon memory) ----

_failed: Dict[str, Tuple[float, str]] = {}  # server -> (skip until, reason)
_calls: Dict[str, Deque[float]] = {}
# Entra and Okta have no separate credential check that a fact read would
# duplicate. A successful read is the real check, written at most once a minute.
_CHECK_ON_READ = frozenset({"azure-ad", "okta"})
_check_marked: Dict[str, float] = {}


def _mark_check(server: str) -> None:
    if server not in _CHECK_ON_READ:
        return
    now = time.monotonic()
    if now - _check_marked.get(server, 0.0) < 60:
        return
    _check_marked[server] = now
    from core.storage.source_health import record_test

    record_test(server, success=True, error=None, check=(True, "Read entity facts"))


def _skipped(server: str) -> Optional[str]:
    until, reason = _failed.get(server, (0.0, ""))
    left = until - time.monotonic()
    return (
        f"skipped for {int(left) + 1}s more after it failed: {reason}"
        if left > 0
        else None
    )


def _fail(server: str, reason: str, limits: FactLimits) -> None:
    _failed[server] = (time.monotonic() + limits.failure_skip_seconds, reason)


def _take_call(server: str, limits: FactLimits) -> bool:
    """Count one call against the per-minute cap; False when it is spent."""
    now = time.monotonic()
    window = _calls.setdefault(server, deque())
    while window and now - window[0] >= 60:
        window.popleft()
    if len(window) >= limits.calls_per_minute:
        return False
    window.append(now)
    return True


# ---- The read ----


@dataclass
class Fact:
    key: str
    value: str  # the entity as the finding spelled it
    source: str
    label: str
    facts: Dict[str, Any]
    fetched_at: datetime  # a Declared row: when its revision was applied

    @property
    def declared(self) -> bool:
        return self.label == DECLARED

    @property
    def kev(self) -> bool:
        """A KEV result from Vigil's store: its read time and age are in its fields."""
        return self.source == KEV_SOURCE

    @property
    def controls(self) -> bool:
        """A live failing-controls read from a bound tool: ``fetched_at`` is its read time."""
        return self.source == CONTROLS

    @property
    def kind(self) -> Optional[str]:
        """What a joined (never stored) row is, as a journal or stored result names it."""
        return "kev" if self.kev else CONTROLS if self.controls else None

    def age(self, now: datetime) -> str:
        minutes = max(0, int((now - self.fetched_at).total_seconds() // 60))
        if minutes < 60:
            return f"{minutes}m"
        return f"{minutes // 60}h{minutes % 60:02d}m"


@dataclass
class FactRead:
    facts: List[Fact] = field(default_factory=list)
    unavailable: Dict[str, str] = field(default_factory=dict)  # label -> reason
    counts: Dict[str, Dict[str, int]] = field(default_factory=dict)
    keys: List[str] = field(default_factory=list)
    dropped: int = 0  # keys past max_keys
    # A lookup's read (#6473): the store and trail entry it left for the caller
    # to finish, so the lookup's address part joins the one entry.
    pending: Optional[Tuple[Any, ...]] = None

    def fields(self) -> Dict[str, str]:
        """Each fact field by the name a KNOWN line cites, e.g. "Entra: alice@x title".
        The value leads with the entity, so a fact naming it checks out."""
        out: Dict[str, str] = {}
        for fact in self.facts:
            for name, value in fact.facts.items():
                shown = ", ".join(map(str, value)) if isinstance(value, list) else value
                cited = field_name(fact.label, fact.value, name)
                # Two Declared items on one entity share field names: keep both.
                held = out.get(cited) if fact.declared else None
                out[cited] = f"{held}; {shown}" if held else f"{fact.value}: {shown}"
        return out

    def journaled(self) -> Dict[str, Any]:
        """The read as a run journals it (#4742): rows as read, no ages, so a
        replay renders the same bytes. ``fetched_at`` is UTC."""
        return {
            "keys": list(self.keys),
            "facts": [
                {
                    "entity": f.key,
                    "value": f.value,
                    "source": f.label,
                    "fetched_at": f.fetched_at.isoformat() + "Z",
                    **({"kind": f.kind} if f.kind else {}),
                    "fields": f.facts,
                }
                for f in self.facts
            ],
            "sources_unavailable": dict(self.unavailable),
            "dropped_keys": self.dropped,
        }

    def stored(self, now: datetime) -> Dict[str, Any]:
        """What triage was shown, kept on its result."""
        return {
            "facts": [
                {
                    "entity": f.key,
                    "source": f.label,
                    "fetched_at": f.fetched_at.isoformat(),
                    **({"kind": f.kind} if f.kind else {}),
                    **({} if f.declared or f.kev else {"age": f.age(now)}),
                    "fields": f.facts,
                }
                for f in self.facts
            ],
            "unavailable": dict(self.unavailable),
            "dropped_keys": self.dropped,
        }


def field_name(label: str, value: str, name: str) -> str:
    from core.llm.security import alert_text

    # A citation is split on "," and closed by "]": neither may be in a name.
    value = alert_text(value)
    for ch in "[],;":
        value = value.replace(ch, " ")
    return f"{label}: {' '.join(value.split())} {name}"


def candidates(
    finding: Dict[str, Any], kinds: Optional[set] = None
) -> List[Tuple[str, str]]:
    """(Entity Key, value as spelled) for the finding's entities of ``kinds``
    (None: every kind), in order."""
    from core.memory.entity_keys import entity_context_candidates, entity_key

    out, seen = [], set()
    for kind, value in entity_context_candidates(finding):
        key = entity_key(kind, value)
        if (kinds is None or kind in kinds) and key and key not in seen:
            seen.add(key)
            out.append((key, value.strip()))
    return out


Row = Tuple[Dict, datetime, datetime]  # facts, fetched_at, expires_at


def _load(
    pairs: List[Tuple[str, str]], now: datetime, case_id: Optional[str] = None
) -> Dict[Tuple[str, str], Row]:
    """Unexpired rows of ``case_id`` (None: triage's) for (key, source), counting
    each served row's hit."""
    if not pairs:
        return {}
    from core.storage.unit_of_work import unit_of_work

    keys = sorted({k for k, _ in pairs})
    with unit_of_work() as session:
        rows = session.execute(
            text("""
                UPDATE public.entity_facts SET hit_count = hit_count + 1
                WHERE COALESCE(case_id, '') = :case AND expires_at > :now
                  AND entity_key = ANY(:keys)
                RETURNING entity_key, source, facts, fetched_at, expires_at
            """),
            {"now": now, "keys": keys, "case": case_id or ""},
        ).all()
    wanted = set(pairs)
    return {(k, s): (f, at, ex) for k, s, f, at, ex in rows if (k, s) in wanted}


StoredRow = Tuple[str, str, Dict, datetime, Optional[datetime]]
# Key read, source, the keys its row links it to, and whether the read was whole.
Stated = Tuple[str, str, List[str], bool]


def _store(
    rows: List[StoredRow], limits: FactLimits, case_id: Optional[str] = None
) -> int:
    """Upsert the rows on ``case_id`` (None: triage's), then evict the oldest past
    the cap. A row with no expiry expires a TTL after it was fetched. Evicted count."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        for key, source, facts, at, expires in rows:
            session.execute(
                text("""
                    INSERT INTO public.entity_facts
                        (entity_key, source, case_id, facts, fetched_at, expires_at)
                    VALUES (:key, :source, :case, CAST(:facts AS jsonb), :at, :expires)
                    ON CONFLICT (entity_key, source, COALESCE(case_id, ''))
                    DO UPDATE SET facts = EXCLUDED.facts, fetched_at = EXCLUDED.fetched_at,
                        expires_at = EXCLUDED.expires_at, hit_count = 0
                """),
                {
                    "key": key,
                    "source": source,
                    "case": case_id,
                    "facts": json.dumps(facts, default=str),
                    "at": at,
                    "expires": expires or at + timedelta(hours=limits.ttl_hours),
                },
            )
    # Its own transaction: an eviction that fails must not undo the upserts.
    with unit_of_work() as session:
        return (
            session.execute(
                text("""
                DELETE FROM public.entity_facts WHERE id IN (
                    SELECT id FROM public.entity_facts
                    ORDER BY fetched_at DESC, id DESC OFFSET :cap)
            """),
                {"cap": limits.max_rows},
            ).rowcount
            or 0
        )


def _audit(
    action: str, payload: Dict[str, Any], keys: Optional[List[str]] = None
) -> None:
    """One trail entry. Keys name people, so they sit in the erasable ``personal``
    column, not the hashed payload."""
    from core.auth import trail_events

    try:
        trail_events.safety(
            action,
            beside={"personal": {"entity_keys": keys}} if keys else None,
            object="entity_facts",
            **payload,
        )
    except Exception:  # noqa: BLE001 - the read stands without its entry
        logger.exception("%s not recorded on the audit trail", action)


# A reason is (kind, text): the kind goes on the trail, whose payload is hashed and
# never erased; the text, which can quote a source's error, goes only to the prompt.
Reason = Tuple[str, str]
_registry: Optional[Any] = None
_connecting: Dict[str, "asyncio.Task[bool]"] = {}
_background: set = set()  # tasks kept alive until they finish


def _spawn(coro: Any) -> "asyncio.Task[Any]":
    task = asyncio.ensure_future(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)
    return task


def _left(deadline: float) -> float:
    return max(0.0, deadline - time.monotonic())


async def _connect(server: str, deadline: float) -> Tuple[Optional[Any], Reason]:
    """(registry, ("", "")) once ``server`` is connected, else (None, reason)."""
    global _registry
    from core.integrations.mcp.client import process_mcp_client
    from core.integrations.mcp.registry import MCPRegistry, refresh_from_client

    client = process_mcp_client()
    if client is None:
        return None, ("no_client", "no MCP client in this process")
    if server not in client.mcp_service.servers:
        return None, ("not_configured", "not in the MCP catalog")
    if not client.mcp_service.is_server_enabled(server):
        return None, ("not_enabled", "not enabled")
    # Shielded: a cold start that outlasts this read finishes for the next one
    # rather than being torn down half-spawned.
    task = _connecting.get(server)
    if task is None or task.done():
        task = _spawn(client.connect_to_server(server))
        _connecting[server] = task
    try:
        on = await asyncio.wait_for(asyncio.shield(task), timeout=_left(deadline))
    except asyncio.TimeoutError:
        return None, ("timeout", "still connecting when the read's budget ran out")
    if not on:
        return None, (
            "connect_failed",
            client.last_errors.get(server) or "not connected",
        )
    if _registry is None:
        _registry = MCPRegistry()
    refresh_from_client(_registry)
    return _registry, ("", "")


class ListStop(Exception):
    """Why a listing stopped. Names a tool or a cause, never a record."""


# Reasons safe to show: none carries a URL, an error body or a record.
_LIST_SAFE = ("not_configured", "not_enabled", "no_client", "timeout")


async def list_pages(source: Source, blocked: Dict[str, "Reason"], deadline: float):
    """Each page of ``source``'s listing part (#5426) as (first page of its call,
    records, the total the answer states or None). The class check is ``_plan``'s,
    made at each call; pages are not charged to ``calls_per_minute``, which
    guards triage. Raises ListStop."""
    from core.agents.mcp_tools import MCPFailure, execute_mcp_tool, row_error
    from core.integrations import bindings

    listing = source.facts["list"]
    tools = [
        f"{source.server}_{t}" for t in bindings.list_tools(source.facts, source.tool)
    ]
    if why := next((blocked[t] for t in tools if t in blocked), None):
        raise ListStop(why[1])
    registry, reason = await _connect(source.server, deadline)
    if registry is None:
        raise ListStop(reason[1] if reason[0] in _LIST_SAFE else "could not connect")
    missing = [t for t in tools if t not in set(registry.get_tool_names())]
    if missing:
        raise ListStop(f"does not offer {', '.join(missing)}")
    page = listing["page"]
    for call in listing["calls"]:
        tool = f"{source.server}_{call['tool'] or source.tool}"
        offset = 0
        while True:
            if not _left(deadline):
                raise ListStop("the read's budget ran out")
            args = {**call["args"], page["limit"]: page["size"], page["offset"]: offset}
            try:
                rows, handled = await execute_mcp_tool(
                    tool, args, max(0.1, _left(deadline)), registry
                )
                if row_error(rows):
                    raise MCPFailure("backend_error", "")
            except MCPFailure as exc:
                raise ListStop(f"{tool} failed ({exc.kind})") from None
            if not handled:
                raise ListStop(f"{tool} could not be called")
            head = rows[0] if rows and isinstance(rows[0], dict) else {}
            if listing["rows"] not in head:
                raise ListStop(f"{tool} answered with no {listing['rows']}")
            records = bindings.fact_records(listing, rows)
            total = bindings._at(head, listing["total"]) if listing["total"] else None
            total = (
                total
                if isinstance(total, int) and not isinstance(total, bool)
                else None
            )
            yield offset == 0, records, total
            offset += len(records)
            # With a stated total, page to it (a server may serve fewer than
            # asked); without one, a short page is the last.
            if not records or (
                offset >= total if total is not None else len(records) < page["size"]
            ):
                break


def _refused(detail: str) -> bool:
    """A source turning down this one entity (a malformed name), not failing."""
    lowered = detail.lower()
    return bool(re.search(r"\b(400|422)\b", lowered)) or "bad request" in lowered


async def _fetch_one(
    source: Source,
    kind: str,
    usable: set,
    registry: Any,
    value: str,
    limits: FactLimits,
    deadline: float,
) -> Tuple[Optional[Dict[str, Any]], Optional[Reason], bool, bool]:
    """(facts, reason, source failed, whole) for one entity, by its kind's calls;
    whole is False when an optional call failed or could not be called."""
    from core.agents.mcp_tools import MCPFailure, execute_mcp_tool, row_error
    from core.integrations import bindings

    facts: Dict[str, Any] = {}
    found: Optional[bool] = None  # None until a call that decides it answers
    read = False
    whole = True
    for call in source.calls(kind):
        tool = source.tool_of(call)
        # A while_none call only while nothing is found; any other not after.
        if (found is True) if call["while_none"] else (found is False):
            continue
        if tool not in usable:
            whole = False
            continue  # an optional call's tool missing or not to be called
        if not _take_call(source.server, limits):
            return (
                None,
                ("rate_limited", f"over {limits.calls_per_minute} calls a minute"),
                False,
                False,
            )
        try:
            rows, handled = await execute_mcp_tool(
                tool,
                bindings.fact_args(call, value),
                max(0.1, _left(deadline)),
                registry,
            )
            error = row_error(rows)
            if error:
                raise MCPFailure("backend_error", error[:200])
        except MCPFailure as exc:
            if call["optional"]:
                whole = False
                continue
            if "not found" in exc.detail.lower() or "404" in exc.detail:
                # A missing entity, not a credential that worked. A token
                # request that failed with HTTP 404 lands here too, so this
                # branch does not mark the integration healthy.
                found = False
                continue
            if _refused(exc.detail):
                return None, ("entity_refused", exc.detail[:200]), False, False
            return None, (exc.kind, exc.detail[:200]), True, False
        records = bindings.fact_records(call, rows or [])
        if not call["optional"]:
            found = not bindings.found_none(records)
        elif call["while_none"] and not bindings.found_none(records):
            found = True  # a fallback lookup that found the entity (#5565)
        if found is not False:
            facts.update(bindings.fact_fields(call, records))
        if handled:
            read = True
    if read:
        _mark_check(source.server)
    facts = {"found": False} if found is False else _clean(facts)
    return facts, None, False, whole


async def _fetch(
    source: Source,
    items: List[Tuple[str, str]],
    blocked: Dict[str, Reason],
    limits: FactLimits,
    deadline: float,
    out: Dict[Tuple[str, str], Dict[str, Any]],
    missed: Dict[Tuple[str, str], Reason],
    partial: Optional[set] = None,
) -> Optional[Reason]:
    """Fetch ``items`` from ``source`` into ``out``, each entity at once. Returns
    why the source as a whole could not answer; an entity it refused alone goes
    into ``missed``. A tool in ``blocked`` is never called."""
    calls = [
        c for k in {key.split(":", 1)[0] for key, _ in items} for c in source.calls(k)
    ]
    needed = list(dict.fromkeys(source.tool_of(c) for c in calls if not c["optional"]))
    if why := next((blocked[t] for t in needed if t in blocked), None):
        return why
    if reason := _skipped(source.server):
        return ("skipped", reason)
    registry, reason = await _connect(source.server, deadline)
    if registry is None:
        if reason[0] not in ("not_enabled", "not_configured", "no_client"):
            _fail(source.server, reason[1], limits)
        return reason
    offered = set(registry.get_tool_names())
    missing = [t for t in needed if t not in offered]
    if missing:
        return ("no_tool", f"does not offer {', '.join(missing)}")
    usable = offered - set(blocked)

    async def one(key: str, value: str) -> Optional[Reason]:
        facts, why, failed, whole = await _fetch_one(
            source, key.split(":", 1)[0], usable, registry, value, limits, deadline
        )
        if facts is not None:
            out[(key, source.server)] = facts
            if not whole and partial is not None:
                partial.add((key, source.server))
        elif failed:
            return why
        elif why:
            missed[(key, source.server)] = why
        return None

    failures = [r for r in await asyncio.gather(*(one(k, v) for k, v in items)) if r]
    if failures:
        _fail(source.server, failures[0][1], limits)
        return failures[0]
    return None


async def read(finding: Dict[str, Any]) -> FactRead:
    """The facts for a finding's entities of the kinds some source answers. Never
    raises and never waits past the budget: whatever a source has not answered by
    then is unavailable."""
    return await _guarded(
        lambda: candidates(finding),
        lambda: candidates(finding),
        {"finding_id": finding.get("finding_id")},
        None,
    )


def key_pairs(keys: List[str], kinds: Optional[set] = None) -> List[Tuple[str, str]]:
    """(Entity Key, value) for the keys of ``kinds`` (None: every kind), in order.
    The value is the part after ``type:``, as the key spells it."""
    out, seen = [], set()
    for key in keys:
        kind, _, value = str(key).partition(":")
        if (kinds is None or kind in kinds) and value.strip() and key not in seen:
            seen.add(key)
            out.append((key, value.strip()))
    return out


class CaseUnreadable(Exception):
    """The caller may not read the Case the read names, or there is no such Case."""


def _case_refusal(case_id: str) -> Optional[str]:
    """Why the bound caller may not read ``case_id``'s rows, or None. A run's
    person reads as that person; a run with none as the case loaders read it."""
    from core.auth.tool_principal import current_claims
    from core.storage import case_read_hook
    from core.storage.models import Case
    from core.storage.unit_of_work import unit_of_work

    claims = current_claims()
    with unit_of_work() as session:
        case = session.get(Case, case_id)
        if case is None:
            return f"case {case_id} not found"
        allowed = (
            case_read_hook.may_read_as(case, claims.person_id)
            if claims is not None and claims.person_id
            else case_read_hook.may_read(case)
        )
    return None if allowed else f"this run may not read case {case_id}"


async def read_keys(
    keys: List[str],
    case_id: Optional[str] = None,
    declared_only: bool = False,
    defer: bool = False,
) -> FactRead:
    """The facts for a run's trigger Entity Keys, on ``case_id``'s rows when it
    names one. Raises CaseUnreadable when the caller may not read that Case,
    and never falls back to triage's rows; otherwise as ``read``.
    ``declared_only`` (a hunt's read): the Declared rows alone, no source asked,
    nothing loaded, stored or put on the trail. ``defer`` (a lookup): the store
    and trail entry are left on ``pending`` for ``finish_lookup``."""
    if declared_only:
        return await _guarded(lambda: [], lambda: key_pairs(keys), {}, None, True)
    if case_id and (why := await asyncio.to_thread(_case_refusal, case_id)):
        raise CaseUnreadable(why)
    return await _guarded(
        lambda: key_pairs(keys),
        lambda: key_pairs(keys),
        {"case_id": case_id},
        case_id,
        defer=defer,
    )


async def _guarded(
    asked: Callable[[], List[Tuple[str, str]]],
    every: Callable[[], List[Tuple[str, str]]],
    entry: Dict[str, Any],
    case_id: Optional[str],
    declared_only: bool = False,
    defer: bool = False,
) -> FactRead:
    result = FactRead()
    started = time.monotonic()
    # Beside the source read, not after it, so they share one wait.
    declared = asyncio.ensure_future(asyncio.to_thread(lambda: declared_rows(every())))
    kev = (
        None
        if declared_only
        else asyncio.ensure_future(asyncio.to_thread(lambda: kev_rows(every())))
    )
    controls = (
        None
        if declared_only
        else asyncio.ensure_future(
            controls_rows(every(), started + DEFAULTS.budget_seconds)
        )
    )
    if not declared_only:
        try:
            await _read(asked(), result, entry, case_id, defer)
        except Exception as exc:  # noqa: BLE001 - the reader answers with what was read
            logger.exception("entity facts not read")
            result.unavailable["entity facts"] = f"{type(exc).__name__}: {exc}"
    try:
        rows = await asyncio.wait_for(
            declared, _left(started + DEFAULTS.budget_seconds) or 0.1
        )
    except Exception as exc:  # noqa: BLE001 - the source rows stand without them
        logger.warning("declared site rows not read: %s", type(exc).__name__)
        rows = []
    if kev is not None:
        try:
            found, over = await asyncio.wait_for(
                kev, _left(started + DEFAULTS.budget_seconds) or 0.1
            )
            # Hosts the source read asked: only those, its dropped count covers
            # the rest. None asked: the first max_keys, the rest counted here.
            asked_hosts = {k for k in result.keys if _kind(k) == "host"}
            if asked_hosts:
                found = [f for f in found if f.key in asked_hosts]
            else:
                result.dropped += over
            rows = rows + found
        except Exception as exc:  # noqa: BLE001 - the source rows stand without them
            # The type only: a message could carry a host name or CVE ID.
            logger.warning("KEV results not read: %s", type(exc).__name__)
    if controls is not None:
        try:
            # Each tool keeps to the budget itself: the slack lets it say so.
            found, over = await asyncio.wait_for(
                controls, _left(started + DEFAULTS.budget_seconds) + 1
            )
            result.dropped += over
            rows = rows + found
        except Exception as exc:  # noqa: BLE001 - the source rows stand without them
            # The type only: a message could carry a resource name.
            logger.warning("failing controls not read: %s", type(exc).__name__)
    result.facts.extend(rows)
    # A host no source answers still gets a section for these rows.
    result.keys.extend(dict.fromkeys(f.key for f in rows if f.key not in result.keys))
    return result


# ---- KEV results: Vigil's per-host store (#5917) ----

KEV_SOURCE = "kev"


def kev_rows(pairs: List[Tuple[str, str]]) -> Tuple[List[Fact], int]:
    """One row per host key (the first ``max_keys``), source set up and matched
    store host, and how many host keys were past the cap. The serve rules and
    their words are ``kev_hosts``'. Blocking: call off the loop."""
    from core.reporting import kev_hosts

    hosts = [p for p in pairs if _kind(p[0]) == "host"]
    cap = read_limits().max_keys
    return [
        Fact(r["key"], r["value"], KEV_SOURCE, r["label"], r["fields"], r["at"])
        for r in kev_hosts.host_results(hosts[:cap])
    ], max(0, len(hosts) - cap)


# ---- Failing controls: every tool bound to failing_controls (#6150, #6709) ----

CONTROLS = "failing_controls"  # a row's kind and source; its label is the tool's
SHOWN = 10  # controls per resource


@dataclass(frozen=True)
class ControlsSource:
    tool: str  # the bound tool's catalogue name
    server: str  # as the MCP catalog names it, or "vigil" for Vigil's own
    label: str  # the fact read's label: how a row and a weak point name it
    part: Dict[str, Any]  # the validated controls part (``bindings.fact_read``)
    shipped: bool  # the shipped fact read: reads through a tool nobody classed

    @property
    def key(self) -> str:
        """What the call rate and failed-source skip count under."""
        from core.integrations.bindings import VIGIL

        return self.tool if self.server == VIGIL else self.server

    def tool_of(self, which: str) -> str:
        """The catalogue name of the list or one call's tool."""
        from core.integrations.bindings import catalogue_name

        bare = self.part[which]["tool"]
        return self.tool if bare is None else catalogue_name(self.server, bare)


@dataclass
class ControlsRead:
    rows: List[Dict[str, str]]  # at most SHOWN, worst first
    more: int  # rows past SHOWN
    paged: bool  # the tool held a further page this read did not take
    said: Dict[str, Any]  # what the answer said of itself (part's said paths)


def control_sources() -> List[ControlsSource]:
    """Every tool bound to failing_controls with a controls part, in binding
    order. Blocking (the stored bindings): call off the loop."""
    from core.integrations import bindings

    out = []
    for b in bindings.tools_for(CONTROLS):
        part = (b.facts or {}).get("controls")
        if b.facts and part and b.server:
            ship = bindings.shipped().get(b.tool)
            same = ship is not None and ship.facts == b.facts
            out.append(ControlsSource(b.tool, b.server, b.facts["label"], part, same))
    return out


def _config_field(server: str, name: str) -> Optional[str]:
    """One field of the integration behind ``server``, so no secret is read for
    it; None when unset or unread. Blocking."""
    from core.integrations._base.config import resolve_fields
    from core.integrations._base.descriptor import iter_descriptors

    try:
        for d in iter_descriptors():
            if server in d.mcp_server_names:
                value = resolve_fields(d.id, [name]).get(name)
                return str(value) if value else None
    except Exception as exc:  # noqa: BLE001 - the stated default stands
        logger.warning("%s config not read: %s", server, type(exc).__name__)
    return None


async def _controls_call(
    src: ControlsSource, tool: str, args: Dict[str, Any], timeout: float, registry
) -> List[Any]:
    """One call's rows. Vigil's own tool runs in this process as an unattended
    read; any other through its server. Raises MCPFailure."""
    from core.agents.mcp_tools import (
        TIMEOUT,
        UNAVAILABLE,
        UNDETERMINED,
        MCPFailure,
        execute_mcp_tool,
        rows_from,
    )
    from core.integrations.bindings import VIGIL

    if src.server == VIGIL:
        from core.auth.tool_principal import CONTROLS_READ, bound_claims
        from core.integrations.mcp import in_process

        with bound_claims(CONTROLS_READ):
            result = await in_process.call_tool(tool, args, timeout=max(0.1, timeout))
        if result.get("error"):
            if result.get("observed") == "timeout":
                raise MCPFailure(TIMEOUT, "")
            typed = result.get("structuredContent") or {}
            raise MCPFailure(
                typed.get("kind") or UNDETERMINED, str(typed.get("detail") or "")
            )
        return rows_from(result)
    rows, handled = await execute_mcp_tool(tool, args, max(0.1, timeout), registry)
    if not handled:
        raise MCPFailure(UNAVAILABLE, "")
    return rows if isinstance(rows, list) else []


def controls_words(label: str) -> Dict[str, str]:
    """Vigil's reasons for a controls read not made, in the tool's own label."""
    return {
        "timeout": f"{label} did not answer in time",
        "rate": f"{label} is limiting reads, or Vigil's call limit for it is spent",
        "off": f"{label} is not set up or not switched on",
    }


def _controls_prep(src: ControlsSource, which: str) -> Tuple[Any, Any, Any]:
    """The limits, the call's tool class and the scope value a read needs from
    the store. Blocking."""
    from core.response.ceiling import tool_classes

    tool = src.tool_of(which)
    scope = src.part["scope"]
    held = scope and scope["config"] and _config_field(src.server, scope["config"])
    return (
        read_limits(),
        tool_classes([tool]).get(tool, "read"),
        held or (scope and scope["default"]) or None,
    )


async def read_controls(
    src: ControlsSource,
    values: List[str],
    deadline: float,
    control: Optional[str] = None,
    prep: Optional[Tuple[Any, Any, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Each value's ControlsRead, or NotRead with Vigil's reason, read through
    ``src`` inside its call rate and failed-source skip; None when its
    integration is not set up or switched on, so it is no source (D7). A value
    whose only * is last is read by prefix, by a part with prefix true only.
    ``control`` reads that one control (the part's one call). A failed call
    puts the source on the skip and ends the pass. Never raises."""
    from core.agents.mcp_tools import TIMEOUT, MCPFailure, row_error
    from core.integrations import bindings
    from core.integrations.kev_rows import NotRead

    words = controls_words(src.label)
    which = "one" if control else "list"
    tool = src.tool_of(which)
    part = src.part

    def every(why: str) -> Dict[str, Any]:
        return {v: NotRead(why) for v in values}

    try:
        limits, effect, scoped = prep or await asyncio.to_thread(
            _controls_prep, src, which
        )
        if effect in ("reversible", "irreversible"):
            return every(f"{tool} is classed {effect}")
        if effect is None and not src.shipped:
            return every(f"{tool} is not classed")
        if held := _skipped(src.key):
            return every(held)
        registry = None
        if src.server != bindings.VIGIL:
            registry, reason = await _connect(src.server, deadline)
            if registry is None:
                if reason[0] in ("not_configured", "not_enabled", "no_client"):
                    return None
                _fail(src.key, reason[1], limits)
                return every(
                    reason[1] if reason[0] in _LIST_SAFE else "could not connect"
                )
            if tool not in set(registry.get_tool_names()):
                return every(f"{src.label} does not offer {tool}")
        out: Dict[str, Any] = {}
        stopped: Optional[NotRead] = None
        for value in values:
            prefix = value.endswith("*")
            if stopped is not None:
                out[value] = stopped
                continue
            if prefix and not part["prefix"]:
                out[value] = NotRead(f"{src.label} takes no pattern")
                continue
            if not _left(deadline):
                out[value] = NotRead(words["timeout"])
                continue
            if not _take_call(src.key, limits):
                out[value] = NotRead(words["rate"])
                continue
            args = bindings.controls_args(part[which], value, control)
            if scoped and part["scope"]["arg"] not in args:
                args[part["scope"]["arg"]] = scoped
            try:
                rows = await _controls_call(src, tool, args, _left(deadline), registry)
            except MCPFailure as exc:
                why = (
                    words["timeout"]
                    if exc.kind == TIMEOUT
                    else (
                        exc.detail[:200]
                        if src.server == bindings.VIGIL and exc.detail
                        else f"{tool} failed ({exc.kind})"
                    )
                )
                stopped = out[value] = NotRead(why)
                _fail(src.key, why, limits)
                continue
            # What the answer says of itself: text where text is meant.
            said = {
                k: v
                for k, v in bindings.controls_said(part, rows).items()
                if k in ("set_up", "paged", "more") or isinstance(v, str)
            }
            if said.get("set_up") is False:
                return None
            if error := row_error(rows):
                out[value] = NotRead(
                    error[:200]
                    if src.server == bindings.VIGIL
                    else f"{tool} answered with an error"
                )
                continue
            records = bindings.controls_records(part, rows)
            stem = value[:-1] if prefix else value
            for r in records:
                r["resource"] = r["resource"] or value
            # A literal read keeps its own resource; a prefix read every one under it.
            records = [
                r
                for r in records
                if (
                    r["resource"].startswith(stem) if prefix else r["resource"] == value
                )
            ]
            records.sort(
                key=lambda r: (
                    bindings.severity_rank(r["severity"]),
                    r["resource"],
                    r["id"],
                )
            )
            stated = said.get("more")
            more = (
                max(0, stated)
                if isinstance(stated, int) and not isinstance(stated, bool)
                else 0
            )
            out[value] = ControlsRead(
                records[:SHOWN],
                more + max(0, len(records) - SHOWN),
                said.get("paged") is True,
                said,
            )
        return out
    except Exception as exc:  # noqa: BLE001 - said as not checked, never as none
        logger.warning("%s controls not read: %s", src.label, type(exc).__name__)
        return every(f"could not be read: {type(exc).__name__}")


def read_controls_blocking(
    src: ControlsSource,
    values: List[str],
    timeout: float,
    loop: Optional[asyncio.AbstractEventLoop] = None,
    control: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """``read_controls`` from a thread. Vigil's own tool runs on a loop of this
    thread's own; any other on ``loop``, where the MCP client lives, with what
    it needs from the store read here first, so it waits on no pool thread."""
    from core.integrations.bindings import VIGIL

    deadline = time.monotonic() + timeout
    if loop is None or src.server == VIGIL:
        return asyncio.run(read_controls(src, values, deadline, control))
    prep = _controls_prep(src, "one" if control else "list")
    future = asyncio.run_coroutine_threadsafe(
        read_controls(src, values, deadline, control, prep), loop
    )
    try:
        return future.result(timeout + 5)
    except TimeoutError:
        future.cancel()
        raise


def _controls_fact(
    src: ControlsSource, key: str, value: str, read: Any, now: datetime
) -> Fact:
    """One resource's row: its ranked controls, or "not checked" with Vigil's reason."""
    unverified = src.part["unverified"]
    if isinstance(read, ControlsRead):
        n = len(read.rows)
        covers = read.said.get("covers")
        scope = f" ({covers})" if covers else ""
        remedy = read.said.get("remediation") or "remediation"
        fields = {
            "failing_controls": (
                f"{n} failing control{'' if n == 1 else 's'}{scope}"
                if n
                else f"no failing controls{scope}"
            ),
            "controls": [
                f"{c['id'] or 'no control ID'} ({c['severity'] or 'no severity'}): "
                f"{c['title']}"
                + (
                    f"; {remedy}: {c['remediation_url']}"
                    if c["remediation_url"]
                    else ""
                )
                for c in read.rows
            ],
            "not_shown": (
                f"{'and at least' if read.paged else 'and'} {read.more} more not shown"
                if read.more
                else (
                    "and more on a further page this read did not take"
                    if read.paged
                    else None
                )
            ),
            "unverified": unverified,
        }
    else:
        fields = {
            "failing_controls": f"not checked: {read.reason}",
            "unverified": unverified,
        }
    return Fact(key, value, CONTROLS, src.label, _clean(fields), now)


async def controls_rows(
    pairs: List[Tuple[str, str]], deadline: float
) -> Tuple[List[Fact], int]:
    """One row per (bound controls tool, key of a kind it reads), the first
    ``max_keys`` such keys, and how many were past the cap. A tool whose
    integration is not set up gives no rows; one that outruns ``deadline``
    reads "did not answer in time" and is skipped a while."""
    from core.integrations.kev_rows import NotRead

    found = await asyncio.to_thread(control_sources)
    limits = await asyncio.to_thread(read_limits)
    past: set = set()

    async def one(src: ControlsSource) -> List[Fact]:
        # A key spelling a pattern is never read as one here.
        keys = [
            p for p in pairs if _kind(p[0]) in src.part["kinds"] and "*" not in p[1]
        ]
        asked = keys[: limits.max_keys]
        past.update(k for k, _ in keys[limits.max_keys :])
        if not asked:
            return []
        try:
            reads = await asyncio.wait_for(
                read_controls(src, [v for _, v in asked], deadline),
                _left(deadline) or 0.1,
            )
        except asyncio.TimeoutError:
            why = controls_words(src.label)["timeout"]
            _fail(src.key, why, limits)
            reads = {v: NotRead(why) for _, v in asked}
        if reads is None:
            return []
        now = utcnow()
        return [_controls_fact(src, k, v, reads[v], now) for k, v in asked]

    rows = await asyncio.gather(*(one(s) for s in found))
    return [f for r in rows for f in r], len(past)


# ---- The vulnerability record: every tool bound to vulnerability_record (#7371) ----

VULNERABILITY = "vulnerability_record"
VULN_NOT_SET_UP = "the vulnerability lookup is not set up"
NOT_STATED = "not stated"
# What one answer may carry, so a long reference list cannot flood a prompt.
VULN_TEXT_CHARS = 1500
VULN_LIST_SHOWN = 15
VULN_ITEM_CHARS = 300
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class NotACve(ValueError):
    """The value is not a CVE ID; the message says so."""


def cve_id(value: Any) -> str:
    """``value`` as a CVE ID, upper-cased, or NotACve."""
    cve = str(value or "").strip().upper()
    if not _CVE.match(cve):
        raise NotACve(
            f"{str(value)[:40]!r} is not a CVE ID (CVE-YYYY-NNNN); the "
            "vulnerability record reads CVE IDs only, not GHSA, EUVD or free text"
        )
    return cve


def vulnerability_sources() -> List[ControlsSource]:
    """Every outside tool bound to vulnerability_record with a vulnerability
    part, in binding order. Blocking (the stored bindings): call off the loop."""
    from core.integrations import bindings

    out = []
    for b in bindings.tools_for(VULNERABILITY):
        part = (b.facts or {}).get("vulnerability")
        if part and b.server and b.server != bindings.VIGIL:
            ship = bindings.shipped().get(b.tool)
            same = ship is not None and ship.facts == b.facts
            out.append(ControlsSource(b.tool, b.server, b.facts["label"], part, same))
    return out


def _vuln_tool(src: ControlsSource, call: Dict[str, Any]) -> str:
    from core.integrations.bindings import catalogue_name

    return (
        src.tool if call["tool"] is None else catalogue_name(src.server, call["tool"])
    )


def _vuln_prep() -> Tuple[List[ControlsSource], FactLimits, Dict[str, Any]]:
    """The sources, the limits and every call's tool class. Blocking."""
    from core.response.ceiling import tool_classes

    found = vulnerability_sources()
    tools = [_vuln_tool(s, c) for s in found for c in s.part["calls"]]
    return found, read_limits(), tool_classes(tools)


def _bounded(value: Any) -> Any:
    """A field's value cut to size, saying how much was left out."""

    def cut(text: Any, size: int) -> Any:
        return (
            text
            if not isinstance(text, str) or len(text) <= size
            else f"{text[:size]}… ({len(text) - size} characters not shown)"
        )

    if isinstance(value, list):
        shown = [cut(v, VULN_ITEM_CHARS) for v in value[:VULN_LIST_SHOWN]]
        more = len(value) - VULN_LIST_SHOWN
        return shown + ([f"and {more} more not shown"] if more > 0 else [])
    return cut(value, VULN_TEXT_CHARS)


async def _read_vulnerability_at(
    src: ControlsSource,
    cve: str,
    limits: FactLimits,
    classes: Dict[str, Any],
    deadline: float,
) -> Optional[Dict[str, Any]]:
    """One source's entry for ``cve``; None when its integration is not set up
    or switched on, so it is no source. Never raises; a reason never quotes the
    server."""
    from core.agents.mcp_tools import (
        TIMEOUT,
        UNAVAILABLE,
        MCPFailure,
        execute_mcp_tool,
        row_error,
    )
    from core.integrations import bindings

    words = controls_words(src.label)
    entry: Dict[str, Any] = {"label": src.label, "read_at": _iso(utcnow())}
    if src.part["unverified"]:
        entry["unverified"] = src.part["unverified"]

    def not_checked(why: str) -> Dict[str, Any]:
        return {**entry, "record": f"not checked: {why}"}

    try:
        for call in src.part["calls"]:
            tool = _vuln_tool(src, call)
            effect = classes.get(tool, "read")
            if effect in ("reversible", "irreversible"):
                return not_checked(f"{tool} is classed {effect}")
            if effect is None and not src.shipped:
                return not_checked(f"{tool} is not classed")
        if held := _skipped(src.key):
            return not_checked(held)
        registry, reason = await _connect(src.server, deadline)
        if registry is None:
            if reason[0] in _NOT_SET_UP:
                return None
            # Vigil's words on the skip too: the connect error may quote the server.
            why = (
                words["timeout"]
                if reason[0] == "timeout"
                else f"could not connect to {src.label}"
            )
            _fail(src.key, why, limits)
            return not_checked(why)
        offered = set(registry.get_tool_names())
        fields: Dict[str, Any] = {}
        found: Optional[bool] = None
        for call in src.part["calls"]:
            tool = _vuln_tool(src, call)
            if (found is True) if call["while_none"] else (found is False):
                continue
            if tool not in offered:
                if call["optional"]:
                    continue
                return not_checked(f"{src.label} does not offer {tool}")
            if not _left(deadline):
                return not_checked(words["timeout"])
            if not _take_call(src.key, limits):
                return not_checked(words["rate"])
            try:
                rows, handled = await execute_mcp_tool(
                    tool, bindings.fact_args(call, cve), _left(deadline), registry
                )
                if not handled:
                    raise MCPFailure(UNAVAILABLE, "")
                if row_error(rows):
                    raise MCPFailure("backend_error", "")
            except MCPFailure as exc:
                # A failure is never "no record": error text is not a statement.
                if call["optional"]:
                    continue
                why = (
                    words["timeout"]
                    if exc.kind == TIMEOUT
                    else (
                        f"{tool} answered with an error"
                        if exc.kind == "backend_error"
                        else f"{tool} failed ({exc.kind})"
                    )
                )
                _fail(src.key, why, limits)
                return not_checked(why)
            records = bindings.fact_records(call, rows or [])
            if not call["optional"]:
                found = not bindings.found_none(records)
            elif call["while_none"] and not bindings.found_none(records):
                found = True
            if found is not False:
                fields.update(bindings.fact_fields(call, records))
        listed = list(dict.fromkeys(f for c in src.part["calls"] for f in c["fields"]))
        # Every listed field empty is the source knowing nothing of it, not a
        # column of "not stated".
        if found is False or not fields:
            return {**entry, "record": f"no record of {cve} at {src.label}"}
        return {
            **entry,
            "fields": {
                f: _bounded(fields[f]) if f in fields else NOT_STATED for f in listed
            },
        }
    except Exception as exc:  # noqa: BLE001 - said as not checked, never as none
        logger.warning(
            "%s vulnerability record not read: %s", src.label, type(exc).__name__
        )
        return not_checked(f"could not be read: {type(exc).__name__}")


async def read_vulnerability(value: Any) -> Dict[str, Any]:
    """What ``value``, a CVE ID, is according to each tool bound to
    vulnerability_record: one entry per tool under its own label, never merged,
    each with when it was read. Nothing bound or set up reads "not set up",
    one answer and no failure. Inside entity facts' budget, call rate and
    failed-source skip; nothing is stored. NotACve for any other value."""
    cve = cve_id(value)
    found, limits, classes = await asyncio.to_thread(_vuln_prep)
    deadline = time.monotonic() + limits.budget_seconds

    async def one(src: ControlsSource) -> Optional[Dict[str, Any]]:
        try:
            return await asyncio.wait_for(
                _read_vulnerability_at(src, cve, limits, classes, deadline),
                _left(deadline) or 0.1,
            )
        except asyncio.TimeoutError:
            why = controls_words(src.label)["timeout"]
            _fail(src.key, why, limits)
            out = {"label": src.label, "read_at": _iso(utcnow())}
            if src.part["unverified"]:
                out["unverified"] = src.part["unverified"]
            return {**out, "record": f"not checked: {why}"}

    entries = [e for e in await asyncio.gather(*(one(s) for s in found)) if e]
    if not entries:
        return {"cve": cve, "set_up": False, "record": VULN_NOT_SET_UP, "sources": []}
    return {"cve": cve, "set_up": True, "sources": entries}


# ---- Declared rows: the applied site revision (#5211) ----

DECLARED = "Declared"
_DECLARED_KIND = {
    "zones": "zone",
    "crown_jewels": "crown jewel",
    "owners": "owner",
    "blind_spots": "blind spot",
    "agents": "agent",
    "roles": "role",
    "repositories": "repository",
    "do_not_share": "do not share",
}


def _applied_at(row: Dict[str, Any]) -> datetime:
    """The revision's apply time, never the read's, so a re-read says the same."""
    try:
        return datetime.fromisoformat(str(row.get("applied_at"))).replace(tzinfo=None)
    except ValueError:
        return datetime(1970, 1, 1)


def declared_rows(pairs: List[Tuple[str, str]]) -> List[Fact]:
    """One Declared row per site item matching one of ``pairs`` (key, value):
    its kind, name, mission or what is unseen, zone, resolved owner, an agent's
    declared identities and MCP servers, selector,
    file, line and revision; a role's D3FEND class when its name is a shipped
    one (#5839); and one row per crown jewel whose ``depends_on`` or
    ``administered_by`` matches, as its dependency or administrator.
    Blocking (the site row and teams): call off the loop."""
    from core import site
    from core.memory.entity_keys import normalise_key

    original: Dict[str, Tuple[str, str]] = {}
    for key, value in pairs:
        original.setdefault(normalise_key(key), (key, value))
    row = site.applied_site()
    matches = site.match(list(original), row) + site.jewel_relations(
        list(original), row
    )
    if not matches:
        return []
    teams = site._active_teams() if any(m["kind"] == "owners" for m in matches) else {}

    def owner(m: Dict[str, Any]) -> str:
        o = site.resolve_owner(m, teams)
        return o.get("resolved") or f"unassigned: {o['unassigned']}"

    owners: Dict[str, List[str]] = {}
    zones: Dict[str, List[str]] = {}
    for m in matches:
        if m["kind"] == "owners":
            owners.setdefault(m["key"], []).append(owner(m))
        elif m["kind"] == "zones":
            zones.setdefault(m["key"], []).append(m["name"])
    at = _applied_at(row)
    out = []
    for m in matches:
        kind = m["kind"]
        relation = m.get("relation")
        key, value = original.get(m["key"], (m["key"], m["key"].partition(":")[2]))
        who = [owner(m)] if kind == "owners" else owners.get(m["key"], [])
        # A relation row's zone and owner are the key's own, not the crown jewel's.
        where = (
            [m["zone"]]
            if m.get("zone") and not relation
            else [] if kind == "zones" else zones.get(m["key"], [])
        )
        fields = _clean(
            {
                "declared": (
                    site.JEWEL_RELATIONS[relation] if relation else _DECLARED_KIND[kind]
                ),
                "name": m.get("name"),
                "d3fend": site.role_class(m.get("name")) if kind == "roles" else None,
                "also": ", ".join(m.get("also") or []),
                "mission": m.get("mission"),
                "what": m.get("what"),
                # Why a do-not-share value stays in Vigil (#6958).
                "why": m.get("why") if kind == "do_not_share" else None,
                "zone": ", ".join(dict.fromkeys(where)),
                "owner": ", ".join(dict.fromkeys(who)),
                # What a declared agent may act as and call (#5660).
                "identities": ", ".join(m.get("identities") or []),
                "mcp_servers": ", ".join(m.get("mcp_servers") or []),
                "selector": m["selector"],
                "file": m.get("file"),
                "line": m.get("line"),
                "revision": m.get("revision"),
            }
        )
        out.append(Fact(key, value, "site", DECLARED, fields, at))
    return out


def _load_for(
    pairs: List[Tuple[str, str]], now: datetime, case_id: Optional[str]
) -> Tuple[Dict[Tuple[str, str], Row], List[StoredRow]]:
    """The rows served, and the caseless rows copied onto ``case_id`` with their
    facts, fetched_at and expiry, so a source is asked only for what neither has."""
    served = _load(pairs, now, case_id)
    if not case_id:
        return served, []
    copied = _load([p for p in pairs if p not in served], now)
    served.update(copied)
    return served, [(k, s, f, at, ex) for (k, s), (f, at, ex) in copied.items()]


def _kind(key: str) -> str:
    return key.split(":", 1)[0]


async def _read(
    asked: List[Tuple[str, str]],
    result: FactRead,
    entry: Dict[str, Any],
    case_id: Optional[str],
    defer: bool = False,
) -> None:
    started = time.monotonic()
    if not asked:
        return
    limits = DEFAULTS
    try:
        limits = await asyncio.wait_for(asyncio.to_thread(read_limits), 1.0)
    except asyncio.TimeoutError:
        logger.warning("%s not read in time; defaults apply", LIMITS_KEY)
    deadline = started + limits.budget_seconds
    # Read now, so unbinding a source stops its reads within the bindings' cache.
    bound, blocked = await asyncio.wait_for(asyncio.to_thread(_plan), _left(deadline))
    by_server = {s.server: s for s in bound}
    kinds = {k for s in bound for k in s.kinds}
    # Only kinds some source answers; addresses fill what the others leave.
    asked = [p for p in asked if _kind(p[0]) in kinds]
    asked = [p for p in asked if _kind(p[0]) != "ip"] + [
        p for p in asked if _kind(p[0]) == "ip"
    ]
    result.dropped = max(0, len(asked) - limits.max_keys)
    asked = asked[: limits.max_keys]
    result.keys = [k for k, _ in asked]
    if not asked:
        return
    value_of = dict(asked)
    pairs = [(k, s.server) for k, _ in asked for s in bound if _kind(k) in s.kinds]
    served: Dict[Tuple[str, str], Row] = {}
    copied: List[StoredRow] = []
    try:
        served, copied = await asyncio.wait_for(
            asyncio.to_thread(_load_for, pairs, utcnow(), case_id), _left(deadline)
        )
    except Exception as exc:  # noqa: BLE001 - every pair is then a miss
        logger.warning("entity facts not loaded: %s", type(exc).__name__)

    misses: Dict[str, List[Tuple[str, str]]] = {}
    for key, server in pairs:
        if (key, server) not in served:
            misses.setdefault(server, []).append((key, value_of[key]))
    fetched: Dict[Tuple[str, str], Dict[str, Any]] = {}
    missed: Dict[Tuple[str, str], Reason] = {}
    reasons: Dict[str, Reason] = {}
    partial: set = set()  # fetched with an optional call failed or not called

    async def one(server: str) -> None:
        why = await _fetch(
            by_server[server],
            misses[server],
            blocked,
            limits,
            deadline,
            fetched,
            missed,
            partial,
        )
        if why:
            reasons[server] = why

    tasks = {s: asyncio.create_task(one(s)) for s in misses}
    if tasks:
        _, pending = await asyncio.wait(tasks.values(), timeout=_left(deadline))
        for server, task in tasks.items():
            if task not in pending:
                continue
            task.cancel()
            reasons[server] = (
                "timeout",
                f"no answer within the {limits.budget_seconds}s budget",
            )
            # Slow is not failed: a source that answered some entities is asked again.
            if not any(s == server for _, s in fetched):
                _fail(server, reasons[server][1], limits)

    fetched_at = utcnow()
    for key, server in pairs:
        source = by_server[server]
        counts = result.counts.setdefault(
            server, {"served": 0, "fetched": 0, "unavailable": 0}
        )
        if (key, server) in served:
            facts, at, _ = served[(key, server)]
            counts["served"] += 1
        elif (key, server) in fetched:
            facts, at = fetched[(key, server)], fetched_at
            counts["fetched"] += 1
        else:
            counts["unavailable"] += 1
            if (key, server) in missed:
                label = f"{source.label} for {value_of[key]}"
                result.unavailable[label] = missed[(key, server)][1]
            else:
                result.unavailable[source.label] = reasons.get(
                    server, ("", "not answered")
                )[1]
            continue
        if _not_found(facts):
            facts = {"record": "none found"}
        if facts:
            result.facts.append(
                Fact(key, value_of[key], server, source.label, facts, at)
            )

    # Stored and recorded after triage has its answer, so neither adds to the wait.
    rows: List[StoredRow] = copied + sorted(
        (k, s, f, fetched_at, None) for (k, s), f in fetched.items()
    )
    # Entity Links (#6581): only rows this read fetched and found, never a copied
    # or not-found row, from a source whose fact read marks link fields. A row an
    # optional call left partial adds links and ends none.
    from core.memory.entity_links import minted

    stated: List[Stated] = [
        (k, s, minted(marks, f), (k, s) not in partial)
        for (k, s), f in sorted(fetched.items())
        if not _not_found(f) and (marks := by_server[s].facts.get("links"))
    ]
    entry = {
        **entry,
        "rows_copied": len(copied),
        "keys_asked": len(result.keys),
        "keys_dropped": result.dropped,
        "sources": {
            server: {
                **counts,
                **({"reason": reasons[server][0]} if server in reasons else {}),
                **(
                    {"entities_refused": n}
                    if (n := sum(1 for (_, s) in missed if s == server))
                    else {}
                ),
            }
            for server, counts in result.counts.items()
        },
    }
    if defer:
        result.pending = (rows, limits, entry, list(result.keys), case_id, stated)
        return
    _spawn(
        asyncio.to_thread(
            _finish, rows, limits, entry, list(result.keys), case_id, stated
        )
    )


def _finish(
    rows: List[StoredRow],
    limits: FactLimits,
    entry: Dict[str, Any],
    keys: List[str],
    case_id: Optional[str] = None,
    stated: Optional[List[Stated]] = None,
) -> None:
    """Store what was fetched or copied, evict past the cap, write the links the
    fetched rows state, then the read's one trail entry."""
    try:
        entry["rows_evicted"] = _store(rows, limits, case_id) if rows else 0
    except Exception:  # noqa: BLE001 - the facts were shown; the next read refetches
        logger.exception("entity facts not stored")
        entry["store_failed"] = True
    # Its own transaction: a link write that fails never costs the facts.
    if stated:
        from core.memory import entity_links

        try:
            entry["links_touched"] = entity_links.state(stated, utcnow())
        except Exception:  # noqa: BLE001 - the next read states them again
            logger.exception("entity links not stored")
            entry["links_failed"] = True
    _audit(ACTION_READ, entry, keys)


# ---- Address at a time (#6473) ----
# Which hosts held an internal address near a time, from every source whose fact
# read carries an ``at`` part. Asked live each time and never stored: no row, no
# cache, no history. Calls and failure pauses are counted under the source's own
# "#at" key, so a slow address read never spends or pauses triage's calls.

_NOT_SET_UP = ("not_configured", "not_enabled", "no_client")
_NO_SOURCE = "no connected source can answer which host held an address at a time"


def _at_key(server: str) -> str:
    return f"{server}#at"


def _iso(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_at(raw: Any) -> datetime:
    """``raw`` (ISO 8601) as naive UTC; ValueError when it is not a time. A time
    with no zone is read as UTC."""
    at = datetime.fromisoformat(str(raw).strip().replace("Z", "+00:00"))
    if not 1970 < at.year < 9999:  # room for any window either side
        raise ValueError("at is out of range")
    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at


def _address_scope(value: str) -> Tuple[str, str]:
    """("refused" | "external" | "internal" | "invalid", why). Blocking (the
    applied site, for a declared zone covering a public range): call off the loop."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "invalid", f"{value} is not an IP address"
    # ::ffff:127.0.0.1 is read as the IPv4 address it carries.
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        kind = (
            "loopback"
            if ip.is_loopback
            else "link-local" if ip.is_link_local else "unspecified"
        )
        return "refused", f"refused: a {kind} address does not identify a machine"
    from core.memory.entity_keys import is_internal_address

    if is_internal_address(ip):
        return "internal", ""
    from core import site
    from core.memory.entity_keys import normalise_key

    try:
        zoned = any(
            m["kind"] == "zones"
            for m in site.match([normalise_key(f"ip:{value}")], site.applied_site())
        )
    except Exception as exc:  # noqa: BLE001 - read as not declared
        logger.warning("declared zones not read: %s", type(exc).__name__)
        zoned = False
    if zoned:
        return "internal", ""
    return "external", (
        "not known: external address (one public address can stand for many machines)"
    )


def _target(source: Source, args: Dict[str, Any]) -> Optional[str]:
    """What the call searched, as the at part's ``target`` names it: the argument,
    else the integration's configured default, else the stated default. Blocking."""
    target = source.facts["at"].get("target")
    if not target:
        return None
    if args.get(target["arg"]):
        return str(args[target["arg"]])
    if target["config"] and (held := _config_field(source.server, target["config"])):
        return held
    return target["default"]


async def _ask_at(
    source: Source,
    value: str,
    start: datetime,
    end: datetime,
    blocked: Dict[str, Reason],
    limits: FactLimits,
    deadline: float,
) -> Tuple[List[Dict[str, Any]], List[str], Optional[Reason]]:
    """(holders, targets searched, why the source could not answer) for one address."""
    from core.agents.mcp_tools import MCPFailure, execute_mcp_tool, row_error
    from core.integrations import bindings

    at = source.facts["at"]
    key = _at_key(source.server)
    tools = [source.tool_of(c) for c in at["calls"]]
    if why := next((blocked[t] for t in tools if t in blocked), None):
        return [], [], why
    if paused := _skipped(key):
        return [], [], ("skipped", paused)
    registry, reason = await _connect(source.server, deadline)
    if registry is None:
        if reason[0] not in ("not_enabled", "not_configured", "no_client"):
            _fail(key, reason[1], limits)
        return [], [], reason
    missing = [t for t in tools if t not in set(registry.get_tool_names())]
    if missing:
        return [], [], ("no_tool", f"does not offer {', '.join(missing)}")
    holders: List[Dict[str, Any]] = []
    targets: List[str] = []
    for call, tool in zip(at["calls"], tools):
        if not _take_call(key, limits):
            return (
                holders,
                targets,
                (
                    "rate_limited",
                    f"over {limits.calls_per_minute} address calls a minute",
                ),
            )
        args = bindings.at_args(call, value, _iso(start), _iso(end))
        if target := await asyncio.to_thread(_target, source, args):
            targets.append(target)
        try:
            rows, handled = await execute_mcp_tool(
                tool, args, max(0.1, _left(deadline)), registry
            )
            if error := row_error(rows):
                raise MCPFailure("backend_error", error[:200])
        except MCPFailure as exc:
            if _refused(exc.detail):
                return holders, targets, ("refused", exc.detail[:200])
            _fail(key, exc.detail[:200] or exc.kind, limits)
            return holders, targets, (exc.kind, exc.detail[:200])
        if not handled:
            return holders, targets, ("no_tool", f"{tool} could not be called")
        holders += bindings.at_records(at, rows)
    return holders, targets, None


async def read_addresses(
    pairs: List[Tuple[str, str]], at: datetime
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Per ``ip:`` key, the hosts the bound ``at`` sources saw holding it near
    ``at`` (naive UTC), and the trail's address part (counts and reason kinds,
    no address or host). Every source is asked at once inside the read's budget;
    one that fails is named and the rest stand. Never stored, never raises."""
    started = time.monotonic()
    limits = DEFAULTS
    try:
        limits = await asyncio.wait_for(asyncio.to_thread(read_limits), 1.0)
    except asyncio.TimeoutError:
        logger.warning("%s not read in time; defaults apply", LIMITS_KEY)
    deadline = started + limits.budget_seconds
    try:
        bound, blocked = await asyncio.wait_for(
            asyncio.to_thread(_plan), _left(deadline)
        )
    except Exception as exc:  # noqa: BLE001 - every address then reads not known
        logger.warning("address sources not read: %s", type(exc).__name__)
        bound, blocked = [], {}
    at_sources = [s for s in bound if s.facts.get("at")]
    now = utcnow()
    entry: Dict[str, Any] = {"at": _iso(at), "addresses": 0, "sources": {}}
    answers: List[Dict[str, Any]] = []
    asks: Dict[Tuple[int, str], "asyncio.Task[Any]"] = {}
    for key, value in pairs[: limits.max_keys]:
        scope, said = await asyncio.to_thread(_address_scope, value)
        answer: Dict[str, Any] = {"entity": key, "address": value, "at": _iso(at)}
        answers.append(answer)
        entry["addresses"] += 1
        if scope != "internal":
            answer["answer"] = said
            entry[scope] = entry.get(scope, 0) + 1
            continue
        if not at_sources:
            answer["answer"] = f"not known: {_NO_SOURCE}"
            continue
        answer["searched"], answer["not_known"] = [], []
        for s in at_sources:
            window = timedelta(minutes=s.facts["at"]["window_minutes"])
            keeps = s.facts["at"]["keeps_days"]
            if keeps and at < now - timedelta(days=keeps):
                answer["not_known"].append(
                    f"{s.label}: older than the {keeps} days it keeps"
                )
                continue
            asks[(len(answers) - 1, s.server)] = asyncio.create_task(
                _ask_at(s, value, at - window, at + window, blocked, limits, deadline)
            )
    if asks:
        await asyncio.wait(asks.values(), timeout=_left(deadline) or 0.1)
    by_server = {s.server: s for s in at_sources}
    for (i, server), task in asks.items():
        s, answer = by_server[server], answers[i]
        window = timedelta(minutes=s.facts["at"]["window_minutes"])
        counts = entry["sources"].setdefault(server, {"asked": 0, "holders": 0})
        counts["asked"] += 1
        holders: List[Dict[str, Any]] = []
        targets: List[str] = []
        why: Optional[Reason]
        if not task.done() or task.cancelled():
            task.cancel()
            why = ("timeout", f"no answer within the {limits.budget_seconds}s budget")
            _fail(_at_key(server), why[1], limits)
        elif error := task.exception():
            logger.error("address read failed: %s", type(error).__name__)
            why = ("failed", type(error).__name__)
        else:
            holders, targets, why = task.result()
        counts["holders"] += len(holders)
        searched = {
            "source": s.label,
            "from": _iso(at - window),
            "to": _iso(at + window),
            **({"target": ", ".join(dict.fromkeys(targets))} if targets else {}),
        }
        if why:
            counts["reason"] = why[0]
            # A source not set up here is no source, not one that failed.
            if why[0] not in _NOT_SET_UP:
                answer["not_known"].append(f"{s.label}: {why[0]}: {why[1]}")
        else:
            answer["searched"].append(searched)
            if not holders:
                answer["not_known"].append(f"{s.label}: no record in the window")
        answer.setdefault("holders", []).extend(
            {**h, "source": s.label} for h in holders
        )
    for answer in answers:
        hosts = {h["host"].lower() for h in answer.get("holders", [])}
        if len(hosts) > 1:
            answer["answer"] = (
                f"shared or reassigned: {len(hosts)} hosts held this address in "
                "the window; none is picked"
            )
        elif hosts:
            answer["answer"] = f"held by {answer['holders'][0]['host']}"
        elif "answer" not in answer:
            answer["answer"] = "not known: " + (
                "; ".join(answer.get("not_known") or []) or _NO_SOURCE
            )
        for part in ("not_known", "searched", "holders"):
            if not answer.get(part):
                answer.pop(part, None)
        # The answer leads; what backs it follows.
        order = ("entity", "at", "answer", "holders", "searched", "not_known")
        lead = {k: answer.pop(k) for k in order if k in answer}
        rest = dict(answer)
        answer.clear()
        answer.update(lead, **rest)
    entry["addresses_dropped"] = max(0, len(pairs) - limits.max_keys)
    return answers, entry


def finish_lookup(
    read: FactRead, keys: List[str], entry: Dict[str, Any], case_id: Optional[str]
) -> None:
    """A lookup's one ``entity_facts.read`` entry (#6473): the fact read's, with
    the address part under ``address`` where it has one, kept apart from
    ``sources`` so the held view's hit rate never counts it. Spawned, so the
    caller has its answer first."""
    if read.pending is not None:
        rows, limits, base, held_keys, case, stated = read.pending
        base = {**base, "via": "lookup", **entry}
        keys = list(dict.fromkeys([*held_keys, *keys]))
        _spawn(asyncio.to_thread(_finish, rows, limits, base, keys, case, stated))
    elif entry:
        base = {"case_id": case_id, "via": "lookup", **entry}
        _spawn(asyncio.to_thread(_audit, ACTION_READ, base, keys))


# ---- The entity lookup (#6473): read_entity_facts for chat, /mcp and agents ----

LOOKUP_CHARS = 12_000  # the answer's JSON, at most
# The lookup as an investigation holds it (#6475): its engine eval found agents did not
# use it for the entity the evidence led to, so investigate runs get the address at a
# time alone. Chat and /mcp keep the whole lookup. Read by the handler, which refuses
# anything else, and by the investigate binding's description.
INVESTIGATE_SCOPE = (
    "In an investigation this lookup answers only `ip:` keys with `at`: the hosts "
    "sources saw holding an internal address near that time. Other keys, and a call "
    "without `at`, are refused."
)


LOOKUP_NOTE = (
    "Not known means no answer was found, never that there is nothing to worry "
    "about. These facts inform: nothing here changes a verdict, closes a case or "
    "permits an action."
)


async def lookup(
    keys: List[str], at: Optional[datetime], case_id: Optional[str]
) -> Dict[str, Any]:
    """One short answer for ``keys``: what the site declares, then source facts
    with their source and age, then what is not known and why. With ``at``,
    ``ip:`` keys are also answered for that time; every other row is current.
    Raises CaseUnreadable as ``read_keys``. Nothing of the address part is stored."""
    if case_id and (why := await asyncio.to_thread(_case_refusal, case_id)):
        raise CaseUnreadable(why)
    pairs = key_pairs(keys)
    ips = [p for p in pairs if _kind(p[0]) == "ip"] if at else []
    reading = read_keys(keys, case_id, defer=True)
    if ips:
        held, (addresses, entry) = await asyncio.gather(
            reading, read_addresses(ips, at)  # type: ignore[arg-type]
        )
    else:
        held, addresses, entry = await reading, [], {}
    finish_lookup(held, [k for k, _ in ips], {"address": entry} if ips else {}, case_id)
    try:
        answered = {k for s in await asyncio.to_thread(sources) for k in s.kinds}
    except Exception:  # noqa: BLE001 - every kind then reads as unanswered
        answered = set()

    now = utcnow()
    declared = [
        {"entity": f.key, "applied": _iso(f.fetched_at), "fields": f.facts}
        for f in held.facts
        if f.declared
    ]
    found = [
        {
            "entity": f.key,
            "source": f.label,
            # A KEV row's read time is in its fields.
            **({} if f.kev else {"age": f.age(now), "fetched": _iso(f.fetched_at)}),
            "fields": f.facts,
        }
        for f in held.facts
        if not f.declared
    ]
    not_known: List[Dict[str, str]] = [
        {"source": label, "reason": f"not known: {why}"}
        for label, why in held.unavailable.items()
    ]
    seen = {f.key for f in held.facts} | {a["entity"] for a in addresses}
    from core.memory.recall_contract import ENTITY_KEY_TYPES

    for key in dict.fromkeys(keys):
        kind, _, value = key.partition(":")
        if kind not in ENTITY_KEY_TYPES or not value.strip():
            not_known.append(
                {"entity": key, "reason": "not an Entity Key (type:value): not asked"}
            )
    for key, _ in pairs:
        kind = _kind(key)
        # A key past the key limit is counted under left_out instead.
        if key in seen or (kind in answered and key not in held.keys):
            continue
        if kind not in answered:
            why = f"no connected source answers for {kind}"
        elif held.unavailable:
            why = "no source answered for it (see the sources not known)"
        else:
            why = "no connected source had anything on it"
        not_known.append({"entity": key, "reason": f"not known: {why}"})
    out: Dict[str, Any] = {
        "time": (
            f"addresses answered for {_iso(at)}; every other row is current, "
            "not as it was then"
            if at
            else "current: as each source answers now (see each row's age)"
        ),
        "declared": declared,
        "facts": found,
        **({"addresses": addresses} if at else {}),
        "not_known": not_known,
        "note": LOOKUP_NOTE,
    }
    left = held.dropped + entry.get("addresses_dropped", 0)
    # Within a fixed size: drop from the end of the least-ranked part first.
    cut = 0
    # Room kept for the left_out line itself.
    while len(json.dumps(out, default=str)) > LOOKUP_CHARS - 200:
        part = next(
            (p for p in ("facts", "declared", "not_known", "addresses") if out.get(p)),
            None,
        )
        if part is None:
            break
        out[part].pop()
        cut += 1
    if left or cut:
        out["left_out"] = ", ".join(
            filter(
                None,
                [
                    (
                        f"{left} more entities not looked up (over the key limit)"
                        if left
                        else ""
                    ),
                    (
                        f"{cut} entries left out to keep this answer under {LOOKUP_CHARS} characters"
                        if cut
                        else ""
                    ),
                ],
            )
        )
    return out


# ---- The sweep ----


def sweep() -> Dict[str, int]:
    """Delete expired rows and rows whose Case closed; one trail entry with the
    counts. Run from the daemon's cleanup sweep, off the event loop."""
    from core.storage.unit_of_work import unit_of_work

    now = utcnow()
    with unit_of_work() as session:
        expired = (
            session.execute(
                text("DELETE FROM public.entity_facts WHERE expires_at <= :now"),
                {"now": now},
            ).rowcount
            or 0
        )
        closed = session.execute(text("""
                DELETE FROM public.entity_facts f USING public.cases c
                WHERE f.case_id = c.case_id AND c.status = 'closed'
            """)).rowcount or 0
    counts = {"expired": expired, "case_closed": closed}
    _audit(ACTION_SWEEP, {"removed": counts})
    return counts


# ---- What is held: the operator's read (#4743) ----


def read_trail(session: Any, since: datetime) -> Dict[str, Dict[str, Any]]:
    """Per server, from the ``entity_facts.read`` trail entries since ``since``:
    served, fetched and unavailable counts, and the latest failure kind with when
    (naive UTC) or None. ``held`` and the site's agents read (``core/site.py``)
    both read failures here: the daemon's skip state is not visible to them."""
    reads = session.execute(
        text("""
            SELECT occurred_at, payload->'sources' FROM public.audit_trail
            WHERE payload->>'action' = :action AND occurred_at >= :since
            ORDER BY occurred_at, seq
        """),
        {"action": ACTION_READ, "since": since.replace(tzinfo=timezone.utc)},
    ).all()
    trail: Dict[str, Dict[str, Any]] = {}
    for at, entries in reads:
        for server, entry in (entries if isinstance(entries, dict) else {}).items():
            if not isinstance(entry, dict):
                continue
            t = trail.setdefault(
                server, {"served": 0, "fetched": 0, "unavailable": 0, "failure": None}
            )
            for k in ("served", "fetched", "unavailable"):
                v = entry.get(k)
                t[k] += v if isinstance(v, int) and not isinstance(v, bool) else 0
            if entry.get("reason"):
                # Naive UTC, as every other time here (core/time.py).
                t["failure"] = {
                    "at": at.astimezone(timezone.utc).replace(tzinfo=None),
                    "reason": str(entry["reason"]),
                }
    return trail


def held(limit: int = 100) -> Dict[str, Any]:
    """Per source: rows held, oldest and newest fetch, Entity Links held and the
    newest stated, and over the last TTL the hit
    rate and last failure kind from the ``entity_facts.read`` entries; the limits in
    force; and the newest ``limit`` rows. Rows on a Case the caller may not read are
    left out of the rows and of every count."""
    from sqlalchemy import func, or_, select

    from core.storage.case_read_hook import read_clause
    from core.storage.models import Case
    from core.storage.models.entity_fact import EntityFact as F
    from core.storage.unit_of_work import unit_of_work

    limits = read_limits()
    now = utcnow()
    since = now - timedelta(hours=limits.ttl_hours)

    def visible(q: Any) -> Any:
        return q.outerjoin(Case, Case.case_id == F.case_id).where(
            or_(F.case_id.is_(None), read_clause())
        )

    with unit_of_work() as session:
        counts = {
            source: (n, oldest, newest)
            for source, n, oldest, newest in session.execute(
                visible(
                    select(
                        F.source,
                        func.count(),
                        func.min(F.fetched_at),
                        func.max(F.fetched_at),
                    ).select_from(F)
                ).group_by(F.source)
            )
        }
        rows = (
            session.execute(
                visible(select(F).select_from(F))
                .order_by(F.fetched_at.desc(), F.id.desc())
                .limit(limit)
            )
            .scalars()
            .all()
        )
        rows = [
            {
                "entity_key": r.entity_key,
                "source": r.source,
                "case_id": r.case_id,
                "fields": r.facts,
                "fetched_at": r.fetched_at,
                "expires_at": r.expires_at,
                "hit_count": r.hit_count,
            }
            for r in rows
        ]
        trail = read_trail(session, since)
    # The Entity Links each source's reads stated (#6581): counted, never listed.
    from core.memory import entity_links

    try:
        links = entity_links.held()
    except Exception as exc:  # noqa: BLE001 - the facts still read
        logger.error("entity links not counted: %s", type(exc).__name__)
        links = {}

    # Every server bound with a fact read, then any other still holding rows or links.
    # An address-only source (#6473) stores nothing, so it has no rows to show.
    labels = {s.server: s.label for s in sources() if s.kinds}
    for server in sorted((set(counts) | set(links)) - set(labels)):
        labels[server] = server
    out = []
    for server, label in labels.items():
        n, oldest, newest = counts.get(server, (0, None, None))
        n_links, newest_link = links.get(server, (0, None))
        t = trail.get(
            server, {"served": 0, "fetched": 0, "unavailable": 0, "failure": None}
        )
        asked = t["served"] + t["fetched"] + t["unavailable"]
        out.append(
            {
                "source": server,
                "label": label,
                "rows": n,
                "oldest_fetched_at": oldest,
                "newest_fetched_at": newest,
                "served": t["served"],
                "fetched": t["fetched"],
                "unavailable": t["unavailable"],
                "hit_rate": t["served"] / asked if asked else None,
                "last_failure": t["failure"],
                "links": n_links,
                "newest_link_stated_at": newest_link,
            }
        )
    return {
        "now": now,
        "window_hours": limits.ttl_hours,
        "limits": {name: getattr(limits, name) for name in BOUNDS},
        "defaults": {name: getattr(DEFAULTS, name) for name in BOUNDS},
        "sources": out,
        "rows_total": sum(n for n, _, _ in counts.values()),
        "rows": rows,
    }
