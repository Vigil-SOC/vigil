"""The one host list emulators may run on (#5061).

One stored row, ``emulation``, beside ``autonomy.ceiling`` and
``rollout.limits``: ``hosts`` holds the hostnames every emulator may act on.
Which tools are emulators is their binding (``core/integrations/bindings.py``,
#5315): a person binds a tool as an emulator on its classify row, and Atomic
Red Team's shipped binding is one. Read on each use, never at import. A missing
row, or one that cannot be read, lists no host, so every emulator call is refused.
A stored ``tools`` field from before #5315 is ignored.

``addresses`` (#5369) maps a listed host to the IP addresses findings may name
it by. They change only what a step is joined to (``core.detections.reconstruction``),
never where an emulator may run: ``refusal`` and the tool spec read ``hosts`` only.
A row without the field lists no address; dropping a host drops its addresses.

The schedule (#6771) rides the same row: ``on`` (off by default), ``every_days``
and ``techniques``. The daemon's ``scheduled_emulation`` task reads it; ``blocked``
says why that run would not start now, for the API and the task alike.

``refusal`` is the check ``core.agents.tools_router`` makes before a call to an
emulator leaves; ``unlisted_hosts`` reads an answer back for steps on hosts
outside the list.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import select

from core.auth.principals import SYSTEM_PRINCIPAL_ID
from core.detections.reconstruction import answer_steps, normal_address
from core.storage import config_service as config_store
from core.storage.models import SystemConfig
from core.storage.unit_of_work import unit_of_work
from core.threat_intel.mitre_lookup import ATTACK_ID

logger = logging.getLogger(__name__)

EMULATION_KEY = "emulation"
# The Atomic tool's {server}_{tool} spelling and its engine id: names a declared
# source may not take (core/sources.py). Its emulator binding is in bindings.yaml.
ATOMIC_TOOLS = (
    "atomic-red-team_atomic_red_team_execute",
    "atomic_red_team_execute",
)
CHANGED = "autonomy.emulation_changed"
UNLISTED = "emulation.unlisted_host"
LIMITS_POINTER = "Settings → Limits & autonomy → Emulators"
MAX_HOST = 253  # longest DNS name
# The schedule's fields, in the order a trail entry names them.
SCHEDULE = ("on", "every_days", "techniques")
# techniques stops at 10: the gaps workflow's run has 24 turns (COMPOSE_MAX_TURNS).
SCHEDULE_BOUNDS = {"every_days": (1, 30), "techniques": (1, 10)}


@dataclass(frozen=True)
class Emulation:
    hosts: Tuple[str, ...] = ()
    # Listed host (its listed spelling) -> its normalized addresses; no empty lists.
    addresses: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    on: bool = False
    every_days: int = 7
    techniques: int = 5

    def listed(self, hostname: str) -> Optional[str]:
        """The listed entry ``hostname`` names, ignoring case, or None."""
        want = hostname.lower()
        return next((h for h in self.hosts if h.lower() == want), None)

    def addresses_of(self, hostname: str) -> Tuple[str, ...]:
        """The addresses listed for the host ``hostname`` names, or none."""
        host = self.listed(hostname)
        return self.addresses.get(host, ()) if host else ()


DEFAULTS = Emulation()


class EmulationRefusal(Exception):
    """An emulation write the caller is not allowed to store."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class EmulationWriteError(Exception):
    """The emulation row was not stored."""


def valid_host(entry: Any) -> bool:
    """One hostname: no whitespace, nothing a runner could read as a flag."""
    return (
        isinstance(entry, str)
        and 0 < len(entry) <= MAX_HOST
        and not entry.startswith("-")
        and not re.search(r"\s", entry)
    )


def _address_map(
    hosts: Tuple[str, ...], value: Any, strict: bool = False
) -> Dict[str, Tuple[str, ...]]:
    """``value`` keyed by listed host, each address normalized once. Entries for
    hosts not listed, and values that are not one address, are dropped, or with
    ``strict`` refused."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        if strict:
            raise EmulationRefusal(422, "addresses maps a listed host to a list")
        logger.error("%s.addresses is not an object; none listed", EMULATION_KEY)
        return {}
    by_low = {h.lower(): h for h in hosts}
    out: Dict[str, Tuple[str, ...]] = {}
    for key, values in value.items():
        host = by_low.get(str(key).lower())
        items = list(values) if isinstance(values, (list, tuple)) else []
        normal = [normal_address(v) for v in items]
        bad = [v for v, n in zip(items, normal) if n is None]
        problem = None
        if host is None:
            problem = f"addresses name {key!r}, which is not a listed host"
        elif not isinstance(values, (list, tuple)):
            problem = f"the addresses for {key!r} are not a list"
        elif bad:
            problem = f"an address for {key!r} is not one IP address: " + ", ".join(
                repr(v) for v in bad
            )
        if problem:
            if strict:
                raise EmulationRefusal(422, problem[0].upper() + problem[1:])
            logger.error("%s.addresses ignores: %s", EMULATION_KEY, problem)
        if host is None:
            continue
        kept = _unique([*out.get(host, ()), *(n for n in normal if n)])
        if kept:
            out[host] = kept
    return out


def schedule_problem(name: str, value: Any) -> Optional[str]:
    """Why ``value`` is not a valid ``name`` for the schedule, or None."""
    if name == "on":
        return None if isinstance(value, bool) else "on is true or false"
    low, high = SCHEDULE_BOUNDS[name]
    if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high:
        return None
    return f"{name} is a whole number from {low} to {high}"


def _unique(items: Iterable[str], key: Callable[[str], str] = str) -> Tuple[str, ...]:
    seen: Dict[str, str] = {}
    for item in items:
        seen.setdefault(key(item), item)
    return tuple(seen.values())


def _parse(value: Any) -> Emulation:
    """The stored value; a field that is not a list reads as its default, and
    an entry that is not valid is dropped."""
    if value is None:
        return DEFAULTS
    if not isinstance(value, dict):
        logger.error("%s is not an object; defaults apply", EMULATION_KEY)
        return DEFAULTS
    hosts = value.get("hosts")
    if not isinstance(hosts, list):
        logger.error("%s.hosts is not a list; no host is listed", EMULATION_KEY)
        hosts = []
    bad = [h for h in hosts if not valid_host(h)]
    if bad:
        logger.error("%s.hosts ignores %r", EMULATION_KEY, bad)
    listed = _unique((h for h in hosts if valid_host(h)), str.lower)
    schedule = {}
    for name in SCHEDULE:
        if name not in value:
            continue
        if problem := schedule_problem(name, value[name]):
            logger.error("%s.%s reads as its default: %s", EMULATION_KEY, name, problem)
        else:
            schedule[name] = value[name]
    return Emulation(
        hosts=listed, addresses=_address_map(listed, value.get("addresses")), **schedule
    )


def read_stored() -> Emulation:
    """The stored record. Raises when the read fails; the API says 503."""
    return _parse(config_store.get_config_service().read_system_config(EMULATION_KEY))


def read_emulation() -> Emulation:
    """The record now in force. Never raises: a failed read is the defaults."""
    try:
        return read_stored()
    except Exception as exc:  # noqa: BLE001
        logger.error("%s not read; defaults apply: %s", EMULATION_KEY, exc)
        return DEFAULTS


def dump(emulation: Emulation) -> Dict[str, Any]:
    return {
        "hosts": list(emulation.hosts),
        "addresses": {h: list(a) for h, a in emulation.addresses.items()},
        **{name: getattr(emulation, name) for name in SCHEDULE},
    }


@dataclass(frozen=True)
class Change:
    hosts_added: Tuple[str, ...]
    hosts_removed: Tuple[str, ...]
    # Host -> addresses, on the host's spelling after (added) or before (removed).
    addresses_added: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    addresses_removed: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    # An address changed on a host listed after the change: what ai_autonomy.write
    # covers. A removed host's addresses go with it under the host's own check.
    readdresses: bool = False
    # Schedule field -> (before, after), for each that changes.
    schedule: Dict[str, Tuple[Any, Any]] = field(default_factory=dict)

    @property
    def loosens(self) -> Tuple[str, ...]:
        """Schedule fields that let runs start sooner or do more: on, a shorter
        interval, a higher count."""
        return tuple(
            name
            for name, (before, after) in self.schedule.items()
            if (after < before if name == "every_days" else after > before)
        )

    @property
    def tightens(self) -> Tuple[str, ...]:
        return tuple(n for n in self.schedule if n not in self.loosens)

    @property
    def any(self) -> bool:
        return bool(
            self.hosts_added
            or self.hosts_removed
            or self.addresses_added
            or self.addresses_removed
            or self.schedule
        )

    @property
    def adds(self) -> bool:
        return bool(self.hosts_added)

    @property
    def removes(self) -> bool:
        return bool(self.hosts_removed)


def diff(current: Emulation, after: Emulation) -> Change:
    low = {h.lower() for h in current.hosts}
    low_after = {h.lower() for h in after.hosts}
    before = {h.lower(): set(a) for h, a in current.addresses.items()}
    now = {h.lower(): set(a) for h, a in after.addresses.items()}
    added: Dict[str, Tuple[str, ...]] = {}
    removed: Dict[str, Tuple[str, ...]] = {}
    for h, addrs in after.addresses.items():
        new = tuple(a for a in addrs if a not in before.get(h.lower(), set()))
        if new:
            added[h] = new
    for h, addrs in current.addresses.items():
        gone = tuple(a for a in addrs if a not in now.get(h.lower(), set()))
        if gone:
            removed[h] = gone
    return Change(
        hosts_added=tuple(h for h in after.hosts if h.lower() not in low),
        hosts_removed=tuple(h for h in current.hosts if h.lower() not in low_after),
        addresses_added=added,
        addresses_removed=removed,
        readdresses=bool(added) or any(h.lower() in low_after for h in removed),
        schedule={
            name: (getattr(current, name), getattr(after, name))
            for name in SCHEDULE
            if getattr(current, name) != getattr(after, name)
        },
    )


def proposed(
    current: Emulation,
    hosts: Optional[List[str]],
    addresses: Optional[Dict[str, List[str]]],
    schedule: Optional[Dict[str, Any]] = None,
) -> Emulation:
    """``current`` with ``hosts``, ``addresses`` and each schedule field put in
    place of what it replaces (None keeps it). Refuses, 422, an address that is
    not one IP address or is keyed by a host not listed after the change, and a
    schedule value out of its bounds."""
    listed = current.hosts if hosts is None else _unique(hosts, str.lower)
    fields = {k: v for k, v in (schedule or {}).items() if v is not None}
    for name, value in fields.items():
        if name not in SCHEDULE:
            raise EmulationRefusal(422, f"{name} is not a schedule field")
        if problem := schedule_problem(name, value):
            raise EmulationRefusal(422, problem)
    return replace(
        current,
        hosts=listed,
        addresses=(
            _address_map(listed, current.addresses)
            if addresses is None
            else _address_map(listed, addresses, strict=True)
        ),
        **fields,
    )


def update_emulation(
    *,
    actor: str,
    hosts: Optional[List[str]],
    allow: Callable[[Change], None],
    addresses: Optional[Dict[str, List[str]]] = None,
    schedule: Optional[Dict[str, Any]] = None,
) -> Emulation:
    """Store the host list, the schedule and one trail entry together.

    ``hosts``, ``addresses`` and each field of ``schedule`` replace what is
    stored; None leaves it as it is. An address is keyed by a host listed after the change. ``allow`` is
    called with what changes while the row is locked, and raises to refuse it:
    adding is a person's act, removing is not.
    """
    if hosts is not None:
        bad = [h for h in hosts if not valid_host(h)]
        if bad:
            raise EmulationRefusal(
                422,
                "A host is one hostname, with no whitespace and no leading '-': "
                + ", ".join(repr(h) for h in bad),
            )
    try:
        return _write_locked(actor, hosts, addresses, schedule, allow)
    except EmulationRefusal:
        raise
    except Exception as exc:  # noqa: BLE001
        raise EmulationWriteError(f"{EMULATION_KEY} was not stored") from exc


def _write_locked(
    actor: str,
    hosts: Optional[List[str]],
    addresses: Optional[Dict[str, List[str]]],
    schedule: Optional[Dict[str, Any]],
    allow: Callable[[Change], None],
) -> Emulation:
    from core.auth import trail_events

    with unit_of_work() as session:
        row = session.execute(
            select(SystemConfig)
            .where(SystemConfig.key == EMULATION_KEY)
            .with_for_update()
        ).scalar_one_or_none()
        current = _parse(row.value) if row is not None else DEFAULTS
        updated = proposed(current, hosts, addresses, schedule)
        change = diff(current, updated)
        if not change.any:
            return current
        allow(change)
        value = dump(updated)
        if row is None:
            session.add(
                SystemConfig(
                    key=EMULATION_KEY,
                    value=value,
                    description="The hosts emulators may run on, their addresses, "
                    "and the scheduled emulation",
                    config_type="autonomy",
                    updated_by=actor,
                )
            )
        else:
            row.value = value
            row.updated_by = actor
        session.flush()
        trail_events.record(
            session,
            CHANGED,
            actor=actor,
            hosts_added=list(change.hosts_added) or None,
            hosts_removed=list(change.hosts_removed) or None,
            addresses_added={h: list(a) for h, a in change.addresses_added.items()}
            or None,
            addresses_removed={h: list(a) for h, a in change.addresses_removed.items()}
            or None,
            schedule={n: list(ba) for n, ba in change.schedule.items()} or None,
        )
        return updated


def refusal(emulation: Emulation, tool: str, args: Dict[str, Any]) -> Optional[str]:
    """Why a call to ``tool``, an emulator, may not leave, or None. The caller
    asks only for a tool bound as an emulator."""
    if not emulation.hosts:
        return (
            f"{tool} is an emulator and no host is listed for emulation; "
            f"list the hosts it may run on under {LIMITS_POINTER}"
        )
    hostname = str(args.get("hostname") or "").strip()
    if not hostname and not str(args.get("handle") or "").strip():
        return f"{tool} is an emulator: a call names a hostname, or a handle to read"
    if hostname and emulation.listed(hostname) is None:
        return (
            f"hostname {hostname!r} is not listed for emulation; "
            f"emulators run only on: {', '.join(emulation.hosts)}"
        )
    # The host a step acts toward is held to the same list; it may be hostname.
    target = str(args.get("target") or "").strip()
    if target and emulation.listed(target) is None:
        return (
            f"target {target!r} is not listed for emulation; "
            f"emulators act only toward: {', '.join(emulation.hosts)}"
        )
    technique = args.get("technique")
    if technique is not None and not ATTACK_ID.match(str(technique).strip()):
        return (
            f"technique {technique!r} is not an ATT&CK technique id "
            "(e.g. T1003 or T1003.001)"
        )
    return None


def emulators_granted(registry: Any = None) -> List[str]:
    """The emulators a run of the gaps workflow (the MITRE analyst) is given:
    bound as an emulator and among the tools ``playbook_resolver`` grants it."""
    import yaml

    from core.integrations import bindings
    from core.workflows.playbook_resolver import resolve
    from core.workflows.routing import DETECTION_GAPS_WORKFLOW

    config = yaml.safe_load(resolve(DETECTION_GAPS_WORKFLOW, registry=registry)[1])
    granted = {t.get("id") for t in (config or {}).get("tools") or []}
    return sorted(bindings.emulators(fresh=True) & granted)


def blocked(emulation: Emulation, registry: Any = None) -> Optional[str]:
    """Why a scheduled emulation run would not start now, or None. The API and
    the daemon's task both ask this. A read that fails is a reason, never None."""
    from core.response.ceiling import (
        STOPPED,
        ceiling_refusal,
        effective_act,
        is_read,
        read_ceiling,
        tool_classes,
    )
    from core.workflows.enablement import is_enabled
    from core.workflows.routing import DETECTION_GAPS_WORKFLOW

    if not emulation.hosts:
        return f"No host is listed for emulation; list one under {LIMITS_POINTER}"
    try:
        if not is_enabled(DETECTION_GAPS_WORKFLOW):
            return f"{DETECTION_GAPS_WORKFLOW} is turned off"
        tools = emulators_granted(registry)
        if not tools:
            return f"No emulator tool is given to a run of {DETECTION_GAPS_WORKFLOW}"
        stored = read_ceiling()
        if stored.stopped:
            return STOPPED
        classes = tool_classes(tools)
    except Exception as exc:  # noqa: BLE001
        logger.error("scheduled emulation not checked; held: %s", exc)
        return "The workflow, its tools or the autonomy ceiling could not be read"
    # One emulator the ceiling lets an unattended run use is enough.
    for tool in tools:
        effect = classes.get(tool)
        if is_read(effect) or effective_act(stored, effect, DETECTION_GAPS_WORKFLOW):
            return None
    return ceiling_refusal(tools[0], classes.get(tools[0]))


def unlisted_hosts(emulation: Emulation, answer: Any) -> List[str]:
    """Hostnames the answer's steps name that are not listed, once each."""
    hosts = [str(s.get("hostname") or "").strip() for s in answer_steps(answer)]
    return list(
        _unique((h for h in hosts if h and emulation.listed(h) is None), str.lower)
    )


def note_unlisted(tool: str, run_id: Optional[str], hosts: List[str]) -> None:
    """One trail entry for an answer with steps on unlisted hosts. Never raises:
    the answer stands either way."""
    from core.auth import trail_events

    try:
        with unit_of_work() as session:
            trail_events.record(
                session,
                UNLISTED,
                actor=SYSTEM_PRINCIPAL_ID,
                tool=tool,
                run_id=run_id,
                hosts=hosts,
            )
    except Exception:  # noqa: BLE001
        logger.exception("%s steps on unlisted hosts %s were not recorded", tool, hosts)
