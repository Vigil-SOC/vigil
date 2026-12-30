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

``test_targets`` (#7380) is a second, separate consent on the same row: the
targets a tool bound to ``weakness_test`` may test, each a hostname or an
``agent:`` Entity Key. Agreeing that an emulator may run on a host is not
agreeing that an application on it may be fuzzed, so neither list widens the
other. ``target_refusal`` and ``unlisted_targets`` are its checks before and
after a call; ``blocked`` and the schedule read ``hosts`` only.

A ``workload:<namespace>/<name>`` key in ``test_targets`` (#7676) is a Kubernetes
workload an emulator may run in: a call names ``workload`` in place of
``hostname`` and ``refusal`` holds it to those keys alone, no host needed.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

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
UNLISTED_TARGET = "weakness.unlisted_target"
AGENT_KEY = "agent:"
WORKLOAD_KEY = "workload:"
# A Kubernetes namespace (a DNS-1123 label): what a bare <ns>/<name> must start with.
NAMESPACE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", re.IGNORECASE)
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
    # What a weakness_test tool may test (#7380): hostnames and agent: keys.
    test_targets: Tuple[str, ...] = ()

    def listed_target(self, target: str) -> Optional[str]:
        """The listed test target ``target`` names, ignoring case, or None. A URL
        names the target its host is."""
        want = target_key(target)
        return next((t for t in self.test_targets if t.lower() == want), None)

    @property
    def workloads(self) -> Tuple[str, ...]:
        """The listed workloads as ``<ns>/<name>``, in their listed spelling."""
        return tuple(
            t[len(WORKLOAD_KEY) :]
            for t in self.test_targets
            if t.lower().startswith(WORKLOAD_KEY)
        )

    def listed_workload(self, workload: str) -> Optional[str]:
        """The listed ``<ns>/<name>`` that ``workload`` (bare or a ``workload:``
        key) names, ignoring case, or None."""
        want = workload_name(workload)
        if not want:
            return None
        return next((w for w in self.workloads if w.lower() == want.lower()), None)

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


def workload_name(value: Any) -> Optional[str]:
    """``<ns>/<name>`` of a bare workload or a ``workload:`` key, or None: both
    halves non-empty, no whitespace, neither starting '-'."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.lower().startswith(WORKLOAD_KEY):
        text = text[len(WORKLOAD_KEY) :]
    ns, slash, name = text.partition("/")
    if not slash or re.search(r"\s", text) or len(text) > MAX_HOST:
        return None
    if not ns or not name or "/" in name or ns.startswith("-") or name.startswith("-"):
        return None
    return text


def valid_target(entry: Any) -> bool:
    """One test target: an ``agent:`` or ``workload:<ns>/<name>`` Entity Key, or a
    hostname (an IP address included) that is not a URL."""
    if not valid_host(entry):
        return False
    if entry.lower().startswith(WORKLOAD_KEY):
        return workload_name(entry) is not None
    if entry.lower().startswith(AGENT_KEY):
        return len(entry) > len(AGENT_KEY)
    if "/" in entry or "@" in entry:
        return False
    if ":" not in entry:
        return True
    try:
        ipaddress.ip_address(entry)
        return True
    except ValueError:
        return False


def as_target(entry: Any) -> Any:
    """``entry`` as stored: a bare ``<ns>/<name>`` becomes its ``workload:`` key
    when ``<ns>`` is a Kubernetes namespace, so ``example.com/api`` stays refused."""
    name = workload_name(entry) if isinstance(entry, str) else None
    if name and not valid_target(entry) and NAMESPACE.match(name.partition("/")[0]):
        return WORKLOAD_KEY + entry.strip()
    return entry


def target_key(target: str) -> str:
    """``target`` as compared with the list: a URL by its host, all lowercased."""
    target = target.strip()
    # A URL parser that reads "\\" as "/" finds another host than urlsplit does.
    if "\\" in target or re.search(r"[\s\x00-\x1f]", target):
        return ""
    if "://" in target:
        try:
            return (urlsplit(target).hostname or "").lower()
        except ValueError:
            return ""
    return target.lower()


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
    # Missing reads as none listed; an entry that is not a target is dropped.
    targets = value.get("test_targets", [])
    if not isinstance(targets, list):
        logger.error("%s.test_targets is not a list; none listed", EMULATION_KEY)
        targets = []
    if bad := [t for t in targets if not valid_target(t)]:
        logger.error("%s.test_targets ignores %r", EMULATION_KEY, bad)
    schedule = {}
    for name in SCHEDULE:
        if name not in value:
            continue
        if problem := schedule_problem(name, value[name]):
            logger.error("%s.%s reads as its default: %s", EMULATION_KEY, name, problem)
        else:
            schedule[name] = value[name]
    return Emulation(
        hosts=listed,
        addresses=_address_map(listed, value.get("addresses")),
        test_targets=_unique((t for t in targets if valid_target(t)), str.lower),
        **schedule,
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
        "test_targets": list(emulation.test_targets),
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
    targets_added: Tuple[str, ...] = ()
    targets_removed: Tuple[str, ...] = ()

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
            or self.targets_added
            or self.targets_removed
        )

    # Listing a host or a test target is a loosening; dropping one a tightening.
    @property
    def adds(self) -> bool:
        return bool(self.hosts_added or self.targets_added)

    @property
    def removes(self) -> bool:
        return bool(self.hosts_removed or self.targets_removed)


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
        targets_added=tuple(
            t for t in after.test_targets if current.listed_target(t) is None
        ),
        targets_removed=tuple(
            t for t in current.test_targets if after.listed_target(t) is None
        ),
    )


def proposed(
    current: Emulation,
    hosts: Optional[List[str]],
    addresses: Optional[Dict[str, List[str]]],
    schedule: Optional[Dict[str, Any]] = None,
    test_targets: Optional[List[str]] = None,
) -> Emulation:
    """``current`` with ``hosts``, ``addresses``, each schedule field and
    ``test_targets`` put in place of what it replaces (None keeps it). Refuses,
    422, an address that is not one IP address or is keyed by a host not listed
    after the change, a schedule value out of its bounds, and a test target that
    is neither a hostname nor an ``agent:`` or ``workload:`` key."""
    listed = current.hosts if hosts is None else _unique(hosts, str.lower)
    if test_targets is not None:
        if bad := target_problem(test_targets):
            raise EmulationRefusal(422, bad)
        targets = _unique(map(as_target, test_targets), str.lower)
    else:
        targets = current.test_targets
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
        test_targets=targets,
        **fields,
    )


def target_problem(targets: List[Any]) -> Optional[str]:
    """Why ``targets`` holds an entry that is not a test target, or None."""
    bad = [t for t in targets if not valid_target(as_target(t))]
    if not bad:
        return None
    return (
        "A test target is one hostname (no whitespace, no leading '-', not a URL), "
        "an Entity Key starting 'agent:', or 'workload:<namespace>/<name>': "
        + ", ".join(repr(t) for t in bad)
    )


def update_emulation(
    *,
    actor: str,
    hosts: Optional[List[str]],
    allow: Callable[[Change], None],
    addresses: Optional[Dict[str, List[str]]] = None,
    schedule: Optional[Dict[str, Any]] = None,
    test_targets: Optional[List[str]] = None,
) -> Emulation:
    """Store the host list, the schedule, the test targets and one trail entry together.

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
        return _write_locked(actor, hosts, addresses, schedule, test_targets, allow)
    except EmulationRefusal:
        raise
    except Exception as exc:  # noqa: BLE001
        raise EmulationWriteError(f"{EMULATION_KEY} was not stored") from exc


def _write_locked(
    actor: str,
    hosts: Optional[List[str]],
    addresses: Optional[Dict[str, List[str]]],
    schedule: Optional[Dict[str, Any]],
    test_targets: Optional[List[str]],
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
        updated = proposed(current, hosts, addresses, schedule, test_targets)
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
                    "the scheduled emulation and the targets weakness tests may test",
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
            targets_added=list(change.targets_added) or None,
            targets_removed=list(change.targets_removed) or None,
        )
        return updated


def refusal(emulation: Emulation, tool: str, args: Dict[str, Any]) -> Optional[str]:
    """Why a call to ``tool``, an emulator, may not leave, or None. The caller
    asks only for a tool bound as an emulator. A call naming a ``workload`` is
    held to the listed workloads alone (#7676); any other to the host list."""
    hostname = str(args.get("hostname") or "").strip()
    workload = str(args.get("workload") or "").strip()
    if hostname and workload:
        return f"{tool} is an emulator: a call names a hostname or a workload, not both"
    if workload:
        if emulation.listed_workload(workload) is None:
            listed = ", ".join(emulation.workloads)
            return f"workload {workload!r} is not listed for emulation; " + (
                f"emulators run only in: {listed}"
                if listed
                else f"no workload is listed; list one as workload:<namespace>/<name> "
                f"under test targets in {LIMITS_POINTER}"
            )
    elif not emulation.hosts:
        return (
            f"{tool} is an emulator and no host is listed for emulation; "
            f"list the hosts it may run on under {LIMITS_POINTER}"
        )
    if not hostname and not workload and not str(args.get("handle") or "").strip():
        return (
            f"{tool} is an emulator: a call names a hostname, a workload, "
            "or a handle to read"
        )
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


def target_refusal(
    emulation: Emulation, tool: str, args: Dict[str, Any]
) -> Optional[str]:
    """Why a call to ``tool``, bound to ``weakness_test``, may not leave, or None:
    its ``target`` is listed (a URL by its host), or it carries only a handle."""
    listed = ", ".join(emulation.test_targets)
    if not emulation.test_targets:
        return (
            f"{tool} tests for weaknesses and no test target is listed; "
            f"list the targets it may test under {LIMITS_POINTER}"
        )
    target = str(args.get("target") or "").strip()
    if not target:
        if str(args.get("handle") or "").strip():
            return None
        return (
            f"{tool} tests for weaknesses: a call names a target, or a handle to read"
        )
    if target.lower().startswith(WORKLOAD_KEY):
        return (
            f"target {target!r} is a workload, listed for emulators to run in; "
            f"{tool} tests a hostname, URL or agent"
        )
    if emulation.listed_target(target) is None:
        return (
            f"target {target!r} is not listed for weakness tests; {tool} may test "
            f"only: {listed} (listed under {LIMITS_POINTER})"
        )
    return None


def unlisted_targets(emulation: Emulation, answer: Any) -> List[str]:
    """Targets the answer's ``weaknesses`` name that are not listed, once each."""
    found: List[str] = []
    for item in answer if isinstance(answer, list) else [answer]:
        weaknesses = item.get("weaknesses") if isinstance(item, dict) else None
        for w in weaknesses if isinstance(weaknesses, list) else []:
            target = str(w.get("target") or "").strip() if isinstance(w, dict) else ""
            if target and emulation.listed_target(target) is None:
                found.append(target)
    return list(_unique(found, str.lower))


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
    """Hostnames the answer's steps name that are not listed, once each, then
    the workloads not listed, as ``workload:`` keys."""
    steps = answer_steps(answer)
    hosts = [str(s.get("hostname") or "").strip() for s in steps]
    workloads = [str(s.get("workload") or "").strip() for s in steps]
    return list(
        _unique(
            [
                *(h for h in hosts if h and emulation.listed(h) is None),
                *(
                    WORKLOAD_KEY + (workload_name(w) or w)
                    for w in workloads
                    if w and emulation.listed_workload(w) is None
                ),
            ],
            str.lower,
        )
    )


def note_unlisted(tool: str, run_id: Optional[str], hosts: List[str]) -> None:
    """One trail entry for an answer with steps on unlisted hosts. Never raises:
    the answer stands either way."""
    _note(UNLISTED, tool, run_id, hosts=hosts)


def note_unlisted_targets(tool: str, run_id: Optional[str], targets: List[str]) -> None:
    """One trail entry for an answer with weaknesses on unlisted targets. Never
    raises, and nothing is stored: the answer stands either way."""
    _note(UNLISTED_TARGET, tool, run_id, targets=targets)


def _note(event: str, tool: str, run_id: Optional[str], **named: List[str]) -> None:
    from core.auth import trail_events

    try:
        with unit_of_work() as session:
            trail_events.record(
                session,
                event,
                actor=SYSTEM_PRINCIPAL_ID,
                tool=tool,
                run_id=run_id,
                **named,
            )
    except Exception:  # noqa: BLE001
        logger.exception("%s %s %s was not recorded", tool, event, named)
