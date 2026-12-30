"""What each tool answers (#5312) or carries (#5313): the one home for a binding.

Shipped bindings come from ``bindings.yaml`` beside this file; a person's,
stored on the tool's class row (``tool_effect_classes.binding``), replaces the
shipped one for that tool. The resolver binds every bound tool a deployment
carries, with no preference order. An act tool's binding is a carrier: what an
approved act of its kind calls on that server and how it reads each answer
(docs/acts.md).

A tool bound to ``emulation`` is an emulator (#5315): stored as
``{"emulation": true, "server": ...}``, held to the host list in
``core/response/emulation.py``. A tool has one binding: emulation, a capability,
or a carrier.

A tool bound to ``weakness_test`` (#7380) is an outside test tool: an ordinary
capability, stored as ``{"capability": "weakness_test", "server": ...}``, never
an emulator, held to the ``test_targets`` list on the same row.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

import yaml
from pydantic import BaseModel, ValidationError

logger = logging.getLogger(__name__)

SHIPPED_FILE = Path(__file__).with_name("bindings.yaml")
# Read-only lookups of an act's state on servers that do not carry the act.
STATE_READS_FILE = Path(__file__).with_name("state_reads.yaml")
# Vigil's own tools sit under this key and bind by bare name.
VIGIL = "vigil"
EMULATION = "emulation"
WEAKNESS_TEST = "weakness_test"

# Every capability a need may name, and a person may bind.
CAPABILITY_NAMES: Tuple[str, ...] = (
    "telemetry_search",
    "indicator_lookup",
    "findings_search",
    "entity_recall",
    "shell",
    # The Jira resolution on a run's own case (#6944).
    "ticket_resolution",
    # What the Jira ticket on a run's own case says now (#7582); never a counted source.
    "ticket_content",
    "get_finding",
    "detection_coverage",
    "intel_observable",
    "intel_indicator",
    "intel_entities",
    "intel_relationships",
    "identity_lookup",
    # The record of a host or an address in a system of record or an EDR (#5421).
    "host_record",
    # Vigil's entity lookup (#6473): declared context, facts, an address at a time.
    "entity_facts",
    # Which controls fail on a cloud resource, from a posture tool (#6709).
    "failing_controls",
    "sandbox_hash_lookup",
    "sandbox_report",
    "topology_graph",
    "topology_focus",
    "topology_legend",
    EMULATION,
    # The tests an emulator holds for a technique (#6787): a read, never an emulator.
    "emulation_tests",
    # What a CVE is, from a vulnerability database (#7371): data about the flaw.
    "vulnerability_record",
    # An outside test tool that proves weaknesses on listed targets (#7380).
    WEAKNESS_TEST,
)
BINDABLE: Tuple[str, ...] = CAPABILITY_NAMES

Source = Literal["file", "person"]


@dataclass(frozen=True)
class Binding:
    # The catalogue name, {server}_{tool} or a Vigil tool's bare name.
    tool: str
    # The integration behind it; None for Vigil's own.
    server: Optional[str]
    # What it answers; None for an act carrier.
    capability: Optional[str]
    source: Source
    # The validated carrier of an act tool (``carrier()``); None for a capability.
    carrier: Optional[Dict[str, Any]] = None
    # How entity facts reads the tool (``fact_read()``); None when it does not.
    facts: Optional[Dict[str, Any]] = None


class InvalidBinding(ValueError):
    pass


def validate(capability: Any) -> str:
    """The capability, or InvalidBinding naming what is not one."""
    if not isinstance(capability, str) or capability not in BINDABLE:
        raise InvalidBinding(
            f"{capability!r} is not a capability; one of {', '.join(BINDABLE)}"
        )
    return capability


def stored_form(
    capability: str,
    server: Optional[str],
    facts: Optional[Dict[str, Any]] = None,
    *,
    no_facts: bool = False,
) -> dict:
    """What a class row stores for a binding to ``capability``. ``no_facts``
    stores ``"facts": None``: no fact read, the shipped one not used either."""
    if capability == EMULATION:
        return {"emulation": True, "server": server}
    out = {"capability": capability, "server": server}
    if facts:
        out["facts"] = facts
    elif no_facts:
        out["facts"] = None
    return out


def catalogue_name(server: str, tool: str) -> str:
    # The registry prefixes every outside tool, even one already carrying it.
    return tool if server == VIGIL else f"{server}_{tool}"


@lru_cache(maxsize=1)
def shipped() -> Dict[str, Binding]:
    """The shipped file's bindings by catalogue name, in file order."""
    doc = yaml.safe_load(SHIPPED_FILE.read_text()) or {}
    out: Dict[str, Binding] = {}
    for server, tools in doc.items():
        for tool, value in (tools or {}).items():
            name = catalogue_name(server, tool)
            if isinstance(value, dict) and "capability" in value:
                # A capability binding with a fact read; a bad one fails the load.
                try:
                    facts = fact_read(value.get("facts"))
                except InvalidBinding as exc:
                    raise InvalidBinding(f"bindings.yaml: {name}: {exc}") from exc
                out[name] = Binding(
                    name, server, validate(value["capability"]), "file", None, facts
                )
            elif isinstance(value, dict):
                acts = carrier(value, server, tool)
                out[name] = Binding(name, server, None, "file", acts)
            else:
                out[name] = Binding(
                    name, None if server == VIGIL else server, validate(value), "file"
                )
    clash = carrier_clash(out)
    if clash:
        raise InvalidBinding(f"bindings.yaml: {clash}")
    return out


_TTL_SECONDS = 10.0
# (read at, tool name -> stored binding, whether any read has succeeded)
_stored_cache: Tuple[float, Dict[str, dict], bool] = (float("-inf"), {}, False)


def _read_stored() -> Dict[str, dict]:
    from sqlalchemy import select

    from core.storage.models import ToolEffectClass
    from core.storage.unit_of_work import unit_of_work

    query = select(ToolEffectClass.tool_name, ToolEffectClass.binding).where(
        ToolEffectClass.binding.isnot(None)
    )
    with unit_of_work() as session:
        return {name: b for name, b in session.execute(query).all()}


def stored(*, fresh: bool = False) -> Dict[str, dict]:
    """Each class row's binding, through a short cache as ``site.applied`` is
    read: every process re-reads at most every 10 s; a failed read keeps the last."""
    global _stored_cache
    now = time.monotonic()
    at, value, ok = _stored_cache
    if fresh or now - at >= _TTL_SECONDS:
        try:
            value, ok = _read_stored(), True
        except Exception as exc:  # noqa: BLE001
            logger.debug("tool bindings not read; keeping last: %s", exc)
        _stored_cache = (now, value, ok)
    return value


def invalidate() -> None:
    """Make the next read in this process go to the store."""
    global _stored_cache
    _stored_cache = (float("-inf"), _stored_cache[1], _stored_cache[2])


def merged(rows: Optional[Dict[str, dict]] = None) -> Dict[str, Binding]:
    """Every binding in force: a stored row's over the file's, file order first."""
    out = dict(shipped())
    for name, raw in sorted((stored() if rows is None else rows).items()):
        person = from_row(name, raw)
        if person is None:
            out.pop(name, None)  # {}: a person bound nothing
        else:
            out[name] = person
    return out


def from_row(name: str, raw: Optional[dict]) -> Optional[Binding]:
    """A stored row's binding; None for ``{}``, a capability no longer known, or
    a carrier that no longer validates."""
    if not raw:
        return None
    server = raw.get("server") or None
    if "act" in raw:
        if not server or not name.startswith(f"{server}_"):
            return None
        try:
            acts = carrier(raw, server, name[len(server) + 1 :])
        except InvalidBinding as exc:
            logger.warning("carrier on %s not read: %s", name, exc)
            return None
        return Binding(name, server, None, "person", acts)
    capability = EMULATION if raw.get("emulation") is True else raw.get("capability")
    if capability not in BINDABLE:
        return None
    try:
        facts = fact_read(raw.get("facts"))
    except InvalidBinding as exc:
        logger.warning("fact read on %s not read: %s", name, exc)
        facts = None
    if facts is None and "facts" not in raw:
        # Rebound to the same capability with no fact read: the shipped one stays.
        ship = shipped().get(name)
        if ship is not None and ship.capability == capability:
            facts = ship.facts
    return Binding(name, server, capability, "person", None, facts)


def tools_for(capability: str, *, fresh: bool = False) -> List[Binding]:
    """Every tool bound to ``capability``, in force now."""
    rows = stored(fresh=True) if fresh else None
    return [b for b in merged(rows).values() if b.capability == capability]


def servers_for(capability: str) -> List[str]:
    """Each outside server some tool of which answers ``capability``."""
    return list(dict.fromkeys(b.server for b in tools_for(capability) if b.server))


def emulators(*, fresh: bool = False) -> frozenset:
    """Every tool bound as an emulator now, by catalogue name. ``fresh`` reads
    the store past the cache, as a call's host check does."""
    return frozenset(b.tool for b in tools_for(EMULATION, fresh=fresh))


def is_emulator(tool: str, *, fresh: bool = False) -> bool:
    return tool in emulators(fresh=fresh)


def is_weakness_test(tool: str, *, fresh: bool = False) -> bool:
    """Whether ``tool`` is bound to ``weakness_test`` now; ``fresh`` as for emulators."""
    return any(b.tool == tool for b in tools_for(WEAKNESS_TEST, fresh=fresh))


# ---- Act carriers (#5313) ---------------------------------------------------
# The form is docs/acts.md; it changes only by addition. A carrier names bare
# tools of the act tool's own server, which the server prefixes as the registry
# does. Each reading is {read: [{field: dotted.path, map: {value: state}}],
# default: state}: the first entry whose value is in its map wins.


def _key(value: Any) -> Optional[str]:
    """A read value as a map key: YAML's ``true`` and a JSON column's ``"true"``
    match alike."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def _name(value: Any) -> bool:
    return (
        isinstance(value, str) and bool(value) and not any(c.isspace() for c in value)
    )


def _reading(raw: Any, part: str) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise InvalidBinding(f"the carrier needs {part}, a reading with a default")
    default = raw.get("default")
    if not isinstance(default, str) or not default:
        raise InvalidBinding(f"{part} needs a default state")
    entries = raw.get("read") or []
    if not isinstance(entries, list):
        raise InvalidBinding(f"{part}.read must be a list")
    read = []
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict) or not _name(entry.get("field")):
            raise InvalidBinding(f"{part}.read[{i}] needs a field")
        mapped = entry.get("map")
        if not isinstance(mapped, dict) or not mapped:
            raise InvalidBinding(f"{part}.read[{i}] needs a map")
        out = {}
        for value, state in mapped.items():
            if _key(value) is None or not isinstance(state, str) or not state:
                raise InvalidBinding(f"{part}.read[{i}].map maps {value!r} to no state")
            out[_key(value)] = state
        read.append({"field": entry["field"], "map": out})
    return {"read": read, "default": default}


def read(reading: Dict[str, Any], answer: Any) -> str:
    """The state ``answer`` reads as under ``reading``."""
    for entry in reading["read"]:
        value = answer
        for step in entry["field"].split("."):
            value = value.get(step) if isinstance(value, dict) else None
        key = _key(value)
        if key is not None and key in entry["map"]:
            return entry["map"][key]
    return reading["default"]


# Acts whose carrier takes scope_arg beside id_arg.
SCOPED_ACTS = ("block_tool", "contain_workload")
# The one act whose carrier may ask its tool for a capture of the host (#7656).
CAPTURE_ACT = "isolate_host"
# The words a capture's read answers.
CAPTURE_STATES = ("requested", "ready", "failed")


def _capture(raw: Any, tool_of) -> Dict[str, Any]:
    """The ``capture`` part (#7656): ``ask`` takes the act's id_arg and note_arg;
    ``handle`` names the field of its answer the read and the fetch take as
    their ``arg``; ``read.state`` reads requested, ready or failed."""
    if not isinstance(raw, dict):
        raise InvalidBinding("capture needs ask, handle, read and fetch")
    ask = tool_of("capture.ask", raw.get("ask"))
    if not ask:
        raise InvalidBinding("the capture part needs ask")
    if not _name(raw.get("handle")):
        raise InvalidBinding(
            "the capture part needs handle, the field of ask's answer the read and fetch take"
        )
    out: Dict[str, Any] = {"ask": ask, "handle": raw["handle"]}
    for part in ("read", "fetch"):
        value = raw.get(part)
        if not isinstance(value, dict) or not _name(value.get("arg")):
            raise InvalidBinding(f"the capture part needs {part}, with tool and arg")
        named = tool_of(f"capture.{part}.tool", value.get("tool"))
        if not named:
            raise InvalidBinding(f"the capture part needs {part}, with tool and arg")
        out[part] = {"tool": named, "arg": value["arg"]}
    if out["fetch"]["arg"] == "max_bytes":
        raise InvalidBinding("capture.fetch.arg must differ from max_bytes")
    reading = _reading(raw["read"].get("state"), "capture.read.state")
    words = {
        reading["default"],
        *(s for e in reading["read"] for s in e["map"].values()),
    }
    if words - set(CAPTURE_STATES):
        raise InvalidBinding(
            f"capture.read.state reads {sorted(words - set(CAPTURE_STATES))[0]!r}; "
            f"one of {', '.join(CAPTURE_STATES)}"
        )
    out["read"]["state"] = reading
    return out


def capture_tools(entry: Dict[str, Any]) -> List[str]:
    """The catalogue names of a carrier's capture ask, read and fetch tools."""
    part = entry.get("capture") or {}
    if not part:
        return []
    names = (part["ask"], part["read"]["tool"], part["fetch"]["tool"])
    return [catalogue_name(entry["server"], t) for t in names]


def carrier(raw: Any, server: str, tool: str) -> Dict[str, Any]:
    """The carrier ``raw`` declares on ``server``'s act tool ``tool``, every part
    filled; or InvalidBinding naming the part missing or wrong."""
    from core.response.proposal_targets import (
        DONE_STATE,
        TARGET_KIND_NOUNS,
        UNDO_VERBS,
    )

    if not isinstance(raw, dict):
        raise InvalidBinding("a carrier is an object")
    act = raw.get("act")
    if act not in DONE_STATE:
        raise InvalidBinding(
            f"act {act!r} is not an act kind; one of {', '.join(DONE_STATE)}"
        )

    def need(part: str) -> str:
        if not _name(raw.get(part)):
            raise InvalidBinding(f"the {act} carrier needs {part}")
        return raw[part]

    def tool_of(part: str, value: Any) -> Optional[str]:
        # Bare names on the act tool's own server: a prefixed one names another.
        if value in (None, ""):
            return None
        if not _name(value):
            raise InvalidBinding(f"{part} must be a bare tool name of {server}")
        return value

    # The act tool's second argument beside id_arg: a scoped block_tool's one
    # literal identity (#6229), contain_workload's policy (#7554), the rule id
    # of a block_request that takes a rule on a host (#7680). Those need it and
    # no other carrier takes one.
    scope_arg = raw.get("scope_arg")
    on_rule = (
        act == "block_request"
        and isinstance(raw.get("takes"), list)
        and ("request_rule" in raw["takes"])
    )
    if act in SCOPED_ACTS or on_rule:
        scope_arg = need("scope_arg")
    elif scope_arg is not None:
        raise InvalidBinding(
            "scope_arg goes on a block_request carrier only when it takes request_rule"
            if act == "block_request"
            else "scope_arg goes on a block_tool, contain_workload or block_request"
            f" carrier only, not {act}"
        )
    label = raw.get("carrier")
    if label is not None and (not isinstance(label, str) or not label.strip()):
        raise InvalidBinding("carrier, the label, must be text")
    out: Dict[str, Any] = {
        "act": act,
        "server": server,
        "tool": tool,
        "carrier": label,
        "id_arg": need("id_arg"),
        "note_arg": need("note_arg"),
        "scope_arg": scope_arg,
        "lookup": tool_of("lookup", raw.get("lookup")),
        "act_state": _reading(raw.get("act_state"), "act_state"),
        "state_read": None,
        "read_state": None,
        "undo": tool_of("undo", raw.get("undo")),
        "undo_from": raw.get("undo_from") or None,
        "capture": None,
    }
    if raw.get("capture") is not None:
        if act != CAPTURE_ACT:
            raise InvalidBinding(
                f"capture goes on an {CAPTURE_ACT} carrier only, not {act}"
            )
        out["capture"] = _capture(raw["capture"], tool_of)
    if out["lookup"]:
        rows = raw.get("rows")
        if rows is not None and not _name(rows):
            raise InvalidBinding("rows must name the list the lookup answers in")
        out.update(
            lookup_arg=need("lookup_arg"),
            rows=rows,
            id=need("id"),
            name=need("name"),
            state=_reading(raw.get("state"), "state"),
            takes=None,
        )
    else:
        takes = raw.get("takes")
        if not isinstance(takes, list) or not takes:
            raise InvalidBinding(
                f"the {act} carrier needs lookup, or takes: the target kinds it acts on"
            )
        unknown = [t for t in takes if t not in TARGET_KIND_NOUNS]
        if unknown:
            raise InvalidBinding(
                f"takes names {unknown[0]!r}; one of {', '.join(TARGET_KIND_NOUNS)}"
            )
        out.update(
            lookup_arg=None,
            rows=None,
            id=None,
            name=None,
            state=None,
            takes=list(takes),
        )
    state_read = raw.get("state_read")
    if state_read is not None:
        if not isinstance(state_read, dict) or not _name(state_read.get("arg")):
            raise InvalidBinding("state_read needs tool and arg")
        tool_read = tool_of("state_read.tool", state_read.get("tool"))
        if not tool_read:
            raise InvalidBinding("state_read needs tool and arg")
        out["state_read"] = {"tool": tool_read, "arg": state_read["arg"]}
        out["read_state"] = _reading(raw.get("read_state"), "read_state")
    if (act in SCOPED_ACTS or on_rule) and out["lookup"]:
        raise InvalidBinding(f"{act} takes its target as is: drop lookup")
    if scope_arg in (out["id_arg"], out["note_arg"]):
        raise InvalidBinding("scope_arg must differ from id_arg and note_arg")
    if out["undo"] and act not in UNDO_VERBS:
        raise InvalidBinding(f"{act} has no undo: drop undo")
    if out["undo_from"] and (not out["undo"] or not _name(out["undo_from"])):
        raise InvalidBinding("undo_from names a field of the act's answer, beside undo")
    return out


def stored_carrier(value: Dict[str, Any]) -> Dict[str, Any]:
    """A carrier as a class row stores it: the act tool is the row's own name."""
    return {k: v for k, v in value.items() if k != "tool"}


def carrier_clash(
    found: Dict[str, Binding], involving: Optional[str] = None
) -> Optional[str]:
    """Why ``found`` holds two carriers of one act kind on one server (one of
    them ``involving`` when given), or None."""
    seen: Dict[Tuple[str, str], str] = {}
    for name, b in found.items():
        if b.carrier:
            key = (b.carrier["server"], b.carrier["act"])
            other = seen.setdefault(key, name)
            if other != name and involving in (None, name, other):
                return (
                    f"{key[0]} already carries {key[1]} through "
                    f"{name if other == involving else other}: "
                    "a server carries at most one per act kind"
                )
    return None


def carriers(act: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every carrier in force, of ``act`` when given, in file order. Where a
    server would carry one kind twice (a shipped carrier added since a person
    bound one), the person's wins, then the first."""
    found = [b for b in merged().values() if b.carrier]
    person = {(b.server, b.carrier["act"]) for b in found if b.source == "person"}
    out, seen = [], set()
    for b in found:
        key = (b.server, b.carrier["act"])
        if key in seen or (b.source == "file" and key in person):
            continue
        seen.add(key)
        if act is None or key[1] == act:
            out.append(b.carrier)
    return out


def ever_carries(tool: str) -> Optional[str]:
    """The act kind ``tool`` carries now or as shipped: a person's reversal hold
    on a shipped act tool outlives unbinding it."""
    for b in (merged().get(tool), shipped().get(tool)):
        if b is not None and b.carrier:
            return b.carrier["act"]
    return None


def refusal(found: Dict[str, Any], target: str) -> Optional[str]:
    """Why a keyless carrier can't act on ``target``, or None when it takes it."""
    from core.response.proposal_targets import TARGET_KIND_NOUNS, target_kind

    kind = target_kind(target)
    if kind in found["takes"]:
        return None
    takes = " or ".join(TARGET_KIND_NOUNS[t] for t in found["takes"])
    seen = TARGET_KIND_NOUNS.get(kind, kind)
    return f"{found['carrier'] or found['server']} takes {takes}, not {seen}"


def lookup_args(found: Dict[str, Any], target: str) -> Dict[str, str]:
    """The lookup argument, filled into the lookup's template when it has one.
    Never called with an address: a vendor knows only the last machine to hold
    one, so containment refuses it before any lookup."""
    template = found.get("template")
    if template:
        return {found["lookup_arg"]: template.format(target=_quoted(target))}
    return {found["lookup_arg"]: target}


def _quoted(value: str) -> str:
    """``value`` inside a single-quoted query string: a quote or backslash escaped."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _state_reading(raw: Any, where: str) -> Dict[str, Any]:
    """A state lookup's reading: a carrier's, with at least one field to read, as
    a reading with none would read every record as its default."""
    reading = _reading(raw, f"{where} state")
    if not reading["read"]:
        raise InvalidBinding(f"{where}: state needs a field to read")
    return reading


@lru_cache(maxsize=1)
def state_reads() -> Tuple[Dict[str, Any], ...]:
    """The shipped read-only state lookups (``state_reads.yaml``), each shaped as
    a lookup carrier reads: server, act, lookup, its arguments, rows, name and
    state. A server here carries nothing: none of these is ever called to act."""
    from core.response.approval_service import CONTAINMENT_TYPES

    doc = yaml.safe_load(STATE_READS_FILE.read_text()) or {}
    if not isinstance(doc, dict):
        raise InvalidBinding("state_reads.yaml: servers must be a mapping")
    out: List[Dict[str, Any]] = []
    for server, tools in doc.items():
        if not isinstance(tools, dict) or not _name(server):
            raise InvalidBinding(f"state_reads.yaml: {server} must map its tools")
        for tool, raw in tools.items():
            where = f"state_reads.yaml: {server}.{tool}"
            if not _name(tool):
                raise InvalidBinding(f"{where} is not a bare tool name")
            if not isinstance(raw, dict) or raw.get("reads") not in CONTAINMENT_TYPES:
                raise InvalidBinding(f"{where} reads no act kind")
            for part in ("lookup_arg", "name"):
                if not _name(raw.get(part)):
                    raise InvalidBinding(f"{where} needs {part}")
            rows = raw.get("rows")
            if rows is not None and not _name(rows):
                raise InvalidBinding(f"{where}: rows must name the list it answers in")
            templates = {}
            for part in ("template",):
                value = raw.get(part)
                if value is not None and (
                    not isinstance(value, str) or "{target}" not in value
                ):
                    raise InvalidBinding(f"{where}: {part} must hold {{target}}")
                if value is not None:
                    try:
                        value.format(target="x")
                    except (KeyError, IndexError, ValueError) as exc:
                        raise InvalidBinding(
                            f"{where}: {part} has a field besides {{target}}"
                        ) from exc
                templates[part] = value
            out.append(
                {
                    "server": server,
                    "act": raw["reads"],
                    "lookup": tool,
                    "lookup_arg": raw["lookup_arg"],
                    **templates,
                    "rows": rows,
                    "name": raw["name"],
                    "state": _state_reading(raw.get("state"), where),
                }
            )
    return tuple(out)


# ---- Fact reads (#5422) -----------------------------------------------------
# How entity facts reads a capability binding's tool; the form is
# docs/entity-facts.md. {label, kinds: {kind: [call]}, list?, grants?, at?};
# kinds may be left out beside at. Each call is
# {tool?, args, rows?, optional?, while_none?, fields: {label: path | [paths] |
# {path, map, each, unless}}}. The fields are the allowlist: nothing else a
# source answers is stored.

# Parts of a label or path naming what entity facts never stores. Names, not
# meanings: a field called "notes" holding a password passes.
_NEVER_EXACT = frozenset(
    "key keys pin pins seed seeds hr pay dob ssn otp totp hotp mfa 2fa pwd pw"
    " secret secrets factor factors iban".split()
)
_NEVER_PREFIX = (
    "password", "passwd", "passphrase", "passkey", "credential", "token", "hash",
    "apikey", "privatekey", "accesskey", "authenticat", "authmethod", "recovery",
    "salary", "salaries", "compensation", "payroll", "wage", "bonus", "benefit",
    "health", "medical", "diagnos", "disabilit", "employee", "hire",
    "termination", "birth",
)  # fmt: skip
# Checked against the words run together, so client_secret or api-key match too.
_NEVER_COMPOUND = (
    "apikey", "privatekey", "accesskey", "passcode", "clientsecret",
    "socialsecurity", "nationalid", "bankaccount", "authmethod",
)  # fmt: skip


def _words(text: str) -> List[str]:
    import re

    # camelCase and an acronym before a word (MFAEnabled) split apart.
    spaced = re.sub(r"([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])", r"\1\3 \2\4", text)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


def never_stored(text: str) -> Optional[str]:
    """The word in ``text`` naming something entity facts never stores, or None."""
    words = _words(text)
    for word in words:
        if word in _NEVER_EXACT or word.startswith(_NEVER_PREFIX):
            return word
    joined = "".join(words)
    return next((c for c in _NEVER_COMPOUND if c in joined), None)


def _paths(raw: Any, where: str) -> List[str]:
    paths = [raw] if isinstance(raw, str) else raw
    if not isinstance(paths, list) or not all(_name(p) for p in paths):
        raise InvalidBinding(f"{where} needs a dotted path or a list of them")
    return list(paths)


def _fact_field(label: Any, raw: Any, before: List[str], where: str) -> Dict[str, Any]:
    if not isinstance(label, str) or not label.strip():
        raise InvalidBinding(f"{where}: a field needs a label")
    where = f"{where} field {label!r}"
    if label.strip().lower() == "found":
        raise InvalidBinding(f"{where}: found is how a source says it knows none")
    spec = raw if isinstance(raw, dict) else {"path": raw}
    unknown = set(spec) - {"path", "map", "each", "unless"}
    if unknown:
        raise InvalidBinding(
            f"{where} has {sorted(unknown)[0]!r}; path, map, each or unless"
        )
    each = spec.get("each")
    if each is not None and not _name(each):
        raise InvalidBinding(f"{where}: each must be a dotted path")
    # With each and no path: each record of the answer.
    paths = [] if each and spec.get("path") is None else _paths(spec.get("path"), where)
    mapped = spec.get("map")
    if mapped is not None:
        if not isinstance(mapped, dict) or not mapped:
            raise InvalidBinding(f"{where}: map must map values to text")
        out_map = {}
        for value, shown in mapped.items():
            if _key(value) is None or not isinstance(shown, (str, int, float)):
                raise InvalidBinding(f"{where}: map maps {value!r} to nothing kept")
            out_map[_key(value)] = shown
        mapped = out_map
    unless = spec.get("unless")
    if unless is not None and unless not in before:
        raise InvalidBinding(f"{where}: unless must name a field listed before it")
    for text in [label, *paths, *([each] if each else [])]:
        word = never_stored(text)
        if word:
            raise InvalidBinding(
                f"{where} names {text!r}, and entity facts never stores {word}: "
                "credentials, keys, tokens, secrets, authentication factors, "
                "recovery codes, or HR, health or compensation data"
            )
    return {"path": paths, "map": mapped, "each": each, "unless": unless}


def _template(value: Any, where: str, names: Tuple[str, ...] = ("value",)) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            _template(v, f"{where}.{k}", names)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _template(v, f"{where}[{i}]", names)
    elif isinstance(value, str):
        import string

        try:
            parts = list(string.Formatter().parse(value))
        except ValueError as exc:
            raise InvalidBinding(f"{where} has an unmatched brace") from exc
        # {value} (and an at call's {from}, {to}) alone: no other field,
        # attribute, index, conversion or format.
        if any(
            f is not None and (f not in names or spec or conv)
            for _, f, spec, conv in parts
        ):
            shown = ", ".join(f"{{{n}}}" for n in names)
            raise InvalidBinding(f"{where} has a field besides {shown}")
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise InvalidBinding(f"{where} is not an argument value")


def _fact_call(raw: Any, where: str) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise InvalidBinding(f"{where} must be a call")
    unknown = set(raw) - {"tool", "args", "rows", "optional", "while_none", "fields"}
    if unknown:
        raise InvalidBinding(f"{where} has {sorted(unknown)[0]!r}")
    tool = raw.get("tool")
    if tool is not None and not _name(tool):
        raise InvalidBinding(f"{where}: tool must be a bare tool name of the server")
    args = raw.get("args") or {}
    if not isinstance(args, dict):
        raise InvalidBinding(f"{where}: args must map argument names to values")
    _template(args, f"{where}.args")
    rows = raw.get("rows")
    if rows is not None and not _name(rows):
        raise InvalidBinding(f"{where}: rows must name the list the answer holds")
    if rows and (word := never_stored(rows)):
        raise InvalidBinding(
            f"{where}: rows names {rows!r}, and entity facts never stores {word}"
        )
    fields = raw.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise InvalidBinding(f"{where} needs fields: label to dotted path")
    out_fields: Dict[str, Any] = {}
    for label, spec in fields.items():
        out_fields[label] = _fact_field(label, spec, list(out_fields), where)
    flags = {k: raw.get(k, False) for k in ("optional", "while_none")}
    if any(not isinstance(v, bool) for v in flags.values()):
        raise InvalidBinding(f"{where}: optional and while_none are true or false")
    return {"tool": tool, "args": args, "rows": rows, **flags, "fields": out_fields}


def fact_read(raw: Any) -> Optional[Dict[str, Any]]:
    """The fact read ``raw`` declares, every part filled; None for none; or
    InvalidBinding naming the part or field refused."""
    from core.memory.recall_contract import ENTITY_KEY_TYPES

    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise InvalidBinding("a fact read is an object: label and kinds")
    unknown = set(raw) - {
        "label",
        "kinds",
        "list",
        "grants",
        "links",
        "at",
        "traffic",
        "controls",
        "vulnerability",
    }
    if unknown:
        raise InvalidBinding(
            f"the fact read has {sorted(unknown)[0]!r}; "
            "label, kinds, list, grants, links, at, traffic, controls or vulnerability"
        )
    label = raw.get("label")
    if not isinstance(label, str) or not label.strip():
        raise InvalidBinding("the fact read needs a label, how the prompt names it")
    kinds = raw.get("kinds")
    # A fact read with an at (#6473), traffic (#6516), controls (#6709) or
    # vulnerability (#7371) part needs no kinds.
    if kinds in (None, {}) and any(
        raw.get(p) is not None for p in ("at", "traffic", "controls", "vulnerability")
    ):
        kinds = {}
    elif not isinstance(kinds, dict) or not kinds:
        raise InvalidBinding("the fact read needs kinds: Entity Key kind to calls")
    out: Dict[str, List[Dict[str, Any]]] = {}
    for kind, calls in kinds.items():
        if kind not in ENTITY_KEY_TYPES:
            raise InvalidBinding(
                f"kind {kind!r} is not an Entity Key kind; one of {', '.join(ENTITY_KEY_TYPES)}"
            )
        if not isinstance(calls, list) or not calls:
            raise InvalidBinding(f"kinds.{kind} needs a list of calls")
        out[kind] = [_fact_call(c, f"kinds.{kind}[{i}]") for i, c in enumerate(calls)]
    read: Dict[str, Any] = {"label": label.strip(), "kinds": out}
    if raw.get("list") is not None:
        read["list"] = _fact_list(raw["list"])
    if raw.get("at") is not None:
        read["at"] = _fact_at(raw["at"])
    if raw.get("traffic") is not None:
        read["traffic"] = _fact_traffic(raw["traffic"])
    if raw.get("controls") is not None:
        read["controls"] = _fact_controls(raw["controls"])
    if raw.get("vulnerability") is not None:
        read["vulnerability"] = _fact_vulnerability(raw["vulnerability"])
    grants = raw.get("grants")
    if grants is not None:
        # The fields that are grants (#5806): labels some call already declares.
        if not isinstance(grants, list) or not all(
            isinstance(g, str) and g.strip() for g in grants
        ):
            raise InvalidBinding("grants lists field labels the fact read declares")
        labels = {f for calls in out.values() for c in calls for f in c["fields"]}
        for g in grants:
            if g.strip() not in labels:
                raise InvalidBinding(
                    f"grants names {g!r}, a field label no call of the fact read declares"
                )
        read["grants"] = list(dict.fromkeys(g.strip() for g in grants))
    links = raw.get("links")
    if links is not None:
        # The fields that state an Entity Link (#6581): label -> the key kind its
        # values mint. Never agent: an agent is not the identity it acts as.
        if not isinstance(links, dict) or not links:
            raise InvalidBinding("links maps field labels to Entity Key kinds")
        labels = {f for calls in out.values() for c in calls for f in c["fields"]}
        kinds_ok = [k for k in ENTITY_KEY_TYPES if k != "agent"]
        marked: Dict[str, str] = {}
        for name, kind in links.items():
            name = str(name).strip()
            if name not in labels:
                raise InvalidBinding(
                    f"links names {name!r}, a field label no call of the fact read declares"
                )
            if kind not in kinds_ok:
                raise InvalidBinding(
                    f"links.{name}: {kind!r} is not an Entity Key kind a link may "
                    f"mint; one of {', '.join(kinds_ok)}"
                )
            marked[name] = kind
        read["links"] = marked
    return read


def _fact_list(raw: Any) -> Dict[str, Any]:
    """The listing part (#5426): what the Day 1 site module pages through to
    count a system of record's records. {calls: [{tool?, args}], page: {limit,
    offset, size}, rows, total?, names, addresses, role?}; names and addresses
    are paths into each record, read as Entity Keys and never stored; role
    (#5840) is one path, compared with the declared roles and never stored."""
    where = "list"
    if not isinstance(raw, dict):
        raise InvalidBinding(
            "list is an object: calls, page, rows, names, addresses, role"
        )
    unknown = set(raw) - {
        "calls",
        "page",
        "rows",
        "total",
        "names",
        "addresses",
        "role",
    }
    if unknown:
        raise InvalidBinding(f"list has {sorted(unknown)[0]!r}")
    calls = raw.get("calls")
    if not isinstance(calls, list) or not calls:
        raise InvalidBinding("list needs calls: one per kind of record")
    out_calls = []
    for i, call in enumerate(calls):
        at = f"list.calls[{i}]"
        if not isinstance(call, dict) or set(call) - {"tool", "args"}:
            raise InvalidBinding(f"{at} is {{tool?, args}}")
        tool = call.get("tool")
        if tool is not None and not _name(tool):
            raise InvalidBinding(f"{at}: tool must be a bare tool name of the server")
        args = call.get("args") or {}
        if not isinstance(args, dict):
            raise InvalidBinding(f"{at}: args must map argument names to values")
        _template(args, f"{at}.args")
        if "{value}" in json.dumps(args):
            raise InvalidBinding(f"{at}: a listing has no {{value}} to fill in")
        out_calls.append({"tool": tool, "args": args})
    page = raw.get("page")
    if (
        not isinstance(page, dict)
        or set(page) != {"limit", "offset", "size"}
        or not (_name(page["limit"]) and _name(page["offset"]))
        or not isinstance(page["size"], int)
        or isinstance(page["size"], bool)
        or page["size"] < 1
    ):
        raise InvalidBinding(
            f"{where}.page is {{limit, offset, size}}: two argument names and a page size"
        )
    rows, total = raw.get("rows"), raw.get("total")
    if not _name(rows):
        raise InvalidBinding(f"{where}.rows must name the list the answer holds")
    if total is not None and not _name(total):
        raise InvalidBinding(f"{where}.total must be a dotted path")
    out: Dict[str, Any] = {"calls": out_calls, "page": dict(page), "rows": rows}
    out["total"] = total
    # role (#5840) is optional: one path, compared by the site module, never kept.
    for part in ("names", "addresses", "role"):
        if part == "role" and raw.get(part) is None:
            out[part] = None
            continue
        if part == "role" and not _name(raw[part]):
            raise InvalidBinding(f"{where}.role must be one dotted path")
        paths = _paths(raw.get(part), f"{where}.{part}")
        for text in paths:
            if word := never_stored(text):
                raise InvalidBinding(
                    f"{where}.{part} names {text!r}, and entity facts never stores {word}"
                )
        out[part] = paths[0] if part == "role" else paths
    return out


def _fact_at(raw: Any) -> Dict[str, Any]:
    """The address-at-a-time part (#6473): which hosts held an address near a
    time. {calls: [{tool?, args}], rows, host, first_seen, last_seen,
    window_minutes?, keeps_days?, target?}. Args fill {value} (the address),
    {from} and {to} (the window, ISO 8601 UTC); rows is a dotted path to the
    records in the answer; host, first_seen and last_seen are paths into each
    record; target names the argument that says what was searched, with the
    integration config field (and a default) read when the call leaves it out."""
    where = "at"
    parts = {"calls", "rows", "host", "first_seen", "last_seen"}
    if not isinstance(raw, dict):
        raise InvalidBinding(f"at is an object: {', '.join(sorted(parts))}")
    unknown = set(raw) - parts - {"window_minutes", "keeps_days", "target"}
    if unknown:
        raise InvalidBinding(f"at has {sorted(unknown)[0]!r}")
    calls = raw.get("calls")
    if not isinstance(calls, list) or not calls:
        raise InvalidBinding("at needs calls: each asks the source for one window")
    out_calls = []
    for i, call in enumerate(calls):
        here = f"at.calls[{i}]"
        if not isinstance(call, dict) or set(call) - {"tool", "args"}:
            raise InvalidBinding(f"{here} is {{tool?, args}}")
        tool = call.get("tool")
        if tool is not None and not _name(tool):
            raise InvalidBinding(f"{here}: tool must be a bare tool name of the server")
        args = call.get("args") or {}
        if not isinstance(args, dict):
            raise InvalidBinding(f"{here}: args must map argument names to values")
        _template(args, f"{here}.args", ("value", "from", "to"))
        out_calls.append({"tool": tool, "args": args})
    if not _name(raw.get("rows")):
        raise InvalidBinding(f"{where}.rows must be a dotted path to the records")
    out: Dict[str, Any] = {"calls": out_calls, "rows": raw["rows"]}
    for part in ("host", "first_seen", "last_seen"):
        out[part] = _paths(raw.get(part), f"{where}.{part}")
    for text in [raw["rows"], *out["host"], *out["first_seen"], *out["last_seen"]]:
        # A bare "key" is an aggregation bucket's value (Elastic's terms), not a key.
        if text != "key" and (word := never_stored(text)):
            raise InvalidBinding(
                f"{where} names {text!r}, and entity facts never stores {word}"
            )
    for part, default in (("window_minutes", 60), ("keeps_days", None)):
        v = raw.get(part, default)
        if v is not None and (
            not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 100_000
        ):
            raise InvalidBinding(f"{where}.{part} is a whole number from 1")
        out[part] = v
    target = raw.get("target")
    if target is not None:
        if not isinstance(target, dict) or not _name(target.get("arg")):
            raise InvalidBinding(f"{where}.target is {{arg, config?, default?}}")
        if set(target) - {"arg", "config", "default"} or not all(
            v is None or _name(v) for v in target.values()
        ):
            raise InvalidBinding(f"{where}.target is {{arg, config?, default?}}")
        target = {k: target.get(k) for k in ("arg", "config", "default")}
    out["target"] = target
    return out


# Vigil's five severity words, worst first (#6709); a controls part maps onto them.
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
# What a controls answer may say about the read as a whole, by path into it.
CONTROLS_SAID = ("set_up", "covers", "more", "paged", "remediation", "alerts")


def _fact_controls(raw: Any) -> Dict[str, Any]:
    """The failing-controls part (#6709): which controls fail on a resource.
    {kinds, list, one, rows, id, severity?, title?, remediation_url?,
    resource?, alert_id?, severity_map?, scope?, prefix?, said?, unverified?}. list is one
    call filling {value}; one reads a single control, filling {value} and
    {control}. rows is a dotted path to the records; id, severity, title,
    remediation_url, resource (which resource a row is on: required with
    prefix) and alert_id (the stored alert's external_id) are paths into each
    record. severity_map maps the tool's words onto Vigil's five; scope is
    {arg, config, default?}, as at.target, for an argument from the
    integration's settings. prefix: the tool takes a value whose only * is
    last. said maps set_up (false: not a source), covers, more, paged,
    remediation and alerts (the text every alert ID of the tool starts with)
    to paths into the answer itself. unverified is the line every
    row of the tool carries until a run against the real tool passes."""
    from core.memory.recall_contract import ENTITY_KEY_TYPES

    where = "controls"
    if not isinstance(raw, dict):
        raise InvalidBinding("controls is an object: kinds, list, one, rows, id")
    allowed = {
        "kinds",
        "list",
        "one",
        "rows",
        "id",
        "severity",
        "title",
        "remediation_url",
        "resource",
        "alert_id",
        "severity_map",
        "scope",
        "prefix",
        "said",
        "unverified",
    }
    unknown = set(raw) - allowed
    if unknown:
        raise InvalidBinding(f"controls has {sorted(unknown)[0]!r}")
    kinds = raw.get("kinds")
    if (
        not isinstance(kinds, list)
        or not kinds
        or any(k not in ENTITY_KEY_TYPES or k == "agent" for k in kinds)
    ):
        raise InvalidBinding(
            f"{where}.kinds lists the Entity Key kinds it reads, of "
            f"{', '.join(k for k in ENTITY_KEY_TYPES if k != 'agent')}"
        )
    out: Dict[str, Any] = {"kinds": list(dict.fromkeys(kinds))}
    for part, names in (("list", ("value",)), ("one", ("value", "control"))):
        call = raw.get(part)
        here = f"{where}.{part}"
        if not isinstance(call, dict) or set(call) - {"tool", "args"}:
            raise InvalidBinding(f"{here} is {{tool?, args}}")
        tool = call.get("tool")
        if tool is not None and not _name(tool):
            raise InvalidBinding(f"{here}: tool must be a bare tool name of the server")
        args = call.get("args") or {}
        if not isinstance(args, dict):
            raise InvalidBinding(f"{here}: args must map argument names to values")
        _template(args, f"{here}.args", names)
        for name in names:
            if f"{{{name}}}" not in json.dumps(args):
                raise InvalidBinding(f"{here}.args must fill {{{name}}}")
        out[part] = {"tool": tool, "args": args}
    if not _name(raw.get("rows")):
        raise InvalidBinding(f"{where}.rows must be a dotted path to the records")
    out["rows"] = raw["rows"]
    prefix = raw.get("prefix", False)
    if not isinstance(prefix, bool):
        raise InvalidBinding(f"{where}.prefix is true or false")
    out["prefix"] = prefix
    for part in (
        "id",
        "severity",
        "title",
        "remediation_url",
        "resource",
        "alert_id",
    ):
        if raw.get(part) is None:
            if part == "id" or (part == "resource" and prefix):
                why = "with prefix true, " if part == "resource" else ""
                raise InvalidBinding(f"{where}.{part}: {why}a path is needed")
            out[part] = []
            continue
        out[part] = _paths(raw[part], f"{where}.{part}")
    mapped = raw.get("severity_map")
    if mapped is not None:
        if not isinstance(mapped, dict) or not mapped:
            raise InvalidBinding(f"{where}.severity_map maps the tool's words")
        out_map = {}
        for value, word in mapped.items():
            if _key(value) is None or word not in SEVERITIES:
                raise InvalidBinding(
                    f"{where}.severity_map maps {value!r} to none of "
                    f"{', '.join(SEVERITIES)}"
                )
            out_map[_key(value)] = word
        mapped = out_map
    out["severity_map"] = mapped
    scope = raw.get("scope")
    if scope is not None:
        if (
            not isinstance(scope, dict)
            or not _name(scope.get("arg"))
            or set(scope) - {"arg", "config", "default"}
            or not all(v is None or _name(v) for v in scope.values())
        ):
            raise InvalidBinding(f"{where}.scope is {{arg, config?, default?}}")
        scope = {k: scope.get(k) for k in ("arg", "config", "default")}
    out["scope"] = scope
    said = raw.get("said") or {}
    if not isinstance(said, dict) or set(said) - set(CONTROLS_SAID):
        raise InvalidBinding(
            f"{where}.said maps {', '.join(CONTROLS_SAID)} to paths into the answer"
        )
    if not all(_name(v) for v in said.values()):
        raise InvalidBinding(f"{where}.said: each is one dotted path")
    out["said"] = dict(said)
    unverified = raw.get("unverified")
    if unverified is not None and (
        not isinstance(unverified, str) or not unverified.strip()
    ):
        raise InvalidBinding(f"{where}.unverified is the line its rows carry")
    out["unverified"] = unverified.strip() if unverified else None
    paths = [out["rows"], *said.values()]
    paths += [p for k in ("id", "severity", "title", "resource") for p in out[k]]
    for text in paths:
        if word := never_stored(text):
            raise InvalidBinding(
                f"{where} names {text!r}, and entity facts never stores {word}"
            )
    return out


def _fact_vulnerability(raw: Any) -> Dict[str, Any]:
    """The vulnerability record part (#7371): what one CVE is. {calls:
    [fact call], unverified?}; each call is a ``kinds`` call whose {value} is
    the CVE ID. unverified is the line every answer of the tool carries until a
    run against a real database passes."""
    where = "vulnerability"
    if not isinstance(raw, dict) or set(raw) - {"calls", "unverified"}:
        raise InvalidBinding(f"{where} is an object: calls, unverified")
    calls = raw.get("calls")
    if not isinstance(calls, list) or not calls:
        raise InvalidBinding(f"{where} needs calls: one or more fact calls")
    out = [_fact_call(c, f"{where}.calls[{i}]") for i, c in enumerate(calls)]
    for i, call in enumerate(out):
        if "{value}" not in json.dumps(call["args"]):
            raise InvalidBinding(f"{where}.calls[{i}].args must fill {{value}}")
    unverified = raw.get("unverified")
    if unverified is not None and (
        not isinstance(unverified, str) or not unverified.strip()
    ):
        raise InvalidBinding(f"{where}.unverified is the line its answers carry")
    return {"calls": out, "unverified": unverified.strip() if unverified else None}


def controls_args(
    call: Dict[str, Any], value: str, control: Optional[str] = None
) -> Dict[str, Any]:
    """A controls call's arguments with {value} and {control} filled in."""
    filled = {"value": value, "control": control or ""}

    def fill(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: fill(x) for k, x in v.items()}
        if isinstance(v, list):
            return [fill(x) for x in v]
        if isinstance(v, str):
            whole = v[1:-1] if v.startswith("{") and v.endswith("}") else None
            if whole in filled:
                return filled[whole]
            return v.format(**{k: _quoted(x) for k, x in filled.items()})
        return v

    return fill(call["args"])


def controls_records(part: Dict[str, Any], rows: Any) -> List[Dict[str, str]]:
    """Each record of a controls answer as {id, severity, title,
    remediation_url, resource, alert_id}; a record with no id is left out.
    A severity the map does not name reads as the tool wrote it, upper-cased."""
    head = rows[0] if isinstance(rows, list) and rows else rows
    records = _at(head, part["rows"]) if isinstance(head, dict) else None

    def first(record: Any, paths: List[str]) -> str:
        for path in paths:
            v = _kept(_at(record, path))
            if v not in (None, "", []) and not isinstance(v, list):
                return str(v)
        return ""

    out = []
    for record in records if isinstance(records, list) else []:
        row = {
            k: first(record, part[k])
            for k in ("id", "severity", "title", "remediation_url", "resource")
        }
        row["alert_id"] = first(record, part["alert_id"])
        if not row["id"]:
            continue
        mapped = part["severity_map"] or {}
        row["severity"] = str(mapped.get(row["severity"], row["severity"])).upper()
        out.append(row)
    return out


def controls_said(part: Dict[str, Any], rows: Any) -> Dict[str, Any]:
    """What the answer says about the read as a whole, by the part's said paths."""
    head = rows[0] if isinstance(rows, list) and rows else rows
    if not isinstance(head, dict):
        return {}
    return {k: _kept(_at(head, p)) for k, p in part["said"].items()}


def severity_rank(word: str) -> int:
    """Where a severity word sorts, worst first; any other word last."""
    return SEVERITIES.index(word) if word in SEVERITIES else len(SEVERITIES)


def controls_tools(facts: Dict[str, Any], tool: str) -> List[str]:
    """Every bare tool the controls part calls."""
    part = facts.get("controls") or {}
    calls = [part[c] for c in ("list", "one") if part.get(c)]
    return list(dict.fromkeys(c["tool"] or tool for c in calls))


def at_args(call: Dict[str, Any], value: str, start: str, end: str) -> Dict[str, Any]:
    """An at call's arguments with the address and window filled in, as
    ``fact_args`` fills ``{value}``."""
    filled = {"value": value, "from": start, "to": end}

    def fill(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: fill(x) for k, x in v.items()}
        if isinstance(v, list):
            return [fill(x) for x in v]
        if isinstance(v, str):
            whole = v[1:-1] if v.startswith("{") and v.endswith("}") else None
            if whole in filled:
                return filled[whole]
            return v.format(**{k: _quoted(x) for k, x in filled.items()})
        return v

    return fill(call["args"])


def at_records(at: Dict[str, Any], rows: Any) -> List[Dict[str, Any]]:
    """(host, first seen, last seen) of each record an at answer holds; a record
    with no host is left out."""
    head = rows[0] if isinstance(rows, list) and rows else rows
    records = _at(head, at["rows"]) if isinstance(head, dict) else None

    def first(record: Any, paths: List[str]) -> Any:
        for path in paths:
            v = _kept(_at(record, path))
            if v not in (None, "", []):
                return v
        return None

    out = []
    for record in records if isinstance(records, list) else []:
        host = first(record, at["host"])
        if host is not None and not isinstance(host, list):
            out.append(
                {
                    "host": str(host),
                    "first_seen": first(record, at["first_seen"]),
                    "last_seen": first(record, at["last_seen"]),
                }
            )
    return out


# A traffic part's placeholders (#6516). The first pass reads crown jewels and
# admin-type access, so only it may name the addresses and ports.
TRAFFIC_FIRST = ("from", "to", "limit", "addresses", "ports")
TRAFFIC_SECOND = ("from", "to", "limit")


def _stored_path(text: str) -> Optional[str]:
    """``never_stored`` for a path into an aggregation bucket: a leading ``key``
    (the bucket's value, or a composite bucket's object) and ``doc_count`` pass."""
    if text in ("key", "doc_count"):
        return None
    return never_stored(text[4:] if text.startswith("key.") else text)


def _fact_traffic(raw: Any) -> Dict[str, Any]:
    """The daily traffic part (#6516): totals between declared ends.
    {first, second, rows, source, destination, port, count?, outcome?, blocked?,
    first_seen?, last_seen?, direction?, limit?, target?}. first and second are
    call lists; each call's args fill {from}, {to} (the day, ISO 8601 UTC) and
    {limit} (the row limit plus one), and the first pass's {addresses} (the
    crown jewels' cidr:/ip: selectors) and {ports} (the admin-type ports). rows
    is a dotted path to the records; the rest are paths into each record, read
    in memory and never stored. target is {arg, config}: the integration field
    that names what is searched, with no default."""
    where = "traffic"
    parts = {"first", "second", "rows", "source", "destination", "port"}
    if not isinstance(raw, dict):
        raise InvalidBinding(f"traffic is an object: {', '.join(sorted(parts))}")
    optional = {"count", "outcome", "blocked", "first_seen", "last_seen"}
    unknown = set(raw) - parts - optional - {"direction", "limit", "target"}
    if unknown:
        raise InvalidBinding(f"traffic has {sorted(unknown)[0]!r}")
    out: Dict[str, Any] = {}
    for part, names in (("first", TRAFFIC_FIRST), ("second", TRAFFIC_SECOND)):
        calls = raw.get(part)
        if not isinstance(calls, list) or not calls:
            raise InvalidBinding(f"traffic needs {part}: the calls of that pass")
        out[part] = []
        for i, call in enumerate(calls):
            here = f"traffic.{part}[{i}]"
            if not isinstance(call, dict) or set(call) - {"tool", "args"}:
                raise InvalidBinding(f"{here} is {{tool?, args}}")
            tool = call.get("tool")
            if tool is not None and not _name(tool):
                raise InvalidBinding(
                    f"{here}: tool must be a bare tool name of the server"
                )
            args = call.get("args") or {}
            if not isinstance(args, dict):
                raise InvalidBinding(f"{here}: args must map argument names to values")
            text = json.dumps(args)
            if part == "second" and ("{addresses}" in text or "{ports}" in text):
                raise InvalidBinding(
                    f"{here}: the second pass reads all traffic; "
                    "{addresses} and {ports} are the first pass's"
                )
            _template(args, f"{here}.args", names)
            out[part].append({"tool": tool, "args": args})
    if not _name(raw.get("rows")):
        raise InvalidBinding(f"{where}.rows must be a dotted path to the records")
    out["rows"] = raw["rows"]
    for part in ("source", "destination", "port"):
        out[part] = _paths(raw.get(part), f"{where}.{part}")
    for part in ("count", "outcome", "first_seen", "last_seen"):
        v = raw.get(part)
        out[part] = None if v is None else _paths(v, f"{where}.{part}")
    blocked = raw.get("blocked")
    if blocked is not None and (
        out["outcome"] is None
        or not isinstance(blocked, list)
        or not blocked
        or any(_key(b) is None for b in blocked)
    ):
        raise InvalidBinding(
            f"{where}.blocked lists the outcome values that mean blocked"
        )
    out["blocked"] = [_key(b) for b in blocked or []]
    direction = raw.get("direction")
    if direction is not None:
        if (
            not isinstance(direction, dict)
            or set(direction) - {"path", "opened", "replies"}
            or not _name(direction.get("path"))
            or not all(
                isinstance(direction.get(k, []), list)
                and all(_key(v) is not None for v in direction.get(k, []))
                for k in ("opened", "replies")
            )
        ):
            raise InvalidBinding(
                f"{where}.direction is {{path, opened?, replies?}}: a path and the "
                "values meaning the source side opened it, or the row is a reply"
            )
        direction = {
            "path": [direction["path"]],
            **{
                k: [_key(v) for v in direction.get(k, [])]
                for k in ("opened", "replies")
            },
        }
    out["direction"] = direction
    paths = [out["rows"]]
    for part in (
        "source",
        "destination",
        "port",
        "count",
        "outcome",
        "first_seen",
        "last_seen",
    ):
        paths += out[part] or []
    paths += direction["path"] if direction else []
    for text in paths:
        if word := _stored_path(text):
            raise InvalidBinding(
                f"{where} names {text!r}, and entity facts never stores {word}"
            )
    limit = raw.get("limit", 10_000)
    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or not 1 <= limit <= 60_000
    ):
        raise InvalidBinding(f"{where}.limit is a whole number from 1 to 60000")
    out["limit"] = limit
    target = raw.get("target")
    if target is not None:
        if (
            not isinstance(target, dict)
            or set(target) != {"arg", "config"}
            or not all(_name(v) for v in target.values())
        ):
            raise InvalidBinding(f"{where}.target is {{arg, config}}, with no default")
        target = dict(target)
    out["target"] = target
    return out


def traffic_args(call: Dict[str, Any], filled: Dict[str, Any]) -> Dict[str, Any]:
    """A traffic call's arguments filled: an argument that is one placeholder
    alone takes the value itself (a list stays a list); inside a longer string a
    list or number is written as JSON and text as ``at_args`` writes it."""

    def text(x: Any) -> str:
        return _quoted(x) if isinstance(x, str) else json.dumps(x)

    def fill(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: fill(x) for k, x in v.items()}
        if isinstance(v, list):
            return [fill(x) for x in v]
        if isinstance(v, str):
            whole = v[1:-1] if v.startswith("{") and v.endswith("}") else None
            if whole in filled:
                return filled[whole]
            return v.format(**{k: text(x) for k, x in filled.items()})
        return v

    return fill(call["args"])


def traffic_records(traffic: Dict[str, Any], rows: Any) -> List[Dict[str, Any]]:
    """Each record a traffic answer holds, read in memory: source, destination,
    port, count, blocked (None when no outcome is read), first and last seen,
    and direction ("opened", "reply" or None for not known). Nothing is kept."""
    head = rows[0] if isinstance(rows, list) and rows else rows
    records = _at(head, traffic["rows"]) if isinstance(head, dict) else None

    def first(record: Any, paths: Optional[List[str]]) -> Any:
        for path in paths or []:
            v = _kept(_at(record, path))
            if v not in (None, "", []) and not isinstance(v, list):
                return v
        return None

    out = []
    for record in records if isinstance(records, list) else []:
        count = first(record, traffic["count"])
        outcome = first(record, traffic["outcome"])
        direction = None
        if traffic["direction"]:
            said = _key(first(record, traffic["direction"]["path"]))
            direction = (
                "reply"
                if said in traffic["direction"]["replies"]
                else "opened" if said in traffic["direction"]["opened"] else None
            )
        out.append(
            {
                "source": first(record, traffic["source"]),
                "destination": first(record, traffic["destination"]),
                "port": first(record, traffic["port"]),
                # A row with no count stands for one connection; SQL and SPL
                # answers carry counts as text.
                "count": int(count) if str(count).isdigit() else 1,
                "blocked": (
                    None
                    if traffic["outcome"] is None
                    else _key(outcome) in traffic["blocked"]
                ),
                "first_seen": first(record, traffic["first_seen"]),
                "last_seen": first(record, traffic["last_seen"]),
                # Without a direction path the source side is the one that opened it.
                "direction": direction if traffic["direction"] else "opened",
            }
        )
    return out


def fact_tools(facts: Dict[str, Any], tool: str) -> List[str]:
    """Every bare tool ``facts`` calls, the bound ``tool`` for a call naming none."""
    calls = [c for cs in facts["kinds"].values() for c in cs]
    calls += (facts.get("list") or {}).get("calls", [])
    calls += (facts.get("at") or {}).get("calls", [])
    traffic = facts.get("traffic") or {}
    calls += traffic.get("first", []) + traffic.get("second", [])
    controls = facts.get("controls") or {}
    calls += [controls[c] for c in ("list", "one") if controls.get(c)]
    calls += (facts.get("vulnerability") or {}).get("calls", [])
    return list(dict.fromkeys(c["tool"] or tool for c in calls))


def list_tools(facts: Dict[str, Any], tool: str) -> List[str]:
    """Every bare tool the listing part calls."""
    calls = (facts.get("list") or {}).get("calls", [])
    return list(dict.fromkeys(c["tool"] or tool for c in calls))


def list_keys(
    listing: Dict[str, Any], record: Any
) -> Tuple[List[str], List[str], Optional[str]]:
    """A listed record's names, addresses and stated role (None when the
    listing binds no role path or the record states none); an address with a
    mask is read without it."""

    def values(paths: List[str]) -> List[str]:
        out: List[str] = []
        for path in paths:
            v = _kept(_at(record, path))
            out += [
                str(x)
                for x in (v if isinstance(v, list) else [v])
                if x not in (None, "")
            ]
        return out

    role = _kept(_at(record, listing["role"])) if listing.get("role") else None
    return (
        values(listing["names"]),
        [a.split("/", 1)[0] for a in values(listing["addresses"])],
        role.strip() or None if isinstance(role, str) else None,
    )


def fact_args(call: Dict[str, Any], value: str) -> Dict[str, Any]:
    """The call's arguments with the key's value filled in: as given where an
    argument is ``{value}`` alone, quoted (``_quoted``) inside a longer template."""

    def fill(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: fill(x) for k, x in v.items()}
        if isinstance(v, list):
            return [fill(x) for x in v]
        if isinstance(v, str):
            return value if v == "{value}" else v.format(value=_quoted(value))
        return v

    return fill(call["args"])


def _at(value: Any, path: str) -> Any:
    for step in path.split("."):
        value = value.get(step) if isinstance(value, dict) else None
    return value


def _kept(value: Any) -> Any:
    """A scalar, or a list's scalars; a nested object is never kept."""
    if isinstance(value, list):
        return [v for v in value if isinstance(v, (str, int, float, bool)) and v != ""]
    return value if isinstance(value, (str, int, float, bool)) else None


def fact_records(call: Dict[str, Any], rows: Any) -> List[Any]:
    """The records an answer holds: under ``rows`` when its first row carries
    that list, else the rows themselves."""
    rows = rows if isinstance(rows, list) else []
    head = rows[0] if rows and isinstance(rows[0], dict) else {}
    if call["rows"] and call["rows"] in head:
        inner = head[call["rows"]]
        return inner if isinstance(inner, list) else []
    return rows


def found_none(records: List[Any]) -> bool:
    """No records, or the source stating ``found: false``."""
    head = records[0] if records else None
    return not records or (isinstance(head, dict) and head.get("found") is False)


def fact_fields(call: Dict[str, Any], records: List[Any]) -> Dict[str, Any]:
    """The call's fields from the first record (``each``: from every item of a
    list); empty ones left out."""
    head = records[0] if records and isinstance(records[0], dict) else {}
    out: Dict[str, Any] = {}
    for label, spec in call["fields"].items():
        if spec["unless"] and spec["unless"] in out:
            continue
        value: Any = None
        if spec["each"]:
            items = (
                next(
                    (
                        v
                        for v in (_at(head, p) for p in spec["path"])
                        if isinstance(v, list)
                    ),
                    None,
                )
                if spec["path"]
                else records
            )
            value = _kept([_at(i, spec["each"]) for i in items or []])
        else:
            for path in spec["path"]:
                value = _at(head, path)
                if spec["map"] is not None:
                    value = spec["map"].get(_key(value))
                value = _kept(value)
                if value not in (None, "", []):
                    break
        if value not in (None, "", []):
            out[label] = value
    return out


# --- A requested binding (#5312, #5313), one copy for the route and INTENT.md ---


class BindingBody(BaseModel):
    """A binding as ``PUT /api/v1/autonomy/tools/{name}`` and INTENT.md's
    ``tools`` section spell it."""

    # One of GET /capabilities; null or omitted binds nothing.
    capability: Optional[str] = None
    # Beside a capability: how entity facts reads the tool (#5422,
    # docs/entity-facts.md). Omitted on a tool shipped with one keeps the shipped;
    # null reads no facts from it.
    facts: Optional[Dict[str, Any]] = None
    # True binds the tool as an emulator (#5315), as capability "emulation" does.
    # A tool has one binding: not with another capability.
    emulation: Optional[bool] = None
    # An act carrier on the act tool's own row (#5313, docs/acts.md): the act
    # kind, then the parts that act needs. Its tools are bare names of the
    # tool's own server; a reading is {read: [{field, map}], default}.
    act: Optional[str] = None
    carrier: Optional[str] = None
    id_arg: Optional[str] = None
    note_arg: Optional[str] = None
    # block_tool and contain_workload only, and required there: the argument
    # for the scoped identity, or for the workload's policy.
    scope_arg: Optional[str] = None
    lookup: Optional[str] = None
    lookup_arg: Optional[str] = None
    # Accepted so a carrier declared with it still loads, and ignored: an
    # address names no one machine, so no lookup is ever made by one.
    address_arg: Optional[str] = None
    rows: Optional[str] = None
    id: Optional[str] = None
    name: Optional[str] = None
    state: Optional[Dict[str, Any]] = None
    takes: Optional[List[str]] = None
    act_state: Optional[Dict[str, Any]] = None
    state_read: Optional[Dict[str, Any]] = None
    read_state: Optional[Dict[str, Any]] = None
    undo: Optional[str] = None
    undo_from: Optional[str] = None
    # isolate_host only (#7656): {ask, handle, read: {tool, arg, state},
    # fetch: {tool, arg}}, the tools that capture the isolated host.
    capture: Optional[Dict[str, Any]] = None


class Unbound(ValueError):
    """The tool's server is not known, so nothing can be bound to it."""


def binding_body(raw: Any) -> BindingBody:
    """``raw`` as a :class:`BindingBody`, or InvalidBinding naming what is not
    one; an unknown key is refused, not dropped."""
    if not isinstance(raw, dict):
        raise InvalidBinding(f"{raw!r} is not a mapping")
    unknown = sorted(set(raw) - set(BindingBody.model_fields))
    if unknown:
        raise InvalidBinding(f"unknown key {unknown[0]!r}")
    try:
        return BindingBody.model_validate(raw)
    except ValidationError as exc:
        err = exc.errors()[0]
        where = ".".join(str(p) for p in err.get("loc", ()))
        raise InvalidBinding(f"{where}: {err.get('msg')}") from exc


def binding_loosens(name: str, after: Optional[dict]) -> bool:
    """Binding something loosens; {} clears; null loosens when the file binds it."""
    if after is None:
        return name in shipped()
    return bool(after)


def requested_binding(
    name: str,
    body: Optional[BindingBody],
    server: Optional[str],
    listed: Dict[str, str],
) -> Optional[dict]:
    """The stored form of a requested binding, or InvalidBinding; Unbound when
    it binds something and ``server`` is None. ``server`` is the one the tool is
    listed under, never split from its name; ``listed`` is the live catalogue
    name -> server, empty where there is none (its checks are then skipped)."""
    if body is None:
        return None
    if body.facts is not None and (
        body.act or body.emulation or body.capability in (None, EMULATION)
    ):
        raise InvalidBinding("facts, the fact read, goes beside a capability only")
    # A fact read would call the tool outside its target check (#7380).
    if body.facts is not None and body.capability == WEAKNESS_TEST:
        raise InvalidBinding("A weakness test is not read for facts")
    # Sent as null: no fact read, not the shipped one (#5423).
    no_facts = "facts" in body.model_fields_set and body.facts is None
    if body.emulation:
        if body.capability not in (None, EMULATION) or body.act:
            raise InvalidBinding(
                "A tool has one binding: an emulator, a capability or a carrier"
            )
        body = BindingBody(capability=EMULATION)
    if body.act is None and body.capability is None:
        return {}
    capability = None if body.act else validate(body.capability)
    if not server:
        raise Unbound("Its server is not connected; connect it to bind the tool")
    if capability:
        facts = requested_facts(name, server, body.facts, listed)
        return stored_form(capability, server, facts, no_facts=no_facts)
    return requested_carrier(name, server, body, listed)


def requested_facts(
    name: str, server: str, raw: Optional[Dict[str, Any]], listed: Dict[str, str]
) -> Optional[dict]:
    """A fact read as stored, or InvalidBinding naming the part or field refused;
    every tool it calls its server's own while the server is connected."""
    found = fact_read(raw)
    if found is None:
        return None
    if not name.startswith(f"{server}_"):
        raise InvalidBinding(f"{name} is not a tool of {server}")
    connected = server in set(listed.values())
    for tool in fact_tools(found, name[len(server) + 1 :]):
        if connected and listed.get(catalogue_name(server, tool)) != server:
            raise InvalidBinding(f"{tool} is not a tool of {server}")
    return found


def requested_carrier(
    name: str, server: str, body: BindingBody, listed: Dict[str, str]
) -> dict:
    """An act carrier as stored, or InvalidBinding: every part its act needs,
    every tool its server's own, and no other carrier of that act there."""
    if not name.startswith(f"{server}_"):
        raise InvalidBinding(f"{name} is not a tool of {server}")
    raw = body.model_dump(exclude_none=True, exclude={"capability", "emulation"})
    found = carrier(raw, server, name[len(server) + 1 :])
    named = [found["lookup"], found["undo"], (found["state_read"] or {}).get("tool")]
    if found["capture"]:
        part = found["capture"]
        named += [part["ask"], part["read"]["tool"], part["fetch"]["tool"]]
    # Checked against the server's own list while it is connected.
    connected = server in set(listed.values())
    for tool in filter(None, named):
        if connected and listed.get(catalogue_name(server, tool)) != server:
            raise InvalidBinding(f"{tool} is not a tool of {server}")
    return {"server": server, **stored_carrier(found)}


def refuse_clash(name: str, after: Optional[dict]) -> None:
    """InvalidBinding when ``name``'s binding after the change, the shipped one
    put back included, makes a second carrier of one act kind on its server."""
    refuse_clashes({name: after})


def refuse_clashes(changes: Dict[str, Optional[dict]]) -> None:
    """:func:`refuse_clash` for several bindings changed together."""
    if not changes:
        return
    rows = dict(stored(fresh=True))
    for name, after in changes.items():
        rows.pop(name, None)
        if after is not None:
            rows[name] = after
    found = merged(rows)
    for name in changes:
        if clash := carrier_clash(found, involving=name):
            raise InvalidBinding(clash)
