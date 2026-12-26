"""Engagements: an attack Vigil did not start, recorded and scored (#5396).

An operator records a window, a scope of ``core/site.py`` selectors and where
the attacker runs from, then imports the attacker's own record of its steps in
the published step shape (docs/emulators.md) plus ``address`` / ``subject`` /
``campaign`` (read) and ``parent`` / ``agent`` / ``action`` (evidence). ``subject``
is one Entity Key (``user:svc-agent@corp``, ``url:https://mcp.corp/sse``) the step
targets, beside or instead of a hostname or address (#5592). A step outside the
window or scope, or with a technique that is neither an ATT&CK nor an ATLAS id,
is set aside with its reason and never scored. Every other step is scored once
on import by ``reconstruct`` and ``judge_step``, its verdict stored; a read
scores again only steps whose stored reason time can change (``LAG``, a
cut-off read), unknown or caught.

An engagement authorizes nothing: it starts no tool, marks no Finding and
leaves the emulator host list as it is.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import bindparam, text

from core.detections.gaps import read_late
from core.detections.reconstruction import (
    LAG,
    _parse_time,
    _window,
    judge_step,
    lag_reason,
    normal_address,
    reconstruct,
)
from core.storage.connection import get_db_manager

# Fixed limits (epic decision D10); a post over one is refused with both numbers.
MAX_STEPS_PER_POST = 2000
MAX_STEPS_PER_ENGAGEMENT = 20000
MAX_TEXT = 1000
MAX_NAME = 200
MAX_SELECTORS = 200
MAX_ATTACKER = 200
# Findings are read one slice at a time, each read cut off at FINDINGS_LIMIT.
SLICE = timedelta(hours=1)
FINDINGS_LIMIT = 10000
# A step whose window spans more slices than this is not read for: unknown.
MAX_STEP_SLICES = 24
# "Raised in the window": one bounded read, the newest ids it names.
NEWEST_RAISED = 20
PAGE_DEFAULT, PAGE_MAX = 100, 500
SET_ASIDE_SHOWN = 100
REFUSALS_SHOWN = 100

# Text fields of a step, beside the times and exit.
_TEXT_FIELDS = (
    "id",
    "technique_id",
    "hostname",
    "address",
    "subject",
    "campaign",
    "parent",
    "agent",
    "action",
)
_EPOCH = datetime(1970, 1, 1)

ACTION_RECORDED = "engagement.recorded"
ACTION_CHANGED = "engagement.changed"
ACTION_ENDED = "engagement.ended"
ACTION_IMPORTED = "engagement.steps_imported"

Who = Tuple[str, str]  # (username, principal id)


# --- Helpers -----------------------------------------------------------------


def _utc(value: datetime) -> datetime:
    """Naive UTC (what reconstruct compares) from a naive-UTC or aware value."""
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return None if value is None else _utc(value).isoformat() + "Z"


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _time(value: Any, name: str) -> datetime:
    parsed = _parse_time(value)
    if parsed is None:
        raise ValueError(f"{name} {value!r} is not an ISO 8601 time or epoch")
    return parsed


def _name(value: Any) -> str:
    name = str(value or "").strip()
    if not name:
        raise ValueError("name must not be blank")
    if len(name) > MAX_NAME:
        raise ValueError(f"name is {len(name)} characters; the limit is {MAX_NAME}")
    return name


def _scope(
    selectors: Sequence[Any],
    emulation_hosts: Sequence[Any] = (),
    test_targets: Sequence[Any] = (),
) -> List[str]:
    """Stored-form selectors; each listed emulation host adds its ``host:`` key
    and an ``ip:`` key per address listed for it. Each listed test target (#7381)
    adds its ``agent:`` key, or its ``host:`` (``ip:`` for an address) key and
    the addresses listed for it. ``ValueError`` names a bad one."""
    from core.response.emulation import read_emulation
    from core.site import parse_selector

    out = [parse_selector(str(s)) for s in selectors or ()]
    if test_targets:
        emulation = read_emulation()
        for target in test_targets:
            listed = emulation.listed_target(str(target))
            if listed is None:
                raise ValueError(
                    f"target {target!r} is not listed for weakness tests "
                    f"(listed: {', '.join(emulation.test_targets) or 'none'})"
                )
            if listed.lower().startswith("agent:"):
                out.append(parse_selector(listed))
                continue
            # A step may name an address target as its hostname or its address.
            out.append(parse_selector(f"host:{listed}"))
            address = normal_address(listed)
            if address:
                out.append(parse_selector(f"ip:{address}"))
            out += [parse_selector(f"ip:{a}") for a in emulation.addresses_of(listed)]
    if emulation_hosts:
        emulation = read_emulation()
        for host in emulation_hosts:
            listed = emulation.listed(str(host).strip())
            if listed is None:
                raise ValueError(
                    f"host {host!r} is not listed for emulation "
                    f"(listed: {', '.join(emulation.hosts) or 'none'})"
                )
            out.append(parse_selector(f"host:{listed}"))
            out += [parse_selector(f"ip:{a}") for a in emulation.addresses_of(listed)]
    out = list(dict.fromkeys(out))
    if not out:
        raise ValueError(
            "scope must name at least one selector, emulation host or test target"
        )
    if len(out) > MAX_SELECTORS:
        raise ValueError(
            f"scope has {len(out)} selectors; the limit is {MAX_SELECTORS}"
        )
    return out


def _attacker(values: Sequence[Any]) -> List[str]:
    """Addresses in their normal spelling; anything else is kept as a host."""
    out: List[str] = []
    for raw in values or ():
        value = str(raw or "").strip()
        if not value:
            continue
        if len(value) > MAX_NAME:
            raise ValueError(
                f"attacker {value[:40]!r}… is {len(value)} characters; "
                f"the limit is {MAX_NAME}"
            )
        out.append(normal_address(value) or value)
    out = list(dict.fromkeys(out))
    if len(out) > MAX_ATTACKER:
        raise ValueError(
            f"{len(out)} attacker addresses or hosts; the limit is {MAX_ATTACKER}"
        )
    return out


def _crown_jewels(scope: Iterable[str]) -> List[Dict[str, Any]]:
    """Every declared crown jewel a selector touches, one call per selector."""
    from core.site import crown_jewel

    found = []
    for selector in scope:
        kind, _, value = selector.partition(":")
        # crown_jewel reads a range bare; an Entity Key as it is.
        hit = crown_jewel([value if kind == "cidr" else selector])
        if hit:
            found.append({"selector": selector, **hit})
    return found


def _in_scope(
    scope: Sequence[str],
    hostname: Optional[str],
    address: Optional[str],
    subject: Optional[str] = None,
):
    from core.memory.entity_keys import entity_key
    from core.site import selector_matches

    keys = [subject] if subject else []
    if hostname:
        keys.append(entity_key("host", hostname))
    if address:
        keys.append(entity_key("ip", address))
    return any(selector_matches(s, k) for s in scope for k in keys if k)


def _trail(session, action: str, who: Who, engagement_id: str, **fields) -> None:
    from core.audit import trail

    if trail.in_use(session):
        trail.append(
            session,
            {
                trail.ACTION: action,
                trail.ACTOR: who[1],
                trail.OBJECT: engagement_id,
                "username": who[0],
                **fields,
            },
        )


# --- The engagement record ---------------------------------------------------

_COLUMNS = (
    "engagement_id, name, starts_at, ends_at, scope, attacker, recorded_by, "
    "recorded_by_principal_id, ended_at, ended_by, created_at, updated_at"
)


def _row(session, engagement_id: str, lock: bool = False) -> Dict[str, Any]:
    row = (
        session.execute(
            text(
                f"SELECT {_COLUMNS} FROM public.engagements WHERE engagement_id = :id"
                + (" FOR UPDATE" if lock else "")
            ),
            {"id": str(engagement_id)},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise LookupError(f"No engagement {engagement_id}")
    out = dict(row)
    out["starts_at"], out["ends_at"] = _utc(out["starts_at"]), _utc(out["ends_at"])
    return out


def _view(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "engagement_id": row["engagement_id"],
        "name": row["name"],
        "start": _iso(row["starts_at"]),
        "end": _iso(row["ends_at"]),
        "scope": list(row["scope"] or []),
        "attacker": list(row["attacker"] or []),
        "recorded_by": row["recorded_by"],
        "ended_at": _iso(row["ended_at"]),
        "ended_by": row["ended_by"],
        "created_at": _iso(row["created_at"]),
        "updated_at": _iso(row["updated_at"]),
    }


def _check_window(start: datetime, end: datetime) -> None:
    if end <= start:
        raise ValueError("end must be after start")


def _draft(
    name: Any,
    start: Any,
    end: Any,
    scope: Sequence[Any] = (),
    attacker: Sequence[Any] = (),
    emulation_hosts: Sequence[Any] = (),
    test_targets: Sequence[Any] = (),
) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """Each field in its stored form, and each refused field's reason, in the
    order record() names them. Emulation hosts are refused under ``scope``."""
    values: Dict[str, Any] = {}
    errors: Dict[str, str] = {}

    def field(key: str, fn, *args) -> None:
        try:
            values[key] = fn(*args)
        except ValueError as e:
            errors[key] = str(e)

    field("name", _name, name)
    field("start", _time, start, "start")
    field("end", _time, end, "end")
    if "start" in values and "end" in values:
        try:
            _check_window(values["start"], values["end"])
        except ValueError as e:
            errors["end"] = str(e)
    field("scope", _scope, scope, emulation_hosts, test_targets)
    field("attacker", _attacker, attacker)
    return values, errors


def check(
    name: Any,
    start: Any,
    end: Any,
    scope: Sequence[Any] = (),
    attacker: Sequence[Any] = (),
    emulation_hosts: Sequence[Any] = (),
) -> Dict[str, Any]:
    """A draft read as record() reads it: each field the server would refuse,
    with why, and the stored scope and the crown jewels it touches (refused for
    none). Stores nothing and writes no audit row."""
    values, errors = _draft(name, start, end, scope, attacker, emulation_hosts)
    out: Dict[str, Any] = {"ok": not errors, "errors": errors}
    if "scope" in values:
        out["scope"] = values["scope"]
        out["crown_jewels"] = _crown_jewels(values["scope"])
    if "attacker" in values:
        out["attacker"] = values["attacker"]
    return out


def record(
    who: Who,
    name: Any,
    start: Any,
    end: Any,
    scope: Sequence[Any] = (),
    attacker: Sequence[Any] = (),
    emulation_hosts: Sequence[Any] = (),
    test_targets: Sequence[Any] = (),
) -> Dict[str, Any]:
    """Record an engagement. The answer names every crown jewel its scope
    touches; none is refused."""
    values, errors = _draft(
        name, start, end, scope, attacker, emulation_hosts, test_targets
    )
    if errors:
        raise ValueError(next(iter(errors.values())))
    name, starts, ends = values["name"], values["start"], values["end"]
    selectors, attackers = values["scope"], values["attacker"]
    engagement_id = str(uuid.uuid4())
    with get_db_manager().session_scope() as session:
        session.execute(
            text("""
                INSERT INTO public.engagements
                    (engagement_id, name, starts_at, ends_at, scope, attacker,
                     recorded_by, recorded_by_principal_id)
                VALUES (:id, :name, :s, :e, CAST(:scope AS jsonb),
                        CAST(:attacker AS jsonb), :by, :principal)
            """),
            {
                "id": engagement_id,
                "name": name,
                "s": starts.replace(tzinfo=timezone.utc),
                "e": ends.replace(tzinfo=timezone.utc),
                "scope": json.dumps(selectors),
                "attacker": json.dumps(attackers),
                "by": who[0],
                "principal": who[1],
            },
        )
        _trail(
            session,
            ACTION_RECORDED,
            who,
            engagement_id,
            name=name,
            start=_iso(starts),
            end=_iso(ends),
            scope=selectors,
            attacker=attackers,
        )
        view = _view(_row(session, engagement_id))
    return {"engagement": view, "crown_jewels": _crown_jewels(selectors)}


def change(
    who: Who,
    engagement_id: str,
    name: Any = None,
    start: Any = None,
    end: Any = None,
    scope: Optional[Sequence[Any]] = None,
    attacker: Optional[Sequence[Any]] = None,
    emulation_hosts: Sequence[Any] = (),
) -> Dict[str, Any]:
    """Change what was recorded. A new window or scope sorts every stored step
    again, set-asides included, and scores the ones it now keeps."""
    with get_db_manager().session_scope() as session:
        row = _row(session, engagement_id, lock=True)
        after = dict(row)
        if name is not None:
            after["name"] = _name(name)
        if start is not None:
            after["starts_at"] = _time(start, "start")
        if end is not None:
            after["ends_at"] = _time(end, "end")
        _check_window(after["starts_at"], after["ends_at"])
        if scope is not None or emulation_hosts:
            after["scope"] = _scope(
                list(row["scope"]) if scope is None else scope, emulation_hosts
            )
        if attacker is not None:
            after["attacker"] = _attacker(attacker)
        changed = {
            field: [_jsonable(row[k]), _jsonable(after[k])]
            for k, field in _FIELDS.items()
            if row[k] != after[k]
        }
        if not changed:
            return {
                "engagement": _view(row),
                "changed": [],
                "crown_jewels": _crown_jewels(row["scope"]),
            }
        session.execute(
            text("""
                UPDATE public.engagements SET name = :name, starts_at = :s,
                    ends_at = :e, scope = CAST(:scope AS jsonb),
                    attacker = CAST(:attacker AS jsonb), updated_at = now()
                WHERE engagement_id = :id
            """),
            {
                "id": row["engagement_id"],
                "name": after["name"],
                "s": after["starts_at"].replace(tzinfo=timezone.utc),
                "e": after["ends_at"].replace(tzinfo=timezone.utc),
                "scope": json.dumps(list(after["scope"])),
                "attacker": json.dumps(list(after["attacker"])),
            },
        )
        resorted = None
        if {"start", "end", "scope"} & changed.keys():
            resorted = _resort(session, after)
        _trail(
            session,
            ACTION_CHANGED,
            who,
            row["engagement_id"],
            changed=changed,
            **({"resorted": resorted} if resorted else {}),
        )
        view = _view(_row(session, row["engagement_id"]))
    out = {
        "engagement": view,
        "changed": list(changed),
        "crown_jewels": _crown_jewels(view["scope"]),
    }
    if resorted:
        out["resorted"] = resorted
    return out


# Stored column -> the name a caller uses.
_FIELDS = {
    "name": "name",
    "starts_at": "start",
    "ends_at": "end",
    "scope": "scope",
    "attacker": "attacker",
}


def _jsonable(value: Any) -> Any:
    return _iso(value) if isinstance(value, datetime) else value


def end(who: Who, engagement_id: str) -> Dict[str, Any]:
    """End an engagement now: its end moves to now when later. Steps may still
    be imported; it is refused when already ended."""
    with get_db_manager().session_scope() as session:
        row = _row(session, engagement_id, lock=True)
        if row["ended_at"] is not None:
            raise ValueError(
                f"Engagement {engagement_id} was ended at {_iso(row['ended_at'])} "
                f"by {row['ended_by']}"
            )
        now = _now()
        ends = min(row["ends_at"], now)
        if ends <= row["starts_at"]:
            raise ValueError(
                "the engagement has not started yet; change its window instead"
            )
        session.execute(
            text("""
                UPDATE public.engagements SET ended_at = now(), ended_by = :by,
                    ends_at = :e, updated_at = now()
                WHERE engagement_id = :id
            """),
            {
                "id": row["engagement_id"],
                "by": who[0],
                "e": ends.replace(tzinfo=timezone.utc),
            },
        )
        resorted = None
        if ends != row["ends_at"]:
            resorted = _resort(session, {**row, "ends_at": ends})
        _trail(
            session,
            ACTION_ENDED,
            who,
            row["engagement_id"],
            end=_iso(ends),
            **({"resorted": resorted} if resorted else {}),
        )
        view = _view(_row(session, row["engagement_id"]))
    return {"engagement": view, **({"resorted": resorted} if resorted else {})}


def list_engagements(limit: int = PAGE_DEFAULT) -> Dict[str, Any]:
    """The newest engagements, each with its kept and set-aside step counts."""
    with get_db_manager().session_scope() as session:
        rows = (
            session.execute(
                text(f"""
                    SELECT {_COLUMNS},
                        (SELECT count(*) FILTER (WHERE s.state = 'kept')
                         FROM public.engagement_steps s
                         WHERE s.engagement_id = e.engagement_id) AS kept,
                        (SELECT count(*) FILTER (WHERE s.state = 'set_aside')
                         FROM public.engagement_steps s
                         WHERE s.engagement_id = e.engagement_id) AS set_aside
                    FROM public.engagements e
                    ORDER BY created_at DESC LIMIT :limit
                """),
                {"limit": max(1, min(int(limit), PAGE_MAX))},
            )
            .mappings()
            .all()
        )
    return {
        "engagements": [
            {
                **_view(dict(r)),
                "steps": {"kept": r["kept"], "set_aside": r["set_aside"]},
            }
            for r in rows
        ]
    }


# --- Steps -------------------------------------------------------------------


def _step_of(raw: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The fields read from one posted step, or why it is refused."""
    if not isinstance(raw, dict):
        return None, "a step must be an object"
    step: Dict[str, Any] = {}
    for key in _TEXT_FIELDS:
        value = raw.get(key)
        if value is None or value == "":
            continue
        if isinstance(value, (dict, list, bool)):
            return None, f"{key} must be text"
        value = str(value).strip()
        if "\x00" in value:
            return None, f"{key} holds a NUL character"
        if len(value) > MAX_TEXT:
            return None, f"{key} is {len(value)} characters; the limit is {MAX_TEXT}"
        if value:
            step[key] = value
    from core.threat_intel.mitre_lookup import TECHNIQUE_ID

    if TECHNIQUE_ID.match(step.get("technique_id", "")):
        step["technique_id"] = step["technique_id"].upper()
    if "address" in step:
        address = normal_address(step["address"])
        if address is None:
            return None, f"address {step['address']!r} is not one IP address"
        step["address"] = address
    if "subject" in step:
        subject = _subject(step["subject"])
        if subject is None:
            return None, (
                f"subject {step['subject']!r} is not one Entity Key "
                "(type:value, no wildcard)"
            )
        step["subject"] = subject
    if "exit" in raw:
        code = raw["exit"]
        if code is not None and (
            isinstance(code, bool)
            or not isinstance(code, int)
            or not -(2**63) <= code < 2**63
        ):
            return None, "exit must be a 64-bit integer or null"
        step["exit"] = code
    window = _window(raw)
    if window is not None:
        step["started_at"], step["ended_at"] = window
    return step, None


def _subject(raw: str) -> Optional[str]:
    """``raw`` as a normalised Entity Key, or None when it is not ``type:value``
    of an Entity Key type, or holds a wildcard."""
    from core.memory.entity_keys import normalise_key
    from core.memory.recall_contract import ENTITY_KEY_TYPES

    key = normalise_key(raw)
    kind, _, value = key.partition(":")
    if not value or kind not in ENTITY_KEY_TYPES or "*" in key:
        return None
    return key


def _key(step: Dict[str, Any]) -> str:
    """One row per (engagement, key): the step's id, else its technique, host,
    address, start and (only when present, so older keys hold) subject."""
    if step.get("id"):
        return f"id:{step['id']}"
    basis_fields = [
        step.get("technique_id"),
        (step.get("hostname") or "").lower(),
        step.get("address"),
        _iso(step.get("started_at")),
    ]
    if step.get("subject"):
        basis_fields.append(step["subject"])
    basis = json.dumps(basis_fields)
    return "auto:" + hashlib.sha256(basis.encode()).hexdigest()[:32]


def _set_aside(row: Dict[str, Any], step: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """(kind, reason) when the step is set aside and never scored."""
    from core.threat_intel.mitre_lookup import TECHNIQUE_ID

    if step.get("started_at") is None:
        return "time", "it names no time"
    if step["started_at"] < row["starts_at"] or step["ended_at"] > row["ends_at"]:
        return "window", (
            f"it ran {_iso(step['started_at'])} to {_iso(step['ended_at'])}, outside "
            f"the engagement's window ({_iso(row['starts_at'])} to {_iso(row['ends_at'])})"
        )
    host, address, subject = (
        step.get("hostname"),
        step.get("address"),
        step.get("subject"),
    )
    if not host and not address and not subject:
        return "scope", "it names no hostname, address or subject"
    if not _in_scope(row["scope"], host, address, subject):
        named = [
            f"{k} {v!r}"
            for k, v in (("hostname", host), ("address", address), ("subject", subject))
            if v
        ]
        if len(named) == 1:
            return "scope", f"{named[0]} is not in the engagement's scope"
        if len(named) == 2:
            return (
                "scope",
                f"neither {named[0]} nor {named[1]} is in the engagement's scope",
            )
        return "scope", (
            f"none of {named[0]}, {named[1]} or {named[2]} is in the engagement's scope"
        )
    tid = step.get("technique_id")
    if tid is not None and not TECHNIQUE_ID.match(tid):
        return "technique", (
            f"technique {tid!r} is not an ATT&CK or ATLAS technique id"
        )
    return None


def _trace(step: Dict[str, Any], key: str) -> Dict[str, Any]:
    """What reconstruct and judge_step read: never the evidence fields."""
    out: Dict[str, Any] = {"id": key}
    for k in (
        "technique_id",
        "hostname",
        "address",
        "subject",
        "started_at",
        "ended_at",
    ):
        if step.get(k) is not None:
            out[k] = step[k]
    if "exit" in step:
        out["exit"] = step["exit"]
    return out


def _slice(t: datetime) -> int:
    return int((t - _EPOCH) // SLICE)


def _score(
    steps: List[Tuple[str, Dict[str, Any]]], now: Optional[datetime] = None
) -> Dict[str, Dict[str, Any]]:
    """key -> {verdict, citations, reason, rescore} for steps that are kept.

    Findings are read a slice at a time; a step is scored against every slice
    its window touches, and a cut-off read leaves unknown only those steps."""
    from core.response.emulation import read_emulation
    from core.storage.database_data_service import DatabaseDataService

    if not steps:
        return {}
    now = now or _now()
    addresses_of = read_emulation().addresses_of
    data = DatabaseDataService()
    ordered = sorted(
        steps, key=lambda s: (_slice(s[1]["started_at"]), _slice(s[1]["ended_at"]))
    )
    cache: Dict[int, Tuple[List[Dict[str, Any]], bool]] = {}

    def read(index: int) -> Tuple[List[Dict[str, Any]], bool]:
        if index not in cache:
            start = _EPOCH + SLICE * index
            rows = data.get_findings(
                limit=FINDINGS_LIMIT,
                timestamp_start=start,
                timestamp_end=start + SLICE,
                # A Finding spanning into this slice joins by its span (#5372).
                spanning=True,
            )
            cache[index] = (rows, len(rows) >= FINDINGS_LIMIT)
        return cache[index]

    out: Dict[str, Dict[str, Any]] = {}
    lagging = lag_reason(LAG)
    group: List[Tuple[str, Dict[str, Any]]] = []
    span: Optional[Tuple[int, int]] = None

    def flush() -> None:
        if not group or span is None:
            return
        findings: Dict[str, Dict[str, Any]] = {}
        cut = []
        for index in range(span[0], span[1] + 1):
            rows, was_cut = read(index)
            for f in rows:
                findings.setdefault(str(f.get("finding_id")), f)
            if was_cut:
                start = _EPOCH + SLICE * index
                cut.append(f"{_iso(start)} to {_iso(start + SLICE)}")
        # Alerts created after the group's last slice whose activity falls in any
        # of its slices; each step's own bound (created by its end + LAG) is
        # applied when it is correlated. Earlier slices' late alerts are in later
        # slices' reads.
        first, last = _EPOCH + SLICE * span[0], _EPOCH + SLICE * (span[1] + 1)
        late, late_cut = read_late(data, first, last, FINDINGS_LIMIT)
        for f in late:
            findings.setdefault(str(f.get("finding_id")), f)
        if late_cut:
            cut.append(f"late alerts on {_iso(first)} to {_iso(last)}")
        cut_off = (
            f"the Findings read for {', '.join(cut)} holds {FINDINGS_LIMIT}+ Findings "
            "and was cut off, so whether a rule alerted is unknown"
            if cut
            else None
        )
        traces = [_trace(step, key) for key, step in group]
        records = reconstruct(traces, list(findings.values()), addresses_of)["steps"]
        for trace, rec in zip(traces, records):
            judged = judge_step(trace, rec, now, LAG, cut_off, exit_required=True)
            reason = judged.get("reason")
            out[trace["id"]] = {
                "verdict": judged["verdict"],
                "citations": judged.get("citations") or [],
                "reason": reason,
                # Whatever the verdict: a caught step inside the wait is read again.
                "rescore": reason is not None and reason in (lagging, cut_off),
            }

    for key, step in ordered:
        here = (_slice(step["started_at"]), _slice(step["ended_at"]))
        if here[1] - here[0] >= MAX_STEP_SLICES:
            out[key] = {
                "verdict": "unknown",
                "citations": [],
                "reason": f"it ran for over {MAX_STEP_SLICES} hours, too long a "
                "window to read Findings for",
                "rescore": False,
            }
            continue
        if here != span:
            flush()
            group, span = [], here
            # Slices before this start are never read again.
            for index in [i for i in cache if i < here[0]]:
                del cache[index]
        group.append((key, step))
    flush()
    return out


_UPSERT = text("""
    INSERT INTO public.engagement_steps
        (engagement_id, step_key, step_id, technique_id, hostname, address,
         subject, campaign, parent, agent, action, started_at, ended_at,
         exit_reported, exit_code, state, set_aside_kind, verdict, citations,
         reason, rescore, reported_at, scored_at)
    VALUES (:eid, :key, :step_id, :technique_id, :hostname, :address, :subject,
            :campaign, :parent, :agent, :action, :started_at, :ended_at, :exit_reported,
            :exit_code, :state, :kind, :verdict, CAST(:citations AS jsonb),
            :reason, :rescore, now(), :scored_at)
    ON CONFLICT (engagement_id, step_key) DO UPDATE SET
        step_id = EXCLUDED.step_id, technique_id = EXCLUDED.technique_id,
        hostname = EXCLUDED.hostname, address = EXCLUDED.address,
        subject = EXCLUDED.subject, campaign = EXCLUDED.campaign, parent = EXCLUDED.parent,
        agent = EXCLUDED.agent, action = EXCLUDED.action,
        started_at = EXCLUDED.started_at, ended_at = EXCLUDED.ended_at,
        exit_reported = EXCLUDED.exit_reported, exit_code = EXCLUDED.exit_code,
        state = EXCLUDED.state, set_aside_kind = EXCLUDED.set_aside_kind,
        verdict = EXCLUDED.verdict, citations = EXCLUDED.citations,
        reason = EXCLUDED.reason, rescore = EXCLUDED.rescore,
        -- Sorting or scoring again is not a new report.
        reported_at = CASE WHEN :reported THEN now()
                      ELSE public.engagement_steps.reported_at END,
        scored_at = EXCLUDED.scored_at
""")


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    return None if value is None else value.replace(tzinfo=timezone.utc)


def _params(
    eid: str,
    key: str,
    step: Dict[str, Any],
    aside: Optional[Tuple[str, str]],
    scored: Optional[Dict[str, Any]],
    reported: bool,
) -> Dict[str, Any]:
    return {
        "eid": eid,
        "reported": reported,
        "key": key,
        "step_id": step.get("id"),
        **{k: step.get(k) for k in _TEXT_FIELDS if k != "id"},
        "started_at": _aware(step.get("started_at")),
        "ended_at": _aware(step.get("ended_at")),
        "exit_reported": "exit" in step,
        "exit_code": step.get("exit"),
        "state": "set_aside" if aside else "kept",
        "kind": aside[0] if aside else None,
        "verdict": scored["verdict"] if scored else None,
        "citations": json.dumps(scored["citations"] if scored else []),
        "reason": aside[1] if aside else (scored or {}).get("reason"),
        "rescore": bool(scored and scored["rescore"]),
        "scored_at": _aware(_now()) if scored else None,
    }


def _sort_and_store(
    session,
    row: Dict[str, Any],
    steps: List[Tuple[str, Dict[str, Any]]],
    reported: bool = False,
) -> Dict[str, Any]:
    """Set aside or score each step, then write one row per key."""
    asides = {key: _set_aside(row, step) for key, step in steps}
    scored = _score([(k, s) for k, s in steps if asides[k] is None])
    params = [
        _params(row["engagement_id"], k, s, asides[k], scored.get(k), reported)
        for k, s in steps
    ]
    for chunk in range(0, len(params), 500):
        session.execute(_UPSERT, params[chunk : chunk + 500])
    return {
        "taken": len(scored),
        "set_aside": len(steps) - len(scored),
        "verdicts": dict(Counter(v["verdict"] for v in scored.values())),
        "set_aside_by_kind": dict(Counter(a[0] for a in asides.values() if a)),
    }


def _stored(session, eid: str, where: str = "") -> List[Tuple[str, Dict[str, Any]]]:
    rows = session.execute(
        text(f"""
            SELECT step_key, step_id, technique_id, hostname, address, subject,
                   campaign, parent, agent, action, started_at, ended_at, exit_reported,
                   exit_code
            FROM public.engagement_steps WHERE engagement_id = :eid {where}
        """),
        {"eid": eid},
    ).mappings()
    out = []
    for r in rows:
        step = {
            k: r[k if k != "id" else "step_id"]
            for k in _TEXT_FIELDS
            if r[k if k != "id" else "step_id"] is not None
        }
        if r["started_at"] is not None:
            step["started_at"], step["ended_at"] = (
                _utc(r["started_at"]),
                _utc(r["ended_at"]),
            )
        if r["exit_reported"]:
            step["exit"] = r["exit_code"]
        out.append((r["step_key"], step))
    return out


def _resort(session, row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """After a window or scope change: every stored step sorted and scored again."""
    steps = _stored(session, row["engagement_id"])
    return _sort_and_store(session, row, steps) if steps else None


def import_steps(who: Who, engagement_id: str, steps: Any) -> Dict[str, Any]:
    """Take a list of steps. A post or an engagement over its limit is refused
    whole, the count and limit named; a step that cannot be read is refused on
    its own. A step reported again under the same id replaces the stored one."""
    if not isinstance(steps, list):
        raise ValueError("steps must be a list of step objects")
    if len(steps) > MAX_STEPS_PER_POST:
        raise ValueError(
            f"{len(steps)} steps in one post; the limit is {MAX_STEPS_PER_POST}. "
            "Send them in parts."
        )
    refused: List[Dict[str, Any]] = []
    taken: Dict[str, Dict[str, Any]] = {}
    for index, raw in enumerate(steps):
        step, why = _step_of(raw)
        if step is None:
            entry: Dict[str, Any] = {"index": index, "reason": why}
            if isinstance(raw, dict) and isinstance(raw.get("id"), (str, int)):
                entry["id"] = str(raw["id"])[:MAX_TEXT]
            refused.append(entry)
            continue
        key = _key(step)
        taken.pop(key, None)  # the latest report is kept
        taken[key] = step
    with get_db_manager().session_scope() as session:
        row = _row(session, engagement_id, lock=True)
        stored = session.execute(
            text(
                "SELECT count(*) FROM public.engagement_steps WHERE engagement_id = :eid"
            ),
            {"eid": row["engagement_id"]},
        ).scalar_one()
        again = 0
        if taken:
            again = session.execute(
                text("""
                    SELECT count(*) FROM public.engagement_steps
                    WHERE engagement_id = :eid AND step_key IN :keys
                """).bindparams(bindparam("keys", expanding=True)),
                {"eid": row["engagement_id"], "keys": list(taken)},
            ).scalar_one()
        total = stored + len(taken) - again
        if total > MAX_STEPS_PER_ENGAGEMENT:
            raise ValueError(
                f"this post would bring the engagement to {total} steps "
                f"({stored} stored, {len(taken) - again} new); the limit is "
                f"{MAX_STEPS_PER_ENGAGEMENT}. Record a second engagement for the rest."
            )
        counts = (
            _sort_and_store(session, row, list(taken.items()), reported=True)
            if taken
            else {"taken": 0, "set_aside": 0, "verdicts": {}, "set_aside_by_kind": {}}
        )
        _trail(
            session,
            ACTION_IMPORTED,
            who,
            row["engagement_id"],
            posted=len(steps),
            taken=counts["taken"],
            set_aside=counts["set_aside"],
            refused=len(refused),
            replaced=again,
        )
    return {
        "engagement_id": row["engagement_id"],
        "posted": len(steps),
        **counts,
        "refused": len(refused),
        "replaced": again,
        "duplicates_in_post": len(steps) - len(refused) - len(taken),
        "refusals": refused[:REFUSALS_SHOWN],
        "steps_stored": total,
    }


# --- The read ----------------------------------------------------------------


def _rescore(engagement_id: str) -> Tuple[Dict[str, Any], int]:
    """Score again the steps whose stored reason was the LAG or a cut-off read
    (unknown, or caught with that reason kept),
    under the lock an import takes, so a newer report is never written over."""
    with get_db_manager().session_scope() as session:
        row = _row(session, engagement_id, lock=True)
        steps = _stored(session, row["engagement_id"], "AND rescore")
        if steps:
            _sort_and_store(session, row, steps)
    return row, len(steps)


def _finding_keys(finding: Dict[str, Any]) -> Tuple[List[str], List[str], List[str]]:
    """(Entity Keys, addresses, hostnames) a Finding names: every key its entity
    context mints, for the scope; addresses and hostnames for the attacker."""
    from core.memory.entity_keys import entity_context_candidates, entity_key

    ctx = finding.get("entity_context")
    ctx = ctx if isinstance(ctx, dict) else {}

    def values(*names: str) -> List[str]:
        out: List[str] = []
        for name in names:
            v = ctx.get(name)
            for item in v if isinstance(v, list) else [v]:
                if isinstance(item, (str, int)) and str(item).strip():
                    out.append(str(item).strip())
        return out

    hosts = values("hostnames", "hostname")
    addresses = [
        a
        for a in map(normal_address, values("src_ips", "src_ip", "dst_ips", "dst_ip"))
        if a
    ]
    keys = {entity_key(k, v) for k, v in entity_context_candidates(finding)}
    return [k for k in keys if k], addresses, hosts


def _raised(row: Dict[str, Any]) -> Dict[str, Any]:
    """What each layer raised in the window naming an in-scope entity or a
    declared attacker address: one bounded Findings read, newest first."""
    from core.site import selector_matches
    from core.storage.database_data_service import DatabaseDataService

    end = min(row["ends_at"], _now())
    if end <= row["starts_at"]:
        return {"read": 0, "cut_off": False, "by_data_source": {}, "newest": []}
    rows = DatabaseDataService().get_findings(
        limit=FINDINGS_LIMIT,
        timestamp_start=row["starts_at"],
        timestamp_end=end,
        sort_by="timestamp",
        sort_order="desc",
    )
    scope = list(row["scope"] or [])
    attacker_ips = {a for a in row["attacker"] or [] if normal_address(a)}
    attacker_hosts = {
        a.casefold() for a in row["attacker"] or [] if not normal_address(a)
    }
    by_source: Counter = Counter()
    newest: List[Dict[str, Any]] = []
    for finding in rows:
        keys, addresses, hosts = _finding_keys(finding)
        if not (
            any(selector_matches(s, k) for s in scope for k in keys)
            or attacker_ips.intersection(addresses)
            or attacker_hosts.intersection(h.casefold() for h in hosts)
        ):
            continue
        source = finding.get("data_source") or "unknown"
        by_source[source] += 1
        if len(newest) < NEWEST_RAISED:
            newest.append(
                {
                    "finding_id": finding.get("finding_id"),
                    "data_source": source,
                    "timestamp": finding.get("timestamp"),
                }
            )
    out = {
        "read": len(rows),
        "cut_off": len(rows) >= FINDINGS_LIMIT,
        "by_data_source": dict(by_source.most_common()),
        "newest": newest,
    }
    if out["cut_off"]:
        out["note"] = (
            f"the window holds {FINDINGS_LIMIT}+ Findings; counts are of the newest "
            f"{FINDINGS_LIMIT}"
        )
    return out


def read(
    engagement_id: str,
    offset: int = 0,
    limit: int = PAGE_DEFAULT,
    verdict: Optional[str] = None,
) -> Dict[str, Any]:
    """The engagement, step counts by verdict with a page of steps, what was set
    aside and why, and what each layer raised in its window."""
    row, rescored = _rescore(engagement_id)
    offset, limit = max(0, int(offset)), max(1, min(int(limit), PAGE_MAX))
    with get_db_manager().session_scope() as session:
        eid = {"eid": row["engagement_id"]}
        counts = dict(
            session.execute(
                text("""
                    SELECT verdict, count(*) FROM public.engagement_steps
                    WHERE engagement_id = :eid AND state = 'kept' GROUP BY verdict
                """),
                eid,
            ).all()
        )
        no_technique = session.execute(
            text("""
                SELECT count(*) FROM public.engagement_steps
                WHERE engagement_id = :eid AND state = 'kept' AND technique_id IS NULL
            """),
            eid,
        ).scalar_one()
        # Kept but not scored: each reason a step reads unknown, counted.
        unknown_reasons = dict(
            session.execute(
                text("""
                    SELECT reason, count(*) FROM public.engagement_steps
                    WHERE engagement_id = :eid AND state = 'kept'
                      AND verdict = 'unknown'
                    GROUP BY reason ORDER BY count(*) DESC
                """),
                eid,
            ).all()
        )
        aside_counts = dict(
            session.execute(
                text("""
                    SELECT set_aside_kind, count(*) FROM public.engagement_steps
                    WHERE engagement_id = :eid AND state = 'set_aside'
                    GROUP BY set_aside_kind
                """),
                eid,
            ).all()
        )
        page = (
            session.execute(
                text(f"""
                    SELECT * FROM public.engagement_steps
                    WHERE engagement_id = :eid AND state = 'kept'
                    {"AND verdict = :verdict" if verdict else ""}
                    ORDER BY started_at, step_key OFFSET :offset LIMIT :limit
                """),
                {**eid, "offset": offset, "limit": limit, "verdict": verdict},
            )
            .mappings()
            .all()
        )
        aside = (
            session.execute(
                text("""
                    SELECT * FROM public.engagement_steps
                    WHERE engagement_id = :eid AND state = 'set_aside'
                    ORDER BY started_at NULLS LAST, step_key LIMIT :limit
                """),
                {**eid, "limit": SET_ASIDE_SHOWN},
            )
            .mappings()
            .all()
        )
    kept = sum(counts.values())
    return {
        "engagement": _view(row),
        "steps": {
            "kept": kept,
            "by_verdict": counts,
            "no_technique": no_technique,
            "unknown_by_reason": unknown_reasons,
            "rescored": rescored,
            "offset": offset,
            "limit": limit,
            "page": [_step_view(r) for r in page],
        },
        "set_aside": {
            "total": sum(aside_counts.values()),
            "by_kind": aside_counts,
            "steps": [_step_view(r) for r in aside],
        },
        "raised": _raised(row),
    }


def _step_view(r: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"key": r["step_key"]}
    for k in ("step_id", *_TEXT_FIELDS[1:]):
        if r[k] is not None:
            out["id" if k == "step_id" else k] = r[k]
    out["started_at"], out["ended_at"] = _iso(r["started_at"]), _iso(r["ended_at"])
    if r["exit_reported"]:
        out["exit"] = r["exit_code"]
    if r["state"] == "kept":
        out["verdict"] = r["verdict"]
        out["citations"] = r["citations"] or []
        if not out.get("technique_id"):
            out["technique_coverage"] = "not scored: no technique"
    else:
        out["set_aside"] = r["set_aside_kind"]
    if r["reason"]:
        out["reason"] = r["reason"]
    return out


# --- As an emulation episode, its result and a comparison (#5398) -------------


def _record(index: int, r: Any) -> Dict[str, Any]:
    """One kept step in coverage_report's step shape, from its stored verdict."""
    from core.detections.inventory.coverage import NO_TECHNIQUE

    out: Dict[str, Any] = {
        "index": index,
        "id": r["step_id"] or r["step_key"],
        "verdict": r["verdict"],
        "citations": r["citations"] or [],
    }
    for k in (
        "hostname",
        "address",
        "subject",
        "campaign",
        "parent",
        "agent",
        "action",
    ):
        if r[k] is not None:
            out[k] = r[k]
    out["started_at"], out["ended_at"] = (
        _utc(r[k]).isoformat() for k in ("started_at", "ended_at")
    )
    if r["exit_reported"]:
        out["exit"] = r["exit_code"]
    if r["reason"]:
        out["reason"] = r["reason"]
    elif r["verdict"] in ("rule", "both"):
        # Stored before a caught step kept its reason: read it from its exit.
        from core.detections.reconstruction import step_reason

        keys = ("hostname", "address", "subject", "started_at", "ended_at", "exit")
        trace = {k: out[k] for k in keys if k in out}
        reason = step_reason(trace, _now(), LAG, exit_required=True)
        if reason:
            out["reason"] = reason
    if not r["technique_id"]:
        out["credit"] = NO_TECHNIQUE
    return out


def _payload(
    start: datetime, kept: Sequence[Any], aside: Sequence[Any], aside_total: int
):
    """coverage_report's shape over the stored verdicts: never scored here (D6).
    Steps with no technique, which it would drop, go under ``no_technique``."""
    from core.detections.reconstruction import _caught_in, _layer_verdict, _missed_step

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    untechniqued = []
    for index, r in enumerate(kept):
        record = _record(index, r)
        if r["technique_id"]:
            grouped.setdefault(r["technique_id"], []).append(record)
        else:
            untechniqued.append(record)
    techniques = []
    for tid, steps in grouped.items():
        missed = []
        for s in steps:
            if s["verdict"] == "missed":
                entry = _missed_step(s, s)
                for k in ("address", "subject"):
                    if s.get(k):
                        entry[k] = s[k]
                missed.append(entry)
        techniques.append(
            {
                "technique_id": tid,
                "verdict": _layer_verdict([s["verdict"] for s in steps]),
                "steps": steps,
                "missed": missed,
                "caught_in": _caught_in(steps),
            }
        )
    return {
        "start": _iso(start),
        "techniques": techniques,
        "no_technique": untechniqued,
        "set_aside": [_step_view(r) for r in aside],
        "set_aside_total": aside_total,
        "unfinished": [],
    }


def _episodes(session, where: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = [
        _row(session, r)
        for r in session.execute(
            text(f"SELECT engagement_id FROM public.engagements WHERE {where}"), params
        ).scalars()
    ]
    out = []
    for row in rows:
        eid = {"eid": row["engagement_id"]}
        kept = (
            session.execute(
                text("""
                    SELECT * FROM public.engagement_steps
                    WHERE engagement_id = :eid AND state = 'kept'
                    ORDER BY started_at, step_key
                """),
                eid,
            )
            .mappings()
            .all()
        )
        aside = (
            session.execute(
                text("""
                    SELECT * FROM public.engagement_steps
                    WHERE engagement_id = :eid AND state = 'set_aside'
                    ORDER BY started_at NULLS LAST, step_key LIMIT :limit
                """),
                {**eid, "limit": SET_ASIDE_SHOWN},
            )
            .mappings()
            .all()
        )
        total = session.execute(
            text("""
                SELECT count(*) FROM public.engagement_steps
                WHERE engagement_id = :eid AND state = 'set_aside'
            """),
            eid,
        ).scalar_one()
        out.append(
            {
                "kind": "emulation",
                "investigation_id": row["engagement_id"],
                "engagement_id": row["engagement_id"],
                "origin_run_id": None,
                "concluded_at": _iso(row["ends_at"]),
                "payload": _payload(row["starts_at"], kept, aside, total),
            }
        )
    return out


def emulation_episodes(start: datetime, end: datetime) -> List[Dict[str, Any]]:
    """Each engagement whose end falls in [start, end] as an emulation episode
    (D1), from its stored verdicts: nothing is scored at read."""
    with get_db_manager().session_scope() as session:
        return _episodes(
            session,
            "ends_at >= :s AND ends_at <= :e",
            {"s": _aware(_utc(start)), "e": _aware(_utc(end))},
        )


def episode(engagement_id: str) -> Optional[Dict[str, Any]]:
    """One engagement as an emulation episode; None when there is none."""
    try:
        uuid.UUID(str(engagement_id))
    except ValueError:
        return None
    with get_db_manager().session_scope() as session:
        found = _episodes(session, "engagement_id = :id", {"id": str(engagement_id)})
    return found[0] if found else None


def _figures(path: Dict[str, Any]) -> Dict[str, Any]:
    """A path's figures, set beside another engagement's and never diffed."""
    keys = ("campaign", "scored", "seen", "depth", "first_layers", "seconds_to_first")
    return {"steps": len(path.get("steps") or []), **{k: path.get(k) for k in keys}}


async def _layers(engagement_id: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """The by-layer body over this engagement's episode alone, and its paths."""
    import asyncio

    from core.detections.inventory import coverage

    mine = await asyncio.to_thread(episode, engagement_id)
    if mine is None:
        raise LookupError(f"No engagement {engagement_id}")
    report = await asyncio.to_thread(coverage.coverage)
    # Its own sources and findings are read back to its start when older.
    start = _time(mine["payload"]["start"], "start")
    body = await coverage.by_layer(report, "emulated", episodes=[mine], since=start)
    paths = body.get("emulation", {}).pop("paths", [])
    return body, paths


async def result(
    engagement_id: str,
    offset: int = 0,
    limit: int = PAGE_DEFAULT,
    verdict: Optional[str] = None,
    compare_to: Optional[str] = None,
) -> Dict[str, Any]:
    """``read``, plus the engagement's map by layer over its own techniques, its
    paths (one per campaign) and, with ``compare_to``, that engagement read
    against it. Nothing about it is stored."""
    import asyncio

    from core.reporting.day1 import layers_comparison

    if compare_to and str(compare_to) == str(engagement_id):
        raise ValueError("compare_to must name another engagement")
    out = await asyncio.to_thread(read, engagement_id, offset, limit, verdict)
    out["by_layer"], out["paths"] = await _layers(engagement_id)
    if not compare_to:
        return out

    def other_view() -> Dict[str, Any]:
        with get_db_manager().session_scope() as session:
            return _view(_row(session, compare_to))

    other = await asyncio.to_thread(other_view)
    other_body, other_paths = await _layers(compare_to)
    mine, theirs = set(out["engagement"]["scope"]), set(other["scope"])
    out["comparison"] = {
        "compared_to": {k: other[k] for k in ("engagement_id", "name", "start", "end")},
        "scopes_equal": mine == theirs,
        "scope": (
            "The two engagements' scopes are equal."
            if mine == theirs
            else "The scopes differ: only this one names "
            f"{sorted(mine - theirs) or 'nothing more'}; only the other names "
            f"{sorted(theirs - mine) or 'nothing more'}."
        ),
        **(layers_comparison(out["by_layer"], other_body) or {}),
        "paths": {
            "this": [_figures(p) for p in out["paths"]],
            "compared_to": [_figures(p) for p in other_paths],
        },
    }
    return out
