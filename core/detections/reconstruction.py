"""Correlate a red-run action trace to ingested Findings.

Each step is joined on host / entity / time fields that are actually present
on the Finding. Technique ids and other unknown keys on a step are ignored.
Verdicts: rule | loglm | both | missed. LogLM-origin is ``data_source ==
"loglm"``; any other correlated Finding is rule-origin.

``coverage_report`` then applies the one step rule every reader of an emulation
gets: a step a rule-origin Finding cites is caught whatever its exit; any other
step is ``unknown`` (with a ``reason``), never missed, when its runner reported an
error or a null or non-zero exit, or when it ended less than ``LAG`` ago.

A run's steps are read by ``steps_from_dispatch_results`` from emulator answers
only (docs/emulators.md), so they correlate on hostname and window alone, plus
(#5369) any address the operator listed for that host: a Finding naming one as
its source or destination joins, and its citation names the ``matched_address``.
A step's own ``address`` (an engagement step, #5396) joins the same way, and its
``subject`` (one Entity Key, #5592) joins a Finding whose entity context mints it;
a step's ``workload`` (``<ns>/<name>``, #7676) joins as the subject
``workload:<ns>/<name>``, so a Finding whose ``entity_context.workloads`` names it.
A step's ``target`` (the host it acted toward, #6437) joins Findings naming the
target or its listed addresses, in the same window, into ``target_citations``
only: verdict, citations, Caught and the map never read it. One whose source
names neither the step's host nor the target is left out.
A Finding that stores ``entity_context.event_end_time`` joins by its span (#5372):
when [timestamp, end] overlaps the step's window, and its citation says ``span``.
A Finding that stores ``first_activity_at`` / ``last_activity_at`` (a delayed
Defender alert, #5803) joins instead when that activity overlaps the step's window
and it was created no later than ``LAG`` after the step; its citation names them.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Callable,
    Deque,
    Dict,
    Iterable,
    List,
    Literal,
    Optional,
    Set,
    Tuple,
)

from core.ingestion.sample_alerts import PRACTICE_SOURCES

Verdict = Literal["rule", "loglm", "both", "missed", "unknown"]

# How late an event may be indexed and still be seen (rollout.LAG reads this).
LAG = timedelta(minutes=30)

_LOG_LM = "loglm"

_START_KEYS = ("started_at", "start", "start_time", "timestamp")
_END_KEYS = ("ended_at", "end", "end_time")


# A step's hostname -> the addresses listed for it (``Emulation.addresses_of``).
AddressesOf = Callable[[str], Iterable[str]]


def normal_address(value: Any) -> Optional[str]:
    """One IPv4 or IPv6 address in its normal spelling, or None for anything
    else (a network, a hostname, an address with a port)."""
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def reconstruct(
    steps: Any, findings: Any, addresses_of: Optional[AddressesOf] = None
) -> Dict[str, Any]:
    """Return one reconstruction record: a verdict per step, with citations.

    ``addresses_of`` names the addresses listed for a step's host; a Finding in
    the window naming one on either side of a flow joins too."""
    if not isinstance(steps, list):
        return {"error": "steps must be a list of action-trace objects"}

    rows = findings if isinstance(findings, list) else []
    parsed: List[Dict[str, Any]] = []
    for finding in rows:
        if isinstance(finding, dict):
            parsed.append(finding)

    results: List[Dict[str, Any]] = []
    for index, raw in enumerate(steps):
        results.append(_reconstruct_step(index, raw, parsed, addresses_of))
    return {"steps": results}


def span_for_steps(steps: Any) -> Optional[Tuple[datetime, datetime]]:
    """Smallest window covering every step that has a parseable time range."""
    if not isinstance(steps, list):
        return None
    starts: List[datetime] = []
    ends: List[datetime] = []
    for raw in steps:
        if not isinstance(raw, dict):
            continue
        window = _window(raw)
        if window is None:
            continue
        starts.append(window[0])
        ends.append(window[1])
    if not starts:
        return None
    return min(starts), max(ends)


def _reconstruct_step(
    index: int,
    raw: Any,
    findings: List[Dict[str, Any]],
    addresses_of: Optional[AddressesOf] = None,
) -> Dict[str, Any]:
    record: Dict[str, Any] = {"index": index, "verdict": "missed", "citations": []}
    if not isinstance(raw, dict):
        return record

    step_id = raw.get("id") or raw.get("step_id")
    if step_id is not None and step_id != "":
        record["id"] = step_id

    window = _window(raw)
    step_entities = _entities_from_step(raw)
    if window is None or not _has_entity(step_entities):
        return record

    start, end = window
    listed: Set[str] = set()
    if addresses_of is not None:
        listed = {
            a
            for host in step_entities["hostnames"]
            for a in map(normal_address, addresses_of(host))
            if a
        }
    # A step's own address joins Findings naming it on either side, as a listed one does.
    listed.update(step_entities["addresses"])
    hits: List[Tuple[Dict[str, Any], Optional[str]]] = []
    for finding in findings:
        joined, matched = _correlates(finding, start, end, step_entities, listed)
        if joined:
            hits.append((finding, matched))

    hits.sort(key=lambda item: str(item[0].get("finding_id") or ""))
    record["verdict"] = _verdict([finding for finding, _ in hits])
    record["citations"] = [_cite(finding, matched) for finding, matched in hits]
    target = raw.get("target")
    if isinstance(target, str) and target.strip():
        record["target_citations"] = _target_hits(
            target.strip(), start, end, findings, listed, hits, addresses_of
        )
    return record


def _target_hits(
    target: str,
    start: datetime,
    end: datetime,
    findings: List[Dict[str, Any]],
    listed: Set[str],
    hits: List[Tuple[Dict[str, Any], Optional[str]]],
    addresses_of: Optional[AddressesOf],
) -> List[Dict[str, Any]]:
    """Findings in the step's window naming its target or the target's listed
    addresses, not already cited on the host side. One naming a source that is
    neither the host's addresses nor the target's is left out."""
    mine = {
        a
        for a in map(normal_address, addresses_of(target) if addresses_of else ())
        if a
    }
    entities = {
        "hostnames": [target],
        "src_ips": [],
        "users": [],
        "addresses": [],
        "subjects": [],
    }
    cited = {id(f) for f, _ in hits}
    out = []
    for finding in findings:
        if id(finding) in cited:
            continue
        joined, matched = _correlates(finding, start, end, entities, mine)
        if not joined:
            continue
        context = finding.get("entity_context")
        context = context if isinstance(context, dict) else {}
        sources = {
            a
            for key in ("src_ip", "src_ips")
            for a in map(normal_address, _as_values(context.get(key)))
            if a
        }
        if sources and not sources & (listed | mine):
            continue
        out.append(_cite(finding, matched))
    return sorted(out, key=lambda c: c["finding_id"])


def _correlates(
    finding: Dict[str, Any],
    start: datetime,
    end: datetime,
    step_entities: Dict[str, List[str]],
    listed: Set[str],
) -> Tuple[bool, Optional[str]]:
    """Whether the Finding joins, and the listed address it joined by, if that
    is the only way it did."""
    span = _span(finding)
    activity = _activity(finding)
    if activity is not None:
        # An alert created after the activity it reports joins by that activity,
        # when it was created no later than LAG after the step.
        created = _parse_time(finding.get("timestamp"))
        if activity[0] > end or activity[1] < start:
            return False, None
        if created is None or created > end + LAG:
            return False, None
    elif span is not None:
        # A Finding that stores its own end joins when its span touches the step.
        if span[0] > end or span[1] < start:
            return False, None
    else:
        finding_ts = _parse_time(finding.get("timestamp"))
        if finding_ts is None or finding_ts < start or finding_ts > end:
            return False, None
    context = finding.get("entity_context")
    context = context if isinstance(context, dict) else None
    if _overlaps(step_entities, _entities_from_context(context)):
        return True, None
    if step_entities["subjects"] and context:
        from core.memory.entity_keys import entity_context_candidates, entity_key

        minted = {entity_key(k, v) for k, v in entity_context_candidates(finding)}
        if minted.intersection(step_entities["subjects"]):
            return True, None
    if listed and context:
        named = (
            normal_address(v)
            for key in ("src_ip", "src_ips", "dst_ip", "dst_ips")
            for v in _as_values(context.get(key))
        )
        matched = sorted({a for a in named if a in listed})
        if matched:
            return True, matched[0]
    return False, None


def _span(finding: Dict[str, Any]) -> Optional[Tuple[datetime, datetime]]:
    """The Finding's own [timestamp, entity_context.event_end_time], when it stores
    a parseable end no earlier than its timestamp."""
    context = finding.get("entity_context")
    if not isinstance(context, dict) or "event_end_time" not in context:
        return None
    start = _parse_time(finding.get("timestamp"))
    end = _parse_time(context.get("event_end_time"))
    if start is None or end is None or end < start:
        return None
    return start, end


def _activity(finding: Dict[str, Any]) -> Optional[Tuple[datetime, datetime]]:
    """When the activity a Finding reports happened (entity_context
    first_activity_at / last_activity_at): both an interval, one a point. None
    when neither is stored, either stored value does not parse, or they reverse."""
    context = finding.get("entity_context")
    if not isinstance(context, dict):
        return None
    bounds = []
    for key in ("first_activity_at", "last_activity_at"):
        value = context.get(key)
        if value is None:
            bounds.append(None)
            continue
        parsed = _parse_time(value)
        if parsed is None:
            return None
        bounds.append(parsed)
    first, last = bounds
    first, last = first or last, last or first
    if first is None or last is None or last < first:
        return None
    return first, last


def _verdict(hits: List[Dict[str, Any]]) -> Verdict:
    has_loglm = False
    has_rule = False
    for finding in hits:
        if finding.get("data_source") == _LOG_LM:
            has_loglm = True
        else:
            has_rule = True
    if has_loglm and has_rule:
        return "both"
    if has_loglm:
        return "loglm"
    if has_rule:
        return "rule"
    return "missed"


def _cite(finding: Dict[str, Any], matched: Optional[str] = None) -> Dict[str, Any]:
    citation: Dict[str, Any] = {"finding_id": finding.get("finding_id") or ""}
    if matched:
        citation["matched_address"] = matched
    data_source = finding.get("data_source")
    if isinstance(data_source, str) and data_source:
        citation["data_source"] = data_source
    description = finding.get("description")
    if isinstance(description, str) and description:
        citation["description"] = description
    context = finding.get("entity_context")
    if isinstance(context, dict):
        rule_name = context.get("rule_name")
        if isinstance(rule_name, str) and rule_name.strip():
            citation["rule_name"] = rule_name
    span = _span(finding)
    if span is not None:
        citation["span"] = True
        citation["started_at"], citation["ended_at"] = (t.isoformat() for t in span)
    activity = _activity(finding)
    if activity is not None:
        citation["activity_started_at"], citation["activity_ended_at"] = (
            t.isoformat() for t in activity
        )
    return citation


def _window(step: Dict[str, Any]) -> Optional[Tuple[datetime, datetime]]:
    start = _first_time(step, _START_KEYS)
    end = _first_time(step, _END_KEYS)
    if start is None and end is None:
        return None
    if start is None:
        start = end
    if end is None:
        end = start
    if start is None or end is None:
        return None
    if end < start:
        start, end = end, start
    return start, end


def _first_time(step: Dict[str, Any], keys: Iterable[str]) -> Optional[datetime]:
    for key in keys:
        parsed = _parse_time(step.get(key))
        if parsed is not None:
            return parsed
    return None


def _entities_from_context(
    entity_context: Optional[Dict[str, Any]],
) -> Dict[str, List[str]]:
    """Host / IP / user values, using ``build_entity_string`` spellings."""
    if not entity_context:
        return {"hostnames": [], "src_ips": [], "users": []}

    src_ips = entity_context.get("src_ips") or []
    if not src_ips and entity_context.get("src_ip"):
        src_ips = [entity_context["src_ip"]]
    hostnames = entity_context.get("hostnames") or []
    if not hostnames and entity_context.get("hostname"):
        hostnames = [entity_context["hostname"]]
    users = entity_context.get("users") or entity_context.get("usernames") or []
    if not users and entity_context.get("user"):
        users = [entity_context["user"]]

    return {
        "hostnames": _as_values(hostnames),
        "src_ips": _as_values(src_ips),
        "users": _as_values(users),
    }


def _entities_from_step(step: Dict[str, Any]) -> Dict[str, List[str]]:
    hostnames = (
        step.get("hostnames")
        or step.get("hostname")
        or step.get("host")
        or step.get("computer_name")
        or []
    )
    src_ips = step.get("src_ips") or []
    if not src_ips and step.get("src_ip"):
        src_ips = [step["src_ip"]]
    users = step.get("users") or step.get("usernames") or []
    if not users:
        user = step.get("user") or step.get("username")
        users = [user] if user else []
    address = normal_address(step.get("address"))
    from core.memory.entity_keys import normalise_key

    subjects = [step.get("subject")]
    # A workload step (#7676) joins as that workload's Entity Key.
    workload = step.get("workload")
    if isinstance(workload, str) and workload.strip():
        bare = workload.strip()
        subjects.append(
            bare if bare.lower().startswith("workload:") else f"workload:{bare}"
        )
    keys = [normalise_key(s) for s in subjects if isinstance(s, str) and s]
    return {
        "hostnames": _as_values(hostnames),
        "src_ips": _as_values(src_ips),
        "users": _as_values(users),
        "addresses": [address] if address else [],
        # An engagement step's Entity Key (#5592), and a workload's (#7676).
        "subjects": [k for k in keys if k],
    }


def _has_entity(entities: Dict[str, List[str]]) -> bool:
    return any(
        entities.get(key)
        for key in ("hostnames", "src_ips", "users", "addresses", "subjects")
    )


def _overlaps(
    step_entities: Dict[str, List[str]], finding_entities: Dict[str, List[str]]
) -> bool:
    for key in ("hostnames", "src_ips", "users"):
        if _folded(step_entities[key]) & _folded(finding_entities[key]):
            return True
    return False


def _folded(values: List[str]) -> set[str]:
    return {value.casefold() for value in values if value}


def _as_values(value: Any) -> List[str]:
    if value is None or isinstance(value, (dict, bool)):
        return []
    if isinstance(value, (list, tuple, set)):
        out: List[str] = []
        for item in value:
            if item is None or isinstance(item, (dict, bool)) or item == "":
                continue
            text = str(item).strip()
            if text:
                out.append(text)
        return out
    text = str(value).strip()
    return [text] if text else []


def _parse_time(value: Any) -> Optional[datetime]:
    if value is None or value == "" or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return _naive_utc(value)
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value != value:
            return None
        number = float(value)
        if abs(number) > 1e12:
            number /= 1000.0
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return _naive_utc(parsed)


def _naive_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


_EVIDENCE_KEYS = (
    "hostname",
    "workload",
    "host",
    "computer_name",
    "src_ip",
    "user",
    "command",
)


# What an emulator's step is read for (docs/emulators.md); the rest is evidence only.
STEP_FIELDS = (
    "technique_id",
    "hostname",
    # A Kubernetes workload (<ns>/<name>) the step ran in, in place of hostname (#7676).
    "workload",
    "target",
    "started_at",
    "ended_at",
    "exit",
    "id",
    # Which test of the technique a step ran (#6787): a non-empty string, or dropped.
    "variation",
)
# A step's target that is not listed now: kept as evidence, it tests no path.
UNLISTED_TARGET = "unlisted_target"


def answer_steps(answer: Any) -> List[Dict[str, Any]]:
    """The steps an emulator's answer holds: each object's ``steps``, or a bare
    step. The one reader of the shape: the host check and the report both use it."""
    found: List[Dict[str, Any]] = []
    for item in answer if isinstance(answer, list) else [answer]:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("steps"), list):
            found += [s for s in item["steps"] if isinstance(s, dict)]
        elif "technique_id" in item:
            found.append(item)
    return found


@dataclass
class EmulatedSteps:
    """A run's emulated steps, each once, and what was read but never scored."""

    steps: List[Dict[str, Any]] = field(default_factory=list)
    set_aside: List[Dict[str, Any]] = field(default_factory=list)
    outside_hosts: List[str] = field(default_factory=list)
    # An answer the row limit cut; a handle whose latest answer said done: false.
    capped: bool = False
    unfinished: List[str] = field(default_factory=list)
    # Why the listed hosts could not be read, so every host read as unlisted.
    unread: Optional[str] = None

    def notes(self) -> Dict[str, Any]:
        return {
            "set_aside": self.set_aside,
            "outside_hosts": self.outside_hosts,
            "capped": self.capped,
            "unfinished": self.unfinished,
            **({"unread": [self.unread]} if self.unread else {}),
        }


def _set_aside_reason(step: Dict[str, Any], emulation: Any) -> Optional[str]:
    # A bound emulator runs ATT&CK techniques on hosts, never ATLAS ones.
    from core.threat_intel.mitre_lookup import ATTACK_ID

    tid = step.get("technique_id")
    if not isinstance(tid, str) or not ATTACK_ID.match(tid.strip()):
        return f"technique {tid!r} is not an ATT&CK technique id"
    host = step.get("hostname")
    workload = step.get("workload")
    if isinstance(workload, str) and workload.strip():
        if isinstance(host, str) and host.strip():
            return "it names both a hostname and a workload"
        if emulation.listed_workload(workload) is None:
            return f"workload {workload.strip()!r} is not listed for emulation"
    elif not isinstance(host, str) or not host.strip():
        return "it names no hostname or workload"
    elif emulation.listed(host.strip()) is None:
        return f"hostname {host.strip()!r} is not listed for emulation"
    if _window(step) is None:
        return "it names no time"
    return None


def steps_from_dispatch_results(projection: Any) -> EmulatedSteps:
    """The steps of a run's emulator answers: only results the agent layer stamped
    as an emulator's, only ``STEP_FIELDS`` of each. A step with no hostname or
    listed workload, no time, a technique that is not an ATT&CK id or a host not listed now is set
    aside with its reason, never scored; a step reported twice counts once (by
    ``id``, else technique, host, start and target), its latest report kept. A
    ``target`` not listed now is kept as ``unlisted_target``: evidence only."""
    from core.response.emulation import DEFAULTS, read_stored

    out = EmulatedSteps()
    emulated = projection.get("emulated") if isinstance(projection, dict) else None
    if not isinstance(emulated, list) or not emulated:
        return out
    try:
        emulation = read_stored()
    except Exception as exc:  # noqa: BLE001 -- every host reads unlisted, said so
        emulation = DEFAULTS
        out.unread = f"the hosts listed for emulation could not be read: {exc}"
    kept: Dict[Any, Dict[str, Any]] = {}
    aside: Dict[Tuple[str, str], Dict[str, Any]] = {}
    outside: Dict[str, str] = {}
    done: Dict[str, Any] = {}
    for entry in emulated:
        result = entry.get("result") if isinstance(entry, dict) else None
        if not isinstance(result, dict) or result.get("ok") is not True:
            continue
        out.capped = out.capped or result.get("capped") is True
        rows = result.get("rows")
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("handle") not in (None, ""):
                done[str(row["handle"])] = row.get("done")
        for raw in answer_steps(rows):
            step = {k: raw[k] for k in STEP_FIELDS if k in raw}
            reason = _set_aside_reason(step, emulation)
            if reason is not None:
                host = step.get("hostname")
                if reason.startswith("hostname"):
                    outside.setdefault(host.strip().lower(), host.strip())
                elif reason.startswith("workload"):
                    # A workload outside the list, named as its Entity Key.
                    key = str(step["workload"]).strip()
                    if not key.lower().startswith("workload:"):
                        key = "workload:" + key
                    outside.setdefault(key.lower(), key)
                aside[(reason, repr(sorted(step.items(), key=str)))] = {
                    **step,
                    "tool": entry.get("tool"),
                    "reason": reason,
                }
                continue
            step["technique_id"] = step["technique_id"].strip().upper()
            # A hostname that is not a name never joins, keys or reads as the host.
            if not (isinstance(step.get("hostname"), str) and step["hostname"].strip()):
                step.pop("hostname", None)
            workload = step.pop("workload", None)
            if isinstance(workload, str) and workload.strip():
                step["workload"] = emulation.listed_workload(workload)
            label = step.pop("variation", None)
            if isinstance(label, str) and label.strip():
                step["variation"] = label.strip()
            target = step.pop("target", None)
            target = target.strip() if isinstance(target, str) else ""
            if target:
                if emulation.listed(target) is None:
                    step[UNLISTED_TARGET] = target
                else:
                    step["target"] = target
            step_id = step.get("id")
            key = (
                ("id", str(step_id))
                if step_id not in (None, "")
                else (
                    step["technique_id"],
                    (step.get("hostname") or step.get("workload")).strip().lower(),
                    _window(step)[0],  # type: ignore[index]
                    target.lower(),
                )
            )
            kept[key] = step
    out.steps = list(kept.values())
    out.set_aside = list(aside.values())
    out.outside_hosts = list(outside.values())
    out.unfinished = [h for h, d in done.items() if d is False]
    return out


def coverage_report(
    trace: Any,
    reconstructed: Dict[str, Any],
    now: Optional[datetime] = None,
    lag: timedelta = LAG,
) -> Dict[str, Any]:
    """Group reconstructed verdicts by technique_id; join on step id / index.

    Each step is judged by ``judge_step`` against ``now`` (naive or aware UTC).
    """
    records = reconstructed.get("steps") if isinstance(reconstructed, dict) else None
    if not isinstance(records, list) or not isinstance(trace, list):
        return {"techniques": []}
    now = _naive_utc(now) if now else datetime.now(timezone.utc).replace(tzinfo=None)

    by_id: Dict[Any, Deque[Dict[str, Any]]] = defaultdict(deque)
    by_index: Dict[Any, Dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        step_id = record.get("id")
        if step_id not in (None, ""):
            by_id[step_id].append(record)
        by_index[record.get("index")] = record

    used: Set[int] = set()
    grouped: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for index, raw in enumerate(trace):
        record = _joined_record(raw, index, by_id, by_index, used)
        if record is None:
            continue
        tid = raw.get("technique_id") if isinstance(raw, dict) else None
        if not isinstance(tid, str) or not tid.strip():
            continue
        tid = tid.strip().upper()
        if tid not in grouped:
            grouped[tid] = {"technique_id": tid, "steps": [], "missed": []}
            order.append(tid)
        record = judge_step(raw, record, now, lag, reconstructed.get("cut_off"))
        grouped[tid]["steps"].append(record)
        if record.get("verdict") == "missed":
            grouped[tid]["missed"].append(_missed_step(raw, record))

    techniques = []
    for tid in order:
        group = grouped[tid]
        techniques.append(
            {
                "technique_id": tid,
                "verdict": _layer_verdict(
                    [step.get("verdict") for step in group["steps"]]
                ),
                "steps": group["steps"],
                "missed": group["missed"],
                "caught_in": _caught_in(group["steps"]),
            }
        )
    return {"techniques": techniques}


# An imported step that does not say it ran (#5396): the attacker's claim, never a miss.
NO_EXIT = "the attacker did not report whether the step ran"


def lag_reason(lag: timedelta = LAG) -> str:
    """Why a step that ended under ``lag`` ago is unknown; it changes with time."""
    return (
        f"it ended under {int(lag.total_seconds() // 60)} minutes ago; "
        "alerts may still be arriving"
    )


def judge_step(
    raw: Any,
    record: Dict[str, Any],
    now: datetime,
    lag: timedelta = LAG,
    cut_off: Optional[str] = None,
    exit_required: bool = False,
) -> Dict[str, Any]:
    """The step rule: the record as scored, with the step's hostname and times.

    Rule-origin citations make it caught whatever its exit, its ``reason`` still
    recorded when one applies (the map reads it, #6437). Otherwise a runner
    error, a null or non-zero ``exit`` (only when the step carries ``exit``: a
    hand-written trace has none), an end within ``lag`` of ``now``, a step with no
    time or no host/IP/user/subject to join on, or a cut-off Findings read is unknown.
    ``exit_required`` (engagement steps only) makes a missing ``exit`` unknown too.
    """
    out = dict(record)
    if not isinstance(raw, dict):
        return out
    hosts = _entities_from_step(raw)["hostnames"]
    if hosts:
        out["hostname"] = hosts[0]
    for key in ("workload", "target", UNLISTED_TARGET, "variation"):
        if isinstance(raw.get(key), str) and raw[key]:
            out[key] = raw[key]
    if "exit" in raw:
        out["exit"] = raw["exit"]
    window = _window(raw)
    if window is not None:
        out["started_at"], out["ended_at"] = (t.isoformat() for t in window)
    reason = step_reason(raw, now, lag, cut_off, exit_required)
    if out.get("verdict") in ("rule", "both"):
        # Caught stays caught; the reason is kept for the map's reading (#6437).
        if reason:
            out["reason"] = reason
        return out
    if reason:
        out["verdict"] = "unknown"
        out["reason"] = reason
    return out


def step_reason(
    raw: Dict[str, Any],
    now: datetime,
    lag: timedelta = LAG,
    cut_off: Optional[str] = None,
    exit_required: bool = False,
) -> Optional[str]:
    """Why a step with no rule citation would read unknown, or None."""
    window = _window(raw)
    reason = None
    error = raw.get("error")
    if error:
        reason = f"the runner reported an error ({str(error)[:200]})"
    elif exit_required and "exit" not in raw:
        reason = NO_EXIT
    elif "exit" in raw and raw["exit"] is None:
        reason = "the runner reported no exit code"
    elif "exit" in raw and raw["exit"] != 0:
        reason = f"the runner exited {raw['exit']}, so the step may not have run"
    elif window is None or not _has_entity(_entities_from_step(raw)):
        reason = (
            "it names no time or no host, IP, user or subject, so no Finding can "
            "join it"
        )
    elif window[1] + lag > now:
        reason = lag_reason(lag)
    elif cut_off:
        reason = cut_off
    return reason


def step_layers(step: Dict[str, Any]) -> List[str]:
    """The layers a scored step's citations name: each ``data_source``, LogLM its
    own, practice data (a probe, a sample) never one (#6787)."""
    sources = {
        cite.get("data_source")
        for cite in step.get("citations") or []
        if isinstance(cite, dict)
    }
    return sorted(
        s for s in sources if isinstance(s, str) and s and s not in PRACTICE_SOURCES
    )


# The smallest number of variations read as a ratio; one reads as Caught does.
MIN_VARIATIONS = 2


def variation_counts(
    steps: Iterable[Dict[str, Any]],
    caught_by: Callable[[Dict[str, Any]], bool],
    layers_of: Optional[Callable[[Dict[str, Any]], List[str]]] = None,
) -> Dict[str, Any]:
    """One technique's scored steps counted by ``variation`` (#6787), the one
    place variations are counted: the run report and Caught both call it.

    A step reads unknown when its verdict is unknown, else caught when
    ``caught_by`` says so, else missed. An unlabelled step enters nothing.
    Steps with different labels on one host whose windows overlap cannot be told
    apart and are dropped; a label left with none is ``not_separable``. A label's
    latest step that read caught or missed decides it; one whose steps all read
    unknown is unknown. ``caught`` and ``total`` (unknown and not separable left
    out) are given only when ``total`` is at least MIN_VARIATIONS. ``labels`` holds
    each label's verdict and deciding step (``layers`` too, given ``layers_of``).
    """
    labelled = [
        s for s in steps if isinstance(s, dict) and isinstance(s.get("variation"), str)
    ]
    timed = [
        (s, _window(s), str(s.get("hostname") or s.get("workload") or "").casefold())
        for s in labelled
    ]
    tangled: Set[int] = set()
    for i, (a, wa, ha) in enumerate(timed):
        for b, wb, hb in timed[i + 1 :]:
            if (
                wa
                and wb
                and ha
                and ha == hb
                and a["variation"] != b["variation"]
                and wa[0] <= wb[1]
                and wb[0] <= wa[1]
            ):
                tangled.update((id(a), id(b)))
    by_label: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in labelled:
        by_label[s["variation"]].append(s)

    def when(s: Dict[str, Any]) -> datetime:
        w = _window(s)
        return w[1] if w else datetime.min

    labels: List[Dict[str, Any]] = []
    for label, group in by_label.items():
        kept = sorted((s for s in group if id(s) not in tangled), key=when)
        if not kept:
            labels.append({"variation": label, "verdict": "not_separable"})
            continue
        read = [s for s in kept if s.get("verdict") != "unknown"]
        step = read[-1] if read else kept[-1]
        verdict = "unknown" if not read else ("caught" if caught_by(step) else "missed")
        entry = {"variation": label, "verdict": verdict, "step": step}
        if layers_of is not None:
            entry["layers"] = layers_of(step) if verdict == "caught" else []
        labels.append(entry)

    tally = {v: [e for e in labels if e["verdict"] == v] for v in VARIATION_VERDICTS}
    total = len(tally["caught"]) + len(tally["missed"])
    out: Dict[str, Any] = {
        "unknown": len(tally["unknown"]),
        "not_separable": len(tally["not_separable"]),
        "missed": [e["variation"] for e in tally["missed"]],
        "labels": labels,
    }
    if total >= MIN_VARIATIONS:
        out.update(caught=len(tally["caught"]), total=total)
    return out


VARIATION_VERDICTS = ("caught", "missed", "unknown", "not_separable")


def _caught_in(steps: List[Dict[str, Any]]) -> List[str]:
    """Distinct non-LogLM data_sources cited across a technique's steps."""
    sources = {
        cite.get("data_source")
        for step in steps
        for cite in step.get("citations") or []
        if isinstance(cite, dict)
    }
    return sorted(s for s in sources if isinstance(s, str) and s and s != _LOG_LM)


def _joined_record(
    raw: Any,
    index: int,
    by_id: Dict[Any, Deque[Dict[str, Any]]],
    by_index: Dict[Any, Dict[str, Any]],
    used: Set[int],
) -> Optional[Dict[str, Any]]:
    step_id = None
    if isinstance(raw, dict):
        step_id = raw.get("id") or raw.get("step_id")
    if step_id not in (None, ""):
        queue = by_id.get(step_id)
        while queue:
            candidate = queue.popleft()
            marker = id(candidate)
            if marker in used:
                continue
            used.add(marker)
            return candidate
    candidate = by_index.get(index)
    if candidate is not None and id(candidate) not in used:
        used.add(id(candidate))
        return candidate
    return None


def _layer_verdict(verdicts: List[Any]) -> Verdict:
    has_rule = False
    has_loglm = False
    if verdicts and all(v == "unknown" for v in verdicts):
        return "unknown"
    for verdict in verdicts:
        rule, loglm = _step_layers(verdict)
        has_rule = has_rule or rule
        has_loglm = has_loglm or loglm
    if has_rule and has_loglm:
        return "both"
    if has_loglm:
        return "loglm"
    if has_rule:
        return "rule"
    return "missed"


def _step_layers(verdict: Any) -> Tuple[bool, bool]:
    if verdict == "rule":
        return True, False
    if verdict == "loglm":
        return False, True
    if verdict == "both":
        return True, True
    if verdict == "missed":
        return False, False
    return False, False


def _missed_step(raw: Any, record: Dict[str, Any]) -> Dict[str, Any]:
    missed: Dict[str, Any] = {
        "index": record.get("index"),
        "citations": record.get("citations") or [],
    }
    step_id = record.get("id")
    if step_id not in (None, ""):
        missed["id"] = step_id
    if not isinstance(raw, dict):
        return missed
    for key in _EVIDENCE_KEYS:
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            missed[key] = value
    return missed
