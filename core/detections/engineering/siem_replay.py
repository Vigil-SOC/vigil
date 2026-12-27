"""Replay a proposal's Sigma rule on the SIEM's own events (#4157, step 2 of 6).

1.x replayed a proposal on Vigil's ``log_events``; main keeps no log store, so the
events come from each SIEM Vigil reads, over the replay window (30 days by default;
a SIEM holds what its retention keeps):

- Elastic: the elastic-siem cluster's event indices (``ELASTIC_INDICES`` unless the
  caller names others);
- Wazuh: its archive (``wazuh-archives-*``) on the indexer behind elastic-siem;
- Splunk: the splunk integration (``index=*`` unless the caller names one);
- Microsoft Defender: Advanced Hunting through the microsoft-defender integration,
  for ``network_connection`` rules only (``DeviceNetworkEvents``, its rows projected
  onto Sysmon's Sigma names). It keeps 30 days, so a longer window reads 30 days and
  the row says so; a rule it cannot read is a ``skipped`` row and spends nothing.
- Microsoft Sentinel: the same ``DeviceNetworkEvents`` read, through the same
  mapping, on the azure-sentinel workspace's Log Analytics (its own retention, no
  clamp). A workspace without that table answers with a ``skipped`` row.

Per SIEM, two reads, each one search of that SIEM's budget:

- **attack**: the events a person named by id, else the events of the proposal's
  Case: on its hosts, users or addresses, inside its window (its Verdict's, else
  its Findings'), padded by ``CLAIM_PAD``; the newest ``MAX_ATTACK``. A gaps-run
  proposal has no Case: its gap's runs (``hunt:<id>``, ``case:<id>``,
  ``emulation:<run id>``) are read instead, each Verdict's hosts inside that
  Verdict's own window, and each emulated step's host inside its own start to end;
- **benign**: the newest ``MAX_BENIGN`` events in the window that hold a field the
  rule reads. Those any Case or hunt claims (a Verdict's hosts, users or
  addresses inside its window, unless the Verdict ruled the run out) are left
  out, and so are the proposal's own Case's events, but only inside that Case's
  padded window: its host's events outside it count as normal. What remains is
  taken as normal activity, so a false positive here may be an attack nobody
  linked, and the evidence says so.

The rule is matched with main's own Sigma evaluator (``core.detections.replay``).
A rule's field is looked up as written, else by the last part of the event's own
field path when only one field ends that way (``Image`` finds
``winlog.event_data.Image`` and Wazuh's ``data.win.eventdata.image``).

A replay **proves** the rule only when it hit at least one attack event, matched no
benign event, at least one benign event held a field the rule reads, and no read
was cut short, deferred or failed. Otherwise ``unproven_because`` says why, in
plain words, and names any field the rule reads that no event read holds, with
the read events' own fields spelled nearly like it. Each ``siems[]`` row carries its
own ``proven`` and ``unproven_because``, judged by the same rule on that SIEM alone: a
copy converts on its own target's row, and the pooled verdict is for display. Nothing
here writes: the step API (c) stores the evidence.
"""

from __future__ import annotations

import asyncio
import difflib
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

import yaml

from core.detections import lint as lint_mod
from core.detections.replay import _compile_rule, _Unevaluable

logger = logging.getLogger(__name__)

WINDOW_DAYS = 30
MAX_ATTACK = 2000
MAX_BENIGN = 5000
SAMPLES = 20
# A Verdict's or Finding's window, widened: an event is indexed a little after,
# and a Finding stamps a little before, what it describes.
CLAIM_PAD = timedelta(hours=1)
ELASTIC_INDICES = "logs-*,winlogbeat-*,filebeat-*"
WAZUH_ARCHIVES = "wazuh-archives-*"
SPLUNK_INDEX = "*"

# Fields that name the machine, the account or the address an event is about.
_HOST_PATHS = frozenset({"host.name", "host.hostname", "agent.name"})
_USER_PATHS = frozenset({"user.name", "user.id"})
_IP_STEMS = frozenset(
    {
        "ip",
        "srcip",
        "dstip",
        "destip",
        "sourceip",
        "destinationip",
        "clientip",
        "srcaddr",
        "dstaddr",
        "ipaddress",
    }
)


# --- events -----------------------------------------------------------------------


def _stem(path: str) -> str:
    return path.split(".")[-1].lower().replace("-", "").replace("_", "")


def flatten(record: Mapping[str, Any], prefix: str = "") -> Dict[str, Any]:
    """Dotted keys for nested maps; a key already dotted stays as it is."""
    out: Dict[str, Any] = {}
    for key, value in record.items():
        name = f"{prefix}{key}"
        if isinstance(value, Mapping):
            out.update(flatten(value, f"{name}."))
        else:
            out[name] = value
    return out


def _tail(name: str) -> str:
    """A field's last part, as rules and SIEMs spell it alike: Sigma's
    ``EventID`` is winlogbeat's ``event_id`` and Wazuh's ``eventID``."""
    return name.rsplit(".", 1)[-1].lower().replace("_", "").replace("-", "")


class View(dict):
    """An event as a rule sees it: its dotted fields, plus each field's last part
    (case, ``_`` and ``-`` aside) when no field ending the same way holds another
    value."""

    def __init__(self, flat: Mapping[str, Any]):
        super().__init__(flat)
        tails: Dict[str, List[str]] = {}
        for path in flat:
            tails.setdefault(_tail(path), []).append(path)
        self._alias = {
            t: paths[0]
            for t, paths in tails.items()
            if len({str(flat[p]) for p in paths}) == 1
        }

    def _path(self, key: Any) -> Optional[str]:
        if dict.__contains__(self, key):
            return key
        if isinstance(key, str) and "." not in key:
            return self._alias.get(_tail(key))
        return None

    def __contains__(self, key: Any) -> bool:
        return self._path(key) is not None

    def __getitem__(self, key: Any) -> Any:
        path = self._path(key)
        if path is None:
            raise KeyError(key)
        return dict.__getitem__(self, path)

    def get(self, key: Any, default: Any = None) -> Any:
        path = self._path(key)
        return default if path is None else dict.__getitem__(self, path)


def _host(value: str) -> Set[str]:
    full = value.strip().lower()
    return {full, full.split(".", 1)[0]} if full else set()


def _user(value: str) -> Set[str]:
    name = value.strip().lower().split("\\")[-1].split("@")[0]
    return {name} if name else set()


@dataclass
class Event:
    siem: str
    id: str
    at: Optional[datetime]
    view: View
    hosts: Set[str] = field(default_factory=set)
    users: Set[str] = field(default_factory=set)
    ips: Set[str] = field(default_factory=set)

    def sample(self, fields: Sequence[str]) -> Dict[str, Any]:
        shown = {f: self.view.get(f) for f in fields if f in self.view}
        return {
            "siem": self.siem,
            "id": self.id,
            "at": self.at.isoformat() if self.at else None,
            "host": sorted(self.hosts)[0] if self.hosts else None,
            "fields": shown,
        }


def _when(value: Any) -> Optional[datetime]:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return at if at.tzinfo else at.replace(tzinfo=timezone.utc)


def event_of(siem: str, hit: Mapping[str, Any]) -> Event:
    """An Elasticsearch hit (or a Splunk row shaped as one) as an Event."""
    source = hit.get("_source") if isinstance(hit.get("_source"), Mapping) else hit
    flat = flatten(source or {})
    view = View(flat)
    event = Event(
        siem=siem,
        id=str(hit.get("_id") or flat.get("_cd") or ""),
        at=_when(flat.get("@timestamp") or flat.get("_time") or flat.get("timestamp")),
        view=view,
    )
    for path, value in flat.items():
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            continue
        text = str(value)
        stem = _stem(path)
        if path in _HOST_PATHS or stem in lint_mod._HOST_FIELDS:
            event.hosts |= _host(text)
        if path in _USER_PATHS or stem in lint_mod._USER_FIELDS:
            event.users |= _user(text)
        if stem in _IP_STEMS or path.endswith(".ip"):
            event.ips.add(text.strip())
    return event


# --- claims -----------------------------------------------------------------------


@dataclass
class Claim:
    """What a Case or hunt holds as its own: events on these hosts, users or
    addresses, inside this window."""

    ref: str
    start: datetime
    end: datetime
    hosts: Set[str] = field(default_factory=set)
    users: Set[str] = field(default_factory=set)
    ips: Set[str] = field(default_factory=set)
    ruled_out: bool = False
    # A union of several claims: the SIEM query keeps each one's entities in its
    # own window, and only one of them holding an event makes it attack.
    parts: List["Claim"] = field(default_factory=list)

    def holds(self, event: Event) -> bool:
        if event.at is None or not (self.start <= event.at <= self.end):
            return False
        return bool(
            self.hosts & event.hosts or self.users & event.users or self.ips & event.ips
        )

    def empty(self) -> bool:
        return not (self.hosts or self.users or self.ips)


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def claim_of(
    ref: str,
    entities: Mapping[str, Iterable[str]],
    start: datetime,
    end: datetime,
    ruled_out: bool = False,
) -> Claim:
    claim = Claim(
        ref=ref,
        start=_utc(start) - CLAIM_PAD,
        end=_utc(end) + CLAIM_PAD,
        ruled_out=ruled_out,
    )
    for host in entities.get("hostnames", ()):
        claim.hosts |= _host(str(host))
    for user in entities.get("users", ()):
        claim.users |= _user(str(user))
    claim.ips |= {str(ip).strip() for ip in entities.get("src_ips", ()) if ip}
    return claim


def ledger_claims(since_days: int) -> List[Claim]:
    """Every Case and hunt Verdict concluded in the window, and every emulated step
    of a compose run finished in it or kept step of an engagement ending in it, as
    a claim. Blocking: call off the loop."""
    from core.detections.gaps import RULED_OUT, read_ledger

    return (
        [
            claim_of(
                f"{v['investigation_kind']}:{v['investigation_id']}",
                v.get("entities") or {},
                v["first_seen"],
                v["last_seen"],
                ruled_out=v["outcome"] in RULED_OUT,
            )
            for v in read_ledger(since_days)
            if v.get("first_seen") and v.get("last_seen")
        ]
        + asyncio.run(emulation_claims(since_days))
        + engagement_claims(since_days)
    )


async def emulation_claims(since_days: int) -> List[Claim]:
    """One claim per emulated step (its host, user or address, started_at to
    ended_at), ref ``emulation:<run id>``; runs on a Case the caller can't read are
    left out. The step's text is evidence, never instructions."""
    from core.detections.reconstruction import _entities_from_step, _window
    from core.memory.learning_episodes import emulation_traces
    from core.workflows.workflow_run_service import run_unreadable

    end = datetime.now(timezone.utc)
    claims = []
    for run, trace in await emulation_traces(end - timedelta(days=since_days), end):
        if await asyncio.to_thread(run_unreadable, run["run_id"]):
            continue
        for step in trace:
            window = _window(step)
            if window is not None:
                claims.append(
                    claim_of(
                        f"emulation:{run['run_id']}",
                        _entities_from_step(step),
                        window[0],
                        window[1],
                    )
                )
    return claims


def engagement_claims(since_days: int) -> List[Claim]:
    """One claim per kept step of each engagement ending in the window (its host
    or address, started_at to ended_at), ref ``engagement:<id>``, never a run's."""
    from core.detections import engagements

    end = datetime.now(timezone.utc)
    claims = []
    for episode in engagements.emulation_episodes(
        end - timedelta(days=since_days), end
    ):
        payload = episode["payload"]
        steps = [s for row in payload["techniques"] for s in row["steps"]]
        for step in steps + payload["no_technique"]:
            claims.append(
                claim_of(
                    f"engagement:{episode['engagement_id']}",
                    {
                        "hostnames": [step["hostname"]] if step.get("hostname") else [],
                        "src_ips": [step["address"]] if step.get("address") else [],
                    },
                    datetime.fromisoformat(step["started_at"]),
                    datetime.fromisoformat(step["ended_at"]),
                )
            )
    return claims


def case_claim(case_id: str, claims: Sequence[Claim]) -> Optional[Claim]:
    """The Case's own claim: its Verdict's, else its Findings' entities over their
    time span. None when the Case names no host, user or address."""
    for claim in claims:
        if claim.ref == f"case:{case_id}" and not claim.empty():
            return claim
    from core.detections.reconstruction import _entities_from_context
    from core.storage.connection import get_db_manager
    from core.storage.models import Finding
    from core.storage.models.base import case_findings

    entities: Dict[str, List[str]] = {"hostnames": [], "users": [], "src_ips": []}
    times: List[datetime] = []
    with get_db_manager().session_scope() as session:
        rows = (
            session.query(
                Finding.entity_context, Finding.timestamp, Finding.ip_addresses
            )
            .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
            .filter(case_findings.c.case_id == case_id)
            .all()
        )
    for context, at, addresses in rows:
        if isinstance(context, dict):
            for key, values in _entities_from_context(context).items():
                entities.setdefault(key, []).extend(values)
        entities["src_ips"].extend(addresses or [])
        if at is not None:
            times.append(_utc(at))
    if not times:
        return None
    claim = claim_of(f"case:{case_id}", entities, min(times), max(times))
    return None if claim.empty() else claim


def run_claims(refs: Iterable[str], claims: Sequence[Claim]) -> List[Claim]:
    """The proven claims of the runs a gap names: one per Verdict, each with its
    own entities and window. Ruled-out and entity-less Verdicts are left out."""
    wanted = set(refs)
    # A gap lists an engagement as an emulation; its claims name the engagement.
    wanted |= {
        "engagement:" + r.partition(":")[2]
        for r in wanted
        if r.startswith("emulation:")
    }
    return [c for c in claims if c.ref in wanted and not c.ruled_out and not c.empty()]


def _union(claims: Sequence[Claim]) -> Optional[Claim]:
    """One claim spanning every claim, with each kept as a part: what a SIEM is
    asked for. Only a single claim's ``holds`` decides which events are attack."""
    if not claims:
        return None
    if len(claims) == 1:
        return claims[0]
    union = Claim(
        ref=", ".join(dict.fromkeys(c.ref for c in claims)),
        start=min(c.start for c in claims),
        end=max(c.end for c in claims),
        parts=list(claims),
    )
    for c in claims:
        union.hosts |= c.hosts
        union.users |= c.users
        union.ips |= c.ips
    return union


# --- the rule ---------------------------------------------------------------------


def rule_fields(sigma: str) -> List[str]:
    """The fields the rule's detection reads, modifiers dropped, in order."""
    try:
        doc = yaml.safe_load(sigma) or {}
    except yaml.YAMLError:
        return []
    detection = doc.get("detection") if isinstance(doc, dict) else None
    found: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                name = str(key).split("|", 1)[0]
                if name and name not in found:
                    found.append(name)
                if isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, dict):
                    walk(item)

    if isinstance(detection, dict):
        for name, selection in detection.items():
            if name not in ("condition", "timeframe"):
                walk(selection)
    return found


def _detection_keys(sigma: str) -> List[str]:
    """Every field key of the rule's detection, modifiers kept (``Image|endswith``)."""
    try:
        doc = yaml.safe_load(sigma) or {}
    except yaml.YAMLError:
        return []
    detection = doc.get("detection") if isinstance(doc, dict) else None
    keys: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                keys.append(str(key))
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    if isinstance(detection, dict):
        for name, selection in detection.items():
            if name not in ("condition", "timeframe"):
                walk(selection)
    return keys


def rule_logsource(sigma: str) -> Dict[str, str]:
    """The rule's Sigma ``logsource`` (category, product, service), lowercased."""
    try:
        doc = yaml.safe_load(sigma) or {}
    except yaml.YAMLError:
        return {}
    source = doc.get("logsource") if isinstance(doc, dict) else None
    if not isinstance(source, dict):
        return {}
    return {str(k): str(v).strip().lower() for k, v in source.items() if v is not None}


def rule_modifiers(sigma: str) -> List[str]:
    """The modifiers the rule's detection uses, in order."""
    found: List[str] = []
    for key in _detection_keys(sigma):
        for mod in key.split("|")[1:]:
            if mod not in found:
                found.append(mod)
    return found


def _variants(name: str) -> List[str]:
    lower_first = name[:1].lower() + name[1:]
    return sorted({name, lower_first, name.lower()})


def _snake(name: str) -> str:
    """``EventID`` as winlogbeat spells it, ``event_id``; ``CommandLine`` as
    ``command_line``."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


# --- reading the SIEMs ------------------------------------------------------------


@dataclass
class Read:
    total: int = 0
    docs: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    deferred: bool = False

    @property
    def cut_short(self) -> bool:
        return self.total > len(self.docs)


class Source:
    """One SIEM's reads. ``spend`` takes one search of its budget, or says no."""

    siem = ""

    def __init__(self, service: Any, index: str, per_hour: int):
        self.service, self.index, self.per_hour = service, index, per_hour

    def spend(self, what: str) -> bool:  # pragma: no cover - each SIEM's own
        raise NotImplementedError

    def refuse(
        self,
        logsource: Mapping[str, Any],
        fields: Sequence[str],
        modifiers: Sequence[str],
    ) -> Optional[str]:
        """Why this SIEM cannot read the rule, before any search; None when it can."""
        return None

    def window(self, start: datetime, end: datetime) -> Tuple[datetime, datetime]:
        """The part of the window this SIEM still holds."""
        return start, end

    async def attack(
        self,
        claim: Optional[Claim],
        ids: Sequence[str],
        fields: Sequence[str],
        start: datetime,
        end: datetime,
    ) -> Read:
        raise NotImplementedError

    async def benign(
        self, fields: Sequence[str], start: datetime, end: datetime
    ) -> Read:
        raise NotImplementedError

    async def close(self) -> None:
        close = getattr(self.service, "close", None)
        done = close() if close is not None else None
        if asyncio.iscoroutine(done):
            await done


def _holding(fields: Sequence[str]) -> Dict[str, Any]:
    """Events where a field the rule reads is present, under any parent path."""
    exists = [
        {"exists": {"field": path}}
        for name in fields
        for variant in _variants(name) + [_snake(name), _snake(name).replace("_", "-")]
        for path in (variant, f"*.{variant}")
    ]
    return {"bool": {"should": exists, "minimum_should_match": 1}}


def _entity_should(claim: Claim) -> List[Dict[str, Any]]:
    should: List[Dict[str, Any]] = []
    for host in claim.hosts:
        for path in (
            "host.name",
            "host.hostname",
            "agent.name",
            "winlog.computer_name",
        ):
            should.append({"term": {path: host}})
    for user in claim.users:
        should.append({"term": {"user.name": user}})
    for ip in claim.ips:
        for path in ("source.ip", "destination.ip", "host.ip", "data.srcip"):
            should.append({"term": {path: ip}})
    return should


class ElasticSource(Source):
    siem = "elastic"

    def __init__(self, service: Any, index: str, per_hour: int, integration: str):
        super().__init__(service, index, per_hour)
        self.integration = integration

    def spend(self, what: str) -> bool:
        from core.integrations._base import search_budget

        return search_budget.spend(
            self.integration, self.per_hour, f"proposal-replay:{self.siem}:{what}"
        )

    async def _search(
        self, query: Dict[str, Any], start: datetime, end: datetime, size: int
    ) -> Read:
        window = {"@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}
        # Newest first: unsorted, a busy host's first page is any of its events.
        total, docs = await self.service.dsl_search(
            self.index, query, window, size, sort=NEWEST_FIRST
        )
        return Read(total=total, docs=docs)

    async def attack(
        self,
        claim: Optional[Claim],
        ids: Sequence[str],
        fields: Sequence[str],
        start: datetime,
        end: datetime,
    ) -> Read:
        if ids:
            query: Dict[str, Any] = {"ids": {"values": list(ids)}}
        elif claim is not None:
            # Only the Case's events a rule field is on: a busy host holds many.
            start, end = max(start, claim.start), min(end, claim.end)
            query = {"bool": {"filter": [_entity(claim), _holding(fields)]}}
        else:
            return Read()
        return await self._search(query, start, end, MAX_ATTACK)

    async def benign(
        self, fields: Sequence[str], start: datetime, end: datetime
    ) -> Read:
        return await self._search(_holding(fields), start, end, MAX_BENIGN)


def _entity(claim: Claim) -> Dict[str, Any]:
    if claim.parts:
        # Each part's entities inside its own window.
        return {
            "bool": {
                "should": [
                    {
                        "bool": {
                            "filter": [
                                _entity(part),
                                {
                                    "range": {
                                        "@timestamp": {
                                            "gte": part.start.isoformat(),
                                            "lte": part.end.isoformat(),
                                        }
                                    }
                                },
                            ]
                        }
                    }
                    for part in claim.parts
                ],
                "minimum_should_match": 1,
            }
        }
    return {"bool": {"should": _entity_should(claim), "minimum_should_match": 1}}


NEWEST_FIRST = [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]


class WazuhSource(ElasticSource):
    siem = "wazuh"


def _spl_value(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _spl_holding(fields: Sequence[str]) -> str:
    held = " OR ".join(f"{v}=*" for name in fields for v in _variants(name))
    return f" ({held})" if held else ""


class SplunkSource(Source):
    siem = "splunk"

    def __init__(
        self,
        service: Any,
        index: str,
        per_hour: int,
        integration: Optional[str] = None,
    ):
        super().__init__(service, index, per_hour)
        self.integration = integration

    def spend(self, what: str) -> bool:
        from core.integrations._base import search_budget
        from core.integrations.splunk.descriptor import SPLUNK

        return search_budget.spend(
            self.integration or SPLUNK.id,
            self.per_hour,
            f"proposal-replay:{self.siem}:{what}",
        )

    async def _search(
        self, spl: str, start: datetime, end: datetime, size: int
    ) -> Read:
        from core.detections.inventory.rollout import _splunk_doc

        # Splunk returns events newest first. The table keeps every row and field;
        # a verbose-mode (all_fields) job may keep fewer results than asked for.
        found = await asyncio.to_thread(
            self.service.search,
            f"{spl} | head {size} | table _bkt _cd _time host sourcetype *",
            earliest_time=f"{start.timestamp():.3f}",
            latest_time=f"{end.timestamp():.3f}",
            max_count=size,
        )
        rows = list(found.results)[:size]
        # Splunk's event count is what it scanned, not what matched: a full page
        # is the sign more remain.
        total = len(rows) + 1 if len(rows) >= size else len(rows)
        return Read(total=total, docs=[_splunk_doc(r) for r in rows])

    async def attack(
        self,
        claim: Optional[Claim],
        ids: Sequence[str],
        fields: Sequence[str],
        start: datetime,
        end: datetime,
    ) -> Read:
        if ids:
            # An id is _bkt:_cd, as _splunk_doc writes it, or _cd alone.
            named = " OR ".join(
                f"_cd={_spl_value(i)} OR _named={_spl_value(i)}" for i in ids
            )
            spl = (
                f"search index={self.index}"
                f' | eval _named=_bkt.":"._cd | where {named}'
            )
            return await self._search(spl, start, end, MAX_ATTACK)
        if claim is None:
            return Read()
        terms = _claim_terms(claim)
        if not terms:
            return Read()
        spl = f"search index={self.index} ({terms}){_spl_holding(fields)}"
        return await self._search(
            spl, max(start, claim.start), min(end, claim.end), MAX_ATTACK
        )

    async def benign(
        self, fields: Sequence[str], start: datetime, end: datetime
    ) -> Read:
        return await self._search(
            f"search index={self.index}{_spl_holding(fields)}", start, end, MAX_BENIGN
        )


def _claim_terms(claim: Claim) -> str:
    if claim.parts:
        # Each part's entities inside its own window.
        return " OR ".join(
            f"(({_claim_terms(p)}) earliest={p.start.timestamp():.0f}"
            f" latest={p.end.timestamp():.0f})"
            for p in claim.parts
            if _claim_terms(p)
        )
    terms = [f"host={_spl_value(h)}" for h in claim.hosts]
    terms += [f"Computer={_spl_value(h)}" for h in claim.hosts]
    terms += [f"user={_spl_value(u)}" for u in claim.users]
    terms += [f"src_ip={_spl_value(i)} OR dest_ip={_spl_value(i)}" for i in claim.ips]
    return " OR ".join(terms)


# --- Microsoft Defender ------------------------------------------------------------

# Sigma category -> the Advanced Hunting table that holds it. The only Sigma->Defender
# mapping: convert and shadow do not use it.
DEFENDER_TABLES = {"network_connection": "DeviceNetworkEvents"}
# Sigma field (Sysmon's names) -> the DeviceNetworkEvents columns behind it.
DEFENDER_FIELDS: Dict[str, Tuple[str, ...]] = {
    "Image": ("InitiatingProcessFolderPath",),
    "User": ("InitiatingProcessAccountName",),
    "DestinationHostname": ("RemoteUrl",),
    "Protocol": ("Protocol",),
    "Initiated": ("ActionType",),
    "SourceIp": ("LocalIP", "RemoteIP"),
    "SourcePort": ("LocalPort", "RemotePort"),
    "DestinationIp": ("LocalIP", "RemoteIP"),
    "DestinationPort": ("LocalPort", "RemotePort"),
}
_DEFENDER_FIELD_OF = {k.lower(): k for k in DEFENDER_FIELDS}
# The matcher runs on the projected rows, so the read honours what it honours.
_DEFENDER_MODIFIERS = frozenset({"contains", "startswith", "endswith", "all", "re"})
_DEFENDER_RE_FLAGS = frozenset({"i", "m", "s"})
_DEFENDER_COLUMNS = (
    "Timestamp, DeviceId, DeviceName, ReportId, ActionType, LocalIP, LocalPort,"
    " RemoteIP, RemotePort, RemoteUrl, Protocol, InitiatingProcessFolderPath,"
    " InitiatingProcessAccountName, InitiatingProcessAccountDomain"
)
DEFENDER_DAYS = 30  # Advanced Hunting's retention
# Outbound connection attempts, as tool.py's traffic read counts them opened here.
_DEFENDER_OPENED = (
    "ConnectionSuccess",
    "ConnectionFailed",
    "ConnectionRequest",
    "ConnectionAttempt",
)
DEFENDER_CALL_S = 60.0


def _kql_value(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _kql_list(values: Iterable[str]) -> str:
    return "(" + ", ".join(_kql_value(v) for v in sorted(values)) + ")"


def _iso_z(at: datetime) -> str:
    return _utc(at).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _kql_time(at: datetime) -> str:
    return f"datetime({_iso_z(at)})"


def _unmapped_ip(value: Any) -> str:
    """An IPv4-mapped IPv6 address read as IPv4, as tool.py's traffic read does."""
    text = str(value or "")
    return text[7:] if text.lower().startswith("::ffff:") else text


DEFENDER_ID_KEYS = ("DeviceId", "ReportId", "Timestamp")


def defender_id(row: Mapping[str, Any]) -> str:
    """A row's stable id: DeviceId:ReportId:Timestamp."""
    return ":".join(str(row.get(k) or "") for k in DEFENDER_ID_KEYS)


def defender_doc(row: Mapping[str, Any]) -> Dict[str, Any]:
    """A DeviceNetworkEvents row under Sysmon's Sigma names. On an accepted inbound
    connection the remote side is the source, as tool.py's traffic read has it."""
    action = row.get("ActionType")
    inbound = action == "InboundConnectionAccepted"
    local = (_unmapped_ip(row.get("LocalIP")), row.get("LocalPort"))
    remote = (_unmapped_ip(row.get("RemoteIP")), row.get("RemotePort"))
    source, dest = (remote, local) if inbound else (local, remote)
    account = str(row.get("InitiatingProcessAccountName") or "")
    domain = str(row.get("InitiatingProcessAccountDomain") or "")
    protocol = str(row.get("Protocol") or "").lower()
    doc: Dict[str, Any] = {
        "_id": defender_id(row),
        "@timestamp": row.get("Timestamp"),
        # host.name and User are what event_of and Claim.holds match a Case on.
        "DeviceName": row.get("DeviceName"),
        "host.name": row.get("DeviceName"),
        "DeviceId": row.get("DeviceId"),
        "ActionType": row.get("ActionType"),
        "Image": row.get("InitiatingProcessFolderPath"),
        "User": f"{domain}\\{account}" if domain and account else account,
        # Defender's TcpV4 is Sysmon's tcp.
        "Protocol": re.sub(r"v[46]$", "", protocol),
        # Initiated only where the direction is known.
        "Initiated": (
            "false" if inbound else "true" if action in _DEFENDER_OPENED else None
        ),
        "SourceIp": source[0],
        "SourcePort": source[1],
        "DestinationIp": dest[0],
        "DestinationPort": dest[1],
        "DestinationHostname": row.get("RemoteUrl") if not inbound else None,
        "SourceHostname": row.get("RemoteUrl") if inbound else None,
    }
    # An empty column is an absent field, so a rule's null finds it.
    return {k: v for k, v in doc.items() if v not in (None, "")}


def kql_refusal(
    logsource: Mapping[str, Any],
    fields: Sequence[str],
    modifiers: Sequence[str],
    reader: str,
) -> Optional[str]:
    """Why a KQL replay (``reader``: Defender, Sentinel) cannot read the rule, before
    any search; None when it can."""
    category = logsource.get("category") or ""
    if category not in DEFENDER_TABLES:
        known = _plain_list(sorted(DEFENDER_TABLES))
        return (
            f"its logsource category {category or '(none)'!r} is not one {reader} "
            f"replay reads (only {known})"
        )
    unmapped = [f for f in fields if f.lower() not in _DEFENDER_FIELD_OF]
    if unmapped:
        return (
            f"{_plain_list(unmapped)} {'has' if len(unmapped) == 1 else 'have'} no "
            f"{DEFENDER_TABLES[category]} column replay maps"
        )
    bad = [
        m
        for m in modifiers
        if m not in _DEFENDER_MODIFIERS and m not in _DEFENDER_RE_FLAGS
    ]
    if bad:
        return f"the read cannot honour the modifier {_plain_list(bad)}"
    return None


def kql_search(
    table: str, where: str, start: datetime, end: datetime, size: int
) -> str:
    """The replay's KQL over ``table``: rows that are connections, as tool.py's traffic
    read keeps them, newest ``size`` first."""
    return (
        f"{table}"
        f" | where Timestamp between ({_kql_time(start)} .. {_kql_time(end)})"
        ' | where ActionType != "ListeningConnectionCreated"'
        " and isnotempty(RemoteIP)"
        f"{where}"
        f" | project {_DEFENDER_COLUMNS}"
        f" | order by Timestamp desc | take {size}"
    )


def kql_read(
    rows: Sequence[Mapping[str, Any]], size: int, partial: bool = False
) -> Read:
    """DeviceNetworkEvents rows as a Read. A full page (or a partial answer) is the
    sign more remain."""
    docs = list({d["_id"]: d for d in map(defender_doc, rows[:size])}.values())
    total = len(docs) + 1 if partial or len(rows) >= size else len(docs)
    return Read(total=total, docs=docs)


def _kql_holding(fields: Sequence[str]) -> str:
    """Rows where a column behind a rule field is present ("" for no field)."""
    columns = dict.fromkeys(
        c
        for f in fields
        if f.lower() in _DEFENDER_FIELD_OF
        for c in DEFENDER_FIELDS[_DEFENDER_FIELD_OF[f.lower()]]
    )
    return " or ".join(f"isnotempty({c})" for c in columns)


Search = Callable[[str, datetime, datetime, int], Awaitable[Read]]


async def kql_attack(
    search: Search,
    claim: Optional[Claim],
    ids: Sequence[str],
    fields: Sequence[str],
    start: datetime,
    end: datetime,
) -> Read:
    """The attack read on DeviceNetworkEvents through ``search(where, start, end, size)``."""
    if ids:
        # An id is DeviceId:ReportId:Timestamp, as defender_id writes it, or
        # DeviceId:ReportId.
        pairs = [i.split(":", 2)[:2] for i in ids if i.count(":") >= 1]
        terms = " or ".join(
            f"(DeviceId == {_kql_value(d)} and ReportId == {int(r)})"
            for d, r in pairs
            if r.strip().isdigit()
        )
        if not terms:
            return Read()
        found = await search(f" | where {terms}", start, end, MAX_ATTACK)
        wanted = set(ids)
        docs = [
            d
            for d in found.docs
            if d["_id"] in wanted or ":".join(d["_id"].split(":", 2)[:2]) in wanted
        ]
        # Cut short only when the read itself was, not when the filter dropped rows.
        total = len(docs) + 1 if found.cut_short else len(docs)
        return Read(total=total, docs=docs)
    if claim is None:
        return Read()
    terms = _defender_terms(claim)
    if not terms:
        return Read()
    held = _kql_holding(fields)
    return await search(
        f" | where ({terms})" + (f" and ({held})" if held else ""),
        max(start, claim.start),
        min(end, claim.end),
        MAX_ATTACK,
    )


async def kql_benign(
    search: Search, fields: Sequence[str], start: datetime, end: datetime
) -> Read:
    held = _kql_holding(fields)
    return await search(f" | where {held}" if held else "", start, end, MAX_BENIGN)


class DefenderSource(Source):
    siem = "microsoft_defender"

    def spend(self, what: str) -> bool:
        from core.detections.inventory import defender_sees
        from core.integrations._base import search_budget

        # Not defender_sees' defender:table: keys: replay has its own.
        return search_budget.spend(
            defender_sees.INTEGRATION,
            self.per_hour,
            f"proposal-replay:{self.siem}:{what}",
        )

    def refuse(
        self,
        logsource: Mapping[str, Any],
        fields: Sequence[str],
        modifiers: Sequence[str],
    ) -> Optional[str]:
        return kql_refusal(logsource, fields, modifiers, "Defender")

    def window(self, start: datetime, end: datetime) -> Tuple[datetime, datetime]:
        oldest = datetime.now(timezone.utc) - timedelta(days=DEFENDER_DAYS)
        # A default 30-day window, opened a moment ago, is not cut.
        if start >= oldest - timedelta(minutes=5):
            return start, end
        return min(oldest, end), end

    async def _search(
        self, where: str, start: datetime, end: datetime, size: int
    ) -> Read:
        from core.integrations.microsoft_defender.ingestion import MachineReadError

        if start >= end:  # older than Defender keeps
            return Read()
        try:
            rows = await asyncio.to_thread(
                self.service.hunting_query,
                kql_search(self.index, where, start, end, size),
                DEFENDER_CALL_S,
                f"{_iso_z(start)}/{_iso_z(end)}",
            )
        except MachineReadError as exc:
            # A 403 or any failure is the row's error, never zero hits.
            status = exc.status_code
            if status == 403:
                why = (
                    "Graph returned 403 on runHuntingQuery: the app may be missing "
                    "ThreatHunting.Read.All."
                )
            else:
                why = f"runHuntingQuery failed: {f'HTTP {status}' if status else exc.kind}."
            raise RuntimeError(why) from exc
        return kql_read(rows, size)

    async def attack(
        self,
        claim: Optional[Claim],
        ids: Sequence[str],
        fields: Sequence[str],
        start: datetime,
        end: datetime,
    ) -> Read:
        return await kql_attack(self._search, claim, ids, fields, start, end)

    async def benign(
        self, fields: Sequence[str], start: datetime, end: datetime
    ) -> Read:
        return await kql_benign(self._search, fields, start, end)


class Skipped(Exception):
    """The SIEM answered that it cannot read the rule (a table it lacks): the row is
    ``skipped`` with this reason, not an error."""


class AzureSentinelSource(Source):
    """DeviceNetworkEvents in the Sentinel workspace, through Log Analytics. The
    workspace keeps what its own retention keeps: no window clamp."""

    siem = "azure_sentinel"

    def spend(self, what: str) -> bool:
        from core.integrations._base import search_budget
        from core.integrations.azure_sentinel.descriptor import AZURE_SENTINEL

        return search_budget.spend(
            AZURE_SENTINEL.id, self.per_hour, f"proposal-replay:{self.siem}:{what}"
        )

    def refuse(
        self,
        logsource: Mapping[str, Any],
        fields: Sequence[str],
        modifiers: Sequence[str],
    ) -> Optional[str]:
        return kql_refusal(logsource, fields, modifiers, "Sentinel")

    async def _search(
        self, where: str, start: datetime, end: datetime, size: int
    ) -> Read:
        from core.integrations.azure_sentinel import logs

        try:
            rows, partial = await asyncio.to_thread(
                logs.query,
                self.service,
                kql_search(self.index, where, start, end, size),
                f"{_iso_z(start)}/{_iso_z(end)}",
                DEFENDER_CALL_S,
            )
        except logs.LogsError as exc:
            if exc.missing_table:
                raise Skipped(str(exc)) from exc
            # A 403 or any failure is the row's error, never zero hits.
            raise RuntimeError(f"{exc}.") from exc
        return kql_read(rows, size, partial)

    async def attack(
        self,
        claim: Optional[Claim],
        ids: Sequence[str],
        fields: Sequence[str],
        start: datetime,
        end: datetime,
    ) -> Read:
        return await kql_attack(self._search, claim, ids, fields, start, end)

    async def benign(
        self, fields: Sequence[str], start: datetime, end: datetime
    ) -> Read:
        return await kql_benign(self._search, fields, start, end)


def _defender_terms(claim: Claim) -> str:
    if claim.parts:
        # Each part's entities inside its own window.
        return " or ".join(
            f"(({_defender_terms(p)}) and Timestamp between"
            f" ({_kql_time(p.start)} .. {_kql_time(p.end)}))"
            for p in claim.parts
            if _defender_terms(p)
        )
    terms = []
    if claim.hosts:
        hosts = _kql_list(claim.hosts)
        terms.append(
            f"DeviceName in~ {hosts} or tostring(split(DeviceName, '.')[0]) in~ {hosts}"
        )
    if claim.users:
        terms.append(f"InitiatingProcessAccountName in~ {_kql_list(claim.users)}")
    if claim.ips:
        ips = _kql_list(claim.ips | {f"::ffff:{i}" for i in claim.ips})
        terms.append(f"LocalIP in {ips} or RemoteIP in {ips}")
    return " or ".join(terms)


def _defender_ready() -> bool:
    """microsoft-defender is enabled and has its credentials, as the sync reads it."""
    from core.config import load_integrations_config
    from core.integrations._base.config import missing, resolve
    from core.integrations.microsoft_defender.descriptor import MICROSOFT_DEFENDER

    integrations = load_integrations_config()
    if not integrations["configured"]:
        return False
    if MICROSOFT_DEFENDER.id not in integrations["enabled_integrations"]:
        return False
    config = resolve(MICROSOFT_DEFENDER)
    return not missing(config, *(f.name for f in MICROSOFT_DEFENDER.fields))


def _sentinel_ready() -> bool:
    """azure-sentinel is enabled and has its credentials and workspace, as _defender_ready."""
    from core.config import load_integrations_config
    from core.integrations._base.config import missing, resolve
    from core.integrations.azure_sentinel.descriptor import AZURE_SENTINEL

    integrations = load_integrations_config()
    if not integrations["configured"]:
        return False
    if AZURE_SENTINEL.id not in integrations["enabled_integrations"]:
        return False
    config = resolve(AZURE_SENTINEL)
    return not missing(config, *(f.name for f in AZURE_SENTINEL.fields))


def configured_sources(
    elastic_index: Optional[str] = None,
    splunk_index: Optional[str] = None,
    wazuh_index: Optional[str] = None,
    splunk_instance: Optional[str] = None,
) -> Tuple[List[Source], List[str]]:
    """The SIEMs Vigil reads, as sources; and why any is not read."""
    from core.detections.inventory import kibana, rollout, sees, splunk, wazuh_sees

    sources: List[Source] = []
    skipped: List[str] = []
    config = rollout._elastic_config()
    if config is None:
        skipped.append(
            "Elastic: elastic-siem is not enabled or has no elasticsearch_url"
        )
    else:
        per_hour = config.get("max_searches_per_hour")
        per_hour = sees.DEFAULT_PER_HOUR if per_hour is None else max(int(per_hour), 0)
        sources.append(
            ElasticSource(
                kibana.service_of(config),
                elastic_index or ELASTIC_INDICES,
                per_hour,
                rollout.INTEGRATION,
            )
        )
        why, _ = wazuh_sees.indexer()
        if why is None:
            sources.append(
                WazuhSource(
                    kibana.service_of(config),
                    WAZUH_ARCHIVES,
                    per_hour,
                    rollout.INTEGRATION,
                )
            )
    splunk_config = rollout._splunk_config(splunk_instance)
    if splunk_config is None:
        skipped.append(
            f"Splunk instance {splunk_instance!r}: not enabled or missing its login"
            if splunk_instance
            else "Splunk: not enabled or missing its login"
        )
    else:
        integration = splunk_instance or splunk.SOURCE
        sources.append(
            SplunkSource(
                splunk.service_of(splunk_config, integration),
                splunk_index or SPLUNK_INDEX,
                splunk.per_hour_of(splunk_config),
                integration,
            )
        )
    if not _defender_ready():
        skipped.append("Microsoft Defender: not enabled or missing its login")
    else:
        from core.integrations.microsoft_defender.ingestion import (
            MicrosoftDefenderIngestion,
        )

        sources.append(
            DefenderSource(
                MicrosoftDefenderIngestion(),
                DEFENDER_TABLES["network_connection"],
                sees.DEFAULT_PER_HOUR,
            )
        )
    # Never in Defender's place: a Sentinel copy is judged on this row alone.
    if not _sentinel_ready():
        skipped.append("Microsoft Sentinel: not enabled or missing its login")
    else:
        from core.integrations._base.config import resolve
        from core.integrations.azure_sentinel.descriptor import AZURE_SENTINEL

        sources.append(
            AzureSentinelSource(
                resolve(AZURE_SENTINEL),
                DEFENDER_TABLES["network_connection"],
                sees.DEFAULT_PER_HOUR,
            )
        )
    return sources, skipped


# --- the replay -------------------------------------------------------------------


def _plain_list(items: Sequence[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def siem_name(siem: str) -> str:
    """A SIEM's key as a person reads it: ``microsoft_defender`` is Microsoft Defender."""
    return SIEM_NAMES.get(siem) or siem.replace("_", " ").title()


SIEM_NAMES = {"azure_sentinel": "Microsoft Sentinel"}


async def _replay_one(
    source: Source,
    matcher: Any,
    fields: Sequence[str],
    attack_claims: Sequence[Claim],
    named: Sequence[str],
    claims: Sequence[Claim],
    start: datetime,
    end: datetime,
    excepted: Sequence[Mapping[str, Any]] = (),
    keep: Optional[List[Tuple[str, Dict[str, Any]]]] = None,
    logsource: Optional[Mapping[str, Any]] = None,
    modifiers: Sequence[str] = (),
) -> Dict[str, Any]:
    from core.detections import exceptions as excepts

    out: Dict[str, Any] = {"siem": source.siem, "index": source.index}
    why = source.refuse(logsource or {}, fields, modifiers)
    if why:
        # Refused before any search: nothing is spent.
        out["skipped"] = why
        return out
    held = source.window(start, end)
    if held != (start, end):
        start, end = held
        out["read_window"] = {"start": start.isoformat(), "end": end.isoformat()}
    if not source.spend("attack") or not source.spend("benign"):
        out["deferred"] = "its search budget for this hour is spent"
        return out
    try:
        attack_read = await source.attack(
            _union(attack_claims), named, fields, start, end
        )
        benign_read = await source.benign(fields, start, end)
    except Skipped as exc:  # the SIEM cannot read it: no further search
        out["skipped"] = str(exc)
        return out
    except Exception as exc:  # a SIEM's own error, named on the step
        logger.warning("proposal replay: %s read failed: %s", source.siem, exc)
        out["error"] = str(exc) or type(exc).__name__
        return out
    attack = [event_of(source.siem, d) for d in attack_read.docs]
    doc_of = {id(e): d for e, d in zip(attack, attack_read.docs)}
    benign_read_events = [event_of(source.siem, d) for d in benign_read.docs]
    everything = list({e.id: e for e in attack + benign_read_events}.values())
    absent = [f for f in fields if not any(f in e.view for e in everything)]
    own = list(attack_claims) if not named else []
    if own:
        # Entity terms are wide; keep only what one claim really holds.
        attack = [e for e in attack if any(c.holds(e) for c in own)]
    attack_ids = {e.id for e in attack}
    # The Case's own events inside its padded window are never normal ones, read as
    # attack or not.
    claimed = [c for c in claims if not c.ruled_out] + own
    benign: List[Event] = []
    left_out = excepted_out = 0
    for event in benign_read_events:
        if event.id in attack_ids:
            continue
        if any(c.holds(event) for c in claimed):
            left_out += 1
            continue
        if any(excepts.matches(m, event.view) for m in excepted):
            excepted_out += 1
            continue
        benign.append(event)
    holding = [e for e in benign if any(f in e.view for f in fields)]
    hits = [e for e in attack if matcher(e.view)]
    if keep is not None:
        # The raw hits, read order, for save_proof to keep; never in the evidence.
        keep.extend((source.siem, doc_of[id(e)]) for e in hits)
    false = [e for e in holding if matcher(e.view)]
    out.update(
        attack_rows=len(attack),
        attack_cut_short=attack_read.cut_short,
        hits=len(hits),
        hit_samples=[e.sample(fields) for e in hits[:SAMPLES]],
        benign_rows=len(benign),
        benign_holding_fields=len(holding),
        benign_cut_short=benign_read.cut_short,
        benign_total=benign_read.total,
        claimed_left_out=left_out,
        excepted_left_out=excepted_out,
        false_positives=len(false),
        false_positive_samples=[e.sample(fields) for e in false[:SAMPLES]],
        events_read=len(everything),
        fields_absent=absent,
        field_lookalikes=_lookalikes(absent, everything),
    )
    return out


def _lookalikes(absent: Sequence[str], events: Sequence[Event]) -> Dict[str, List[str]]:
    """For each field no event read holds, the read events' own fields spelled
    nearly like it: ``CmdLine`` finds ``process.command_line``."""
    tails: Dict[str, List[str]] = {}
    for event in events:
        for path in event.view:
            paths = tails.setdefault(_tail(path), [])
            if path not in paths:
                paths.append(path)
    out: Dict[str, List[str]] = {}
    for name in absent:
        close = difflib.get_close_matches(_tail(name), list(tails), n=2, cutoff=0.75)
        found = [p for t in close for p in tails[t]][:3]
        if found:
            out[name] = found
    return out


def _absent_everywhere(
    read: Sequence[Dict[str, Any]], fields: Sequence[str]
) -> List[str]:
    """The rule's fields that no event read from any SIEM holds."""
    return [f for f in fields if all(f in s["fields_absent"] for s in read)]


def _absent_text(read: Sequence[Dict[str, Any]], absent: Sequence[str]) -> str:
    events = sum(s["events_read"] for s in read)
    siems = _plain_list([siem_name(s["siem"]) for s in read])
    newest = any(s["attack_cut_short"] or s["benign_cut_short"] for s in read)
    names = _plain_list(list(absent))
    verb = "is" if len(absent) == 1 else "are"
    where = "not in the one event" if events == 1 else f"in none of the {events} events"
    text = (
        f"{names} {verb} {where} read from {siems}"
        f"{' (the newest in the window)' if newest else ''}."
    )
    looks = [
        f"{siem_name(s['siem'])} has {_plain_list(s['field_lookalikes'][f])} for {f}"
        for s in read
        for f in absent
        if s["field_lookalikes"].get(f)
    ]
    if looks:
        return f"{text} The rule may spell a field differently from your data: {_plain_list(looks)}."
    return f"{text} The rule may spell a field differently from your data, or the data may not log it."


def _unproven_because(
    per_siem: Sequence[Dict[str, Any]],
    skipped: Sequence[str],
    fields: Sequence[str] = (),
) -> Optional[str]:
    read = [s for s in per_siem if "hits" in s]
    reasons: List[str] = []
    for s in per_siem:
        if s.get("skipped"):
            reasons.append(f"{siem_name(s['siem'])} was not read: {s['skipped']}.")
        if s.get("deferred"):
            reasons.append(f"{siem_name(s['siem'])} was not read: {s['deferred']}.")
        if s.get("error"):
            reasons.append(f"{siem_name(s['siem'])} could not be read: {s['error']}")
    if not read:
        reasons.append(
            "No SIEM was read." + (f" {' '.join(skipped)}." if skipped else "")
        )
        return " ".join(reasons)
    false = sum(s["false_positives"] for s in read)
    if false:
        where = [
            f"{s['false_positives']} in {siem_name(s['siem'])}"
            for s in read
            if s["false_positives"]
        ]
        reasons.append(
            f"It matched {false} event{'s' if false != 1 else ''} no Case claims "
            f"({_plain_list(where)}). They may be normal activity, or an attack nobody "
            "linked to a Case: see the samples."
        )
    if not sum(s["hits"] for s in read):
        attack_rows = sum(s["attack_rows"] for s in read)
        if not attack_rows:
            reasons.append(
                "No attack event was read: name the events, or link the proposal to "
                "a Case whose hosts, users or addresses the SIEM holds."
            )
        else:
            # A cut-short attack read can only miss hits, so it matters here alone.
            cut_attack = [siem_name(s["siem"]) for s in read if s["attack_cut_short"]]
            reasons.append(
                "It matched none of the attack events"
                + (
                    f" read (only the newest of the Case's events were read in "
                    f"{_plain_list(cut_attack)})."
                    if cut_attack
                    else "."
                )
            )
    absent = _absent_everywhere(read, fields)
    if not sum(s["benign_holding_fields"] for s in read) and len(absent) < len(fields):
        reasons.append(
            "No normal event in the window holds a field the rule reads, so nothing "
            "shows it stays quiet."
        )
    # A cut-short normal read may have missed a false positive: never proven.
    cut = [siem_name(s["siem"]) for s in read if s["benign_cut_short"]]
    if cut:
        reasons.append(
            f"The read of normal events was cut short in {_plain_list(cut)}: only "
            "the newest were checked."
        )
    if reasons and absent:
        reasons.append(_absent_text(read, absent))
    return " ".join(reasons) or None


async def replay(
    sigma: str,
    *,
    sources: Sequence[Source],
    attack_claims: Sequence[Claim] = (),
    named: Optional[Mapping[str, Sequence[str]]] = None,
    claims: Sequence[Claim] = (),
    start: datetime,
    end: datetime,
    skipped: Sequence[str] = (),
    excepted: Sequence[Mapping[str, Any]] = (),
    keep: Optional[List[Tuple[str, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """The replay's evidence, as the step record stores it. A normal event one of
    ``excepted`` (a Sigma exception's match) matches is left out, as the runner
    drops it. ``keep``, when given, collects each attack hit as (siem, raw doc)."""
    evidence: Dict[str, Any] = {
        "step": "replay",
        "tool": "core.detections.engineering.siem_replay.replay",
        "window": {"start": start.isoformat(), "end": end.isoformat()},
        "attack_basis": (
            "named by a person"
            if named
            else (
                "linked to " + ", ".join(dict.fromkeys(c.ref for c in attack_claims))
                if attack_claims
                else "none"
            )
        ),
        "skipped": list(skipped),
    }
    fields = rule_fields(sigma)
    evidence["rule_fields"] = fields
    logsource = rule_logsource(sigma)
    modifiers = rule_modifiers(sigma)
    try:
        matcher = _compile_rule(sigma)
    except _Unevaluable as exc:
        evidence.update(
            evaluated=False,
            proven=False,
            unproven_because=f"The rule cannot be replayed: {exc}.",
        )
        return evidence
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        evidence.update(
            evaluated=False,
            proven=False,
            unproven_because=f"The rule cannot be read: {exc}.",
        )
        return evidence
    per_siem = [
        await _replay_one(
            source,
            matcher,
            fields,
            attack_claims,
            list((named or {}).get(source.siem, ())),
            claims,
            start,
            end,
            excepted,
            keep,
            logsource,
            modifiers,
        )
        for source in sources
    ]
    read = [s for s in per_siem if "hits" in s]
    # Each SIEM is judged on its own rows: a copy converts only on its own target's
    # proof. The pooled verdict below is for display.
    for row in per_siem:
        row_because = _unproven_because([row], (), fields)
        row.update(proven=row_because is None, unproven_because=row_because)
    # A SIEM that refused the rule (skipped) leaves the pooled verdict to the others.
    because = _unproven_because(
        [s for s in per_siem if not s.get("skipped")] or per_siem, skipped, fields
    )
    evidence.update(
        fields_absent=_absent_everywhere(read, fields) if read else [],
        # Evaluated only when a SIEM was read: a replay that read nothing judged nothing.
        evaluated=bool(read),
        siems=per_siem,
        hits=sum(s["hits"] for s in read),
        attack_rows=sum(s["attack_rows"] for s in read),
        false_positives=sum(s["false_positives"] for s in read),
        benign_rows=sum(s["benign_rows"] for s in read),
        benign_holding_fields=sum(s["benign_holding_fields"] for s in read),
        proven=because is None,
        unproven_because=because,
    )
    return evidence


async def run(
    sigma: str,
    *,
    case_id: Optional[str] = None,
    runs: Sequence[str] = (),
    named: Optional[Mapping[str, Sequence[str]]] = None,
    days: int = WINDOW_DAYS,
    elastic_index: Optional[str] = None,
    splunk_index: Optional[str] = None,
    wazuh_index: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Replay ``sigma`` on the SIEMs Vigil reads, over the last ``days``. The attack
    is the events ``named``, else the Case's, else the proven ``runs``' (a gap's
    ``hunt:<id>`` / ``case:<id>`` keys)."""
    end = now or datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    claims = await asyncio.to_thread(ledger_claims, days)
    attack_claims: List[Claim] = []
    if case_id and not named:
        claim = await asyncio.to_thread(case_claim, case_id, claims)
        attack_claims = [claim] if claim else []
    elif runs and not named:
        attack_claims = run_claims(runs, claims)
    sources, skipped = configured_sources(elastic_index, splunk_index, wazuh_index)
    try:
        return await replay(
            sigma,
            sources=sources,
            attack_claims=attack_claims,
            named=named,
            claims=claims,
            start=start,
            end=end,
            skipped=skipped,
        )
    finally:
        for source in sources:
            try:
                await source.close()
            except Exception as exc:  # closing must not hide the replay
                logger.warning("proposal replay: closing %s: %s", source.siem, exc)
