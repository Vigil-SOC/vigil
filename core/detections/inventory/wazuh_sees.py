"""Sees for Wazuh rules: whether each active rule's decoder is getting events.

A rule's data source is its decoder: ``details.decoded_as``, or, when it has
none, every decoder its ``if_sid`` / ``if_matched_sid`` parents reach in the
inventory's own ``wazuh`` rows (a rule fires on any parent). Groups are not
evidence. The events are read from the Wazuh indexer behind the elastic-siem
integration, which needs only ``elasticsearch_url`` (no Kibana).

At most two searches, each a size-0 terms aggregation over the last 7 days and
each spent against elastic-siem's ``max_searches_per_hour``: the archive
(``wazuh-archives-*``: which decoders got events) and the alerts
(``wazuh-alerts-*``: which decoders and rule ids alerted). Each answer is held
in memory for 24 h; rules synced in between are judged from it. Each search is
spent under the key ``wazuh:<pattern>``, so a part another process searched
within 24 h is not searched again here: its rules keep the Sees that process
wrote. Parts due are searched oldest first. Listing the indices is metadata and
spends nothing.

- ``pass``: a decoder of the rule is in either answer, or the rule or an
  ancestor alerted;
- ``fail``: only when the archive is on (it has events in the window) and none
  of the rule's decoders got one;
- ``unknown`` otherwise: without the archive Wazuh keeps alerts only, so no
  alert proves nothing. A failed search makes its part unknown, never pass.
  When some indices' shards fail (e.g. one dynamically mapped, where
  ``decoder.name`` is ``text``), the rest's buckets still pass a rule; a fail
  becomes unknown, and every unknown names the failed indices and why.

On Wazuh 5 a rule runs over every event in its integration's detector streams,
not only the events its integration decoded: ``linux`` rules match ``system-auth``
events, and ``windows-sysmon`` decodes none. Two searches, budgeted, held and
keyed as above: the findings (``wazuh-findings-v5-*``: which rule ids fired) and
the events (``wazuh-events-v5*``: which integrations' decoders read events, by
``wazuh.INTEGRATION_FIELD``). A rule that did not fire is then asked for the
fields every event it matches holds: those its ``detection`` reads
(``siem_replay.rule_fields``) in the selections its condition ``and``s, but not
one under ``not`` or ``or``, nor one matched against null. One more size-0
search of the events, spent under ``wazuh:fields:<pattern>`` and held 24 h,
counts the events holding each field.

- ``pass``: the rule fired, or events hold every field it reads, or (with no
  field to ask) events name its ``logsource.product``;
- ``fail``: a field it reads is in no event (``missing_fields``);
- ``unknown`` otherwise, and while the events stream is absent or empty: no
  event naming its integration is not a fail.

While a part the verdict depends on has no answer here (budget spent, or
another process holds it), the rule is left as it is. Nothing is written to the
indexer or the manager.

A rule passed on its decoder's archived events is then asked for the decoded
fields it and its ``if_sid`` ancestors read (it fires only after they match):
their ``<field>`` conditions and the static elements Wazuh decodes, ``srcip``,
``user`` and the rest, as ``wazuh_shadow`` maps them; a negated one is not asked.
One more size-0 search of the archive, spent under
``wazuh:fields:<pattern>`` and held 24 h as the others, counts the events decoded
as each of its decoders that hold each field. A field none of them holds fails
the rule with ``missing_fields``, which the Rules page shows as Missing field. A
rule that alerted itself in the window, or that reads no decoded field, keeps
its pass.

Each result records ``reads``, every field the rule reads (on 4.x its and its
``if_sid`` ancestors' decoded fields, negated ones too; on 5.x every field its
``detection`` names, under ``not`` / ``or`` and null matches too), and, once its
field search answers, ``held``: the fields asked that events hold. With no field
answer this sweep, the stored ``held`` stands. When a field the stored result
held is now in no event, the names the indexer maps in the same pattern (read
from ``_field_caps``: metadata, no search) that ``sees.renamed_to`` pairs with it
are counted in one more size-0 search, spent under ``wazuh:fieldnames:<pattern>``
and held 24 h, over the old field's decoders (4.x) or the events (5.x). A name
only mapped is no candidate. The result gains ``renamed: {old: {"to": [names
events hold], "last_held": the stored checked_at}}``, kept while the old field
stays missing and dropped once it is back. With the mapping unread, that search
waiting on the budget, failed, or its shards failed, the rule keeps its fail with
no ``renamed``, and the field stays in ``held`` so a later sweep still asks. A
sweep with no field answer keeps the stored ``held`` and ``renamed``.
"""

from __future__ import annotations

import asyncio
import fnmatch
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

import yaml
from sqlalchemy import and_, select

from core.detections.inventory import kibana, sees, wazuh
from core.integrations._base import search_budget
from core.storage.connection import get_db_manager
from core.storage.models import DetectionRule, DetectionRuleVersion

logger = logging.getLogger(__name__)

DAYS = sees.DAYS
HOLD_SECONDS = 24 * 3600.0
ARCHIVES = "wazuh-archives-*"
ALERTS = "wazuh-alerts-*"
DECODER, RULE = "decoder.name", "rule.id"
# Headroom over every decoder and rule id a manager loads.
TERMS_SIZE = 20000

# Wazuh 5: the findings' rule id and the events' integration.
RULE5, INTEGRATION5 = "wazuh.rule.id", wazuh.INTEGRATION_FIELD
FIELDS = {wazuh.EVENTS: [INTEGRATION5], wazuh.FINDINGS: [RULE5]}

RuleKey = sees.RuleKey

# (indexer url, index pattern) -> (monotonic time searched, answer): the fast path
# before asking siem_searches when the part was last searched.
held: Dict[Tuple[str, str], Tuple[float, Dict[str, Any]]] = {}
# (indexer url, index pattern) whose search failed in this process: searched again
# next sync, though its keyed row (spent before the search) is recent.
failed: Set[Tuple[str, str]] = set()
# (indexer url, fields key, decoder or integration, rule field) -> (monotonic time
# searched, whether an event of it held the field).
held_fields: Dict[Tuple[str, str, str, str], Tuple[float, bool]] = {}
FIELDS_KEY = f"wazuh:fields:{ARCHIVES}"
FIELDS_KEY5 = f"wazuh:fields:{wazuh.EVENTS}"
NAMES_KEY = f"wazuh:fieldnames:{ARCHIVES}"
NAMES_KEY5 = f"wazuh:fieldnames:{wazuh.EVENTS}"
# Field pairs one search counts; the rest wait for the next sync.
MAX_PAIRS = 2000

# Static elements that read a decoded field, at their archive path (wazuh_shadow's
# table); ``user`` is data.dstuser when the event has one, else data.srcuser.
STATIC_FIELDS: Dict[str, Tuple[str, ...]] = {
    **{
        name: (f"data.{name}",)
        for name in ("id", "status", "url", "protocol", "srcport", "dstport")
    },
    "srcip": ("data.srcip",),
    "dstip": ("data.dstip",),
    "action": ("data.action",),
    "user": ("data.dstuser", "data.srcuser"),
}
# Elements the manager lists with a pattern that are not a decoded field.
NOT_FIELDS = frozenset(
    {
        "match",
        "regex",
        "pcre2",
        "hostname",
        "program_name",
        "location",
        "extra_data",
        "system_name",
        "data",
        "srcgeoip",
        "dstgeoip",
        "list",
        "time",
        "weekday",
        "decoded_as",
    }
)


def rule_fields(details: Mapping[str, Any], negated: bool = False) -> List[str]:
    """The decoded fields a rule's own conditions read, as the manager lists them:
    a ``<field name="x">`` is the key ``x`` with a pattern. A negated one only
    with ``negated``."""
    out: List[str] = []
    for key, value in details.items():
        if not isinstance(value, Mapping) or "pattern" not in value:
            continue
        if not negated and str(value.get("negate") or "").strip().lower() == "yes":
            continue
        if key in NOT_FIELDS or key in out:
            continue
        out.append(key)
    return out


def lineage_fields(
    rid: str,
    anc: Set[str],
    details: Mapping[str, Mapping[str, Any]],
    negated: bool = False,
) -> List[str]:
    """The rule's own fields, then its ancestors': it fires only after they match."""
    out: List[str] = []
    for one in [rid, *sorted(anc - {rid}, key=lambda r: (len(r), r))]:
        for name in rule_fields(details.get(one) or {}, negated):
            if name not in out:
                out.append(name)
    return out


def _paths(name: str) -> Tuple[str, ...]:
    return STATIC_FIELDS.get(name) or (f"data.{name}",)


def _pair_query(
    decoder: str, name: str, paths: Optional[Tuple[str, ...]] = None
) -> Dict[str, Any]:
    exists = [{"exists": {"field": p}} for p in paths or _paths(name)]
    return {
        "bool": {
            "filter": [
                {"term": {DECODER: decoder}},
                {"bool": {"should": exists, "minimum_should_match": 1}},
            ]
        }
    }


@dataclass
class WazuhSeesReport:
    source: str = "wazuh:sees"
    rules: int = 0
    searched: int = 0
    deferred: int = 0
    left: int = 0
    written: int = 0
    error: Optional[str] = None


def _ids(value: Any) -> List[str]:
    """``if_sid`` as the manager lists it: a comma / space string, a list, or a number."""
    items = value if isinstance(value, list) else [value]
    return [
        p
        for item in items
        if item is not None
        for p in str(item).replace(",", " ").split()
    ]


def _lineage(rows: Dict[str, Mapping[str, Any]]):
    """Functions giving each rule id's decoders and its ancestors (itself included)."""
    decoders: Dict[str, Set[str]] = {}
    ancestors: Dict[str, Set[str]] = {}

    def walk(rid: str, stack: Tuple[str, ...]) -> None:
        if rid in decoders:
            return
        details = rows.get(rid) or {}
        own = details.get("decoded_as")
        decs: Set[str] = set()
        anc: Set[str] = {rid}
        parents = _ids(details.get("if_sid")) + _ids(details.get("if_matched_sid"))
        for parent in parents:
            if parent in stack or parent not in rows:
                continue  # a cycle, or a parent the inventory does not hold
            walk(parent, stack + (rid,))
            anc |= ancestors[parent]
            if not own:
                decs |= decoders[parent]
        if isinstance(own, str) and own:
            decs = {own}
        decoders[rid], ancestors[rid] = decs, anc

    def of(rid: str) -> Tuple[Set[str], Set[str]]:
        walk(rid, ())
        return decoders[rid], ancestors[rid]

    return of


def _rules(
    prior: Dict[RuleKey, Mapping[str, Any]],
) -> Tuple[List[Tuple[RuleKey, str]], Dict[str, Mapping[str, Any]]]:
    """The active rules' (key, native id), and every non-removed rule's content;
    each active rule's stored Sees result goes in ``prior``."""
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.latest_version,
                DetectionRule.native_key,
                DetectionRule.status,
                DetectionRuleVersion.content,
                DetectionRuleVersion.checks,
            )
            .join(
                DetectionRuleVersion,
                and_(
                    DetectionRuleVersion.rule_id == DetectionRule.id,
                    DetectionRuleVersion.version == DetectionRule.latest_version,
                ),
            )
            .where(
                DetectionRule.source == wazuh.SOURCE, DetectionRule.status != "removed"
            )
            .order_by(DetectionRule.id)
        ).all()
    active = [
        ((rid, ver), key) for rid, ver, key, status, *_ in rows if status == "active"
    ]
    prior.update(
        {(r[0], r[1]): (r[5] or {}).get("sees") or {} for r in rows if r[3] == "active"}
    )
    return active, {
        key: content if isinstance(content, dict) else {}
        for _, _, key, _, content, _ in rows
    }


def _unknown(reason: str, data_source: Optional[str] = None) -> Dict[str, Any]:
    return {"result": "unknown", "reason": reason, "data_source": data_source}


def _source(decs: Set[str]) -> Optional[str]:
    return f"wazuh decoder {', '.join(sorted(decs))}" if decs else None


def indexer() -> Tuple[Optional[str], Mapping[str, Any]]:
    """(why the Wazuh indexer is not read, or None; elastic-siem's resolved config).

    The gate Wazuh Sees and Wazuh Quiet share, with :func:`indices`.
    """
    from core.config import load_integrations_config
    from core.integrations._base.config import missing, resolve
    from core.integrations.elastic.descriptor import ELASTIC

    if ELASTIC.id not in load_integrations_config()["enabled_integrations"]:
        return "elastic-siem is not enabled, so the Wazuh indexer is not read", {}
    config = resolve(ELASTIC)
    absent = missing(config, "elasticsearch_url")
    if absent:
        return f"elastic-siem has no {absent[0]}, so the Wazuh indexer is not read", {}
    return None, config


async def indices(
    service: Any, patterns: Tuple[str, ...]
) -> Tuple[Optional[str], Dict[str, bool]]:
    """(why the indexer could not be listed, or None; whether each pattern has an
    index). Field caps are metadata: they spend no search and need only ``read``."""
    try:
        names = await service.indices_matching(",".join(patterns))
    except Exception as exc:  # noqa: BLE001 -- every rule reads unknown
        # First line only: httpx appends "For more information check: <url>".
        first = (str(exc).splitlines() or [""])[0]
        return f"the indexer could not be read: {type(exc).__name__}: {first}", {}
    # A data stream's backing index (Wazuh 5's) is named ".ds-<stream>-<n>".
    names = [n[4:] if n.startswith(".ds-") else n for n in names]
    return None, {p: any(n.startswith(p.rstrip("*")) for n in names) for p in patterns}


async def _answers(
    service: Any,
    url: str,
    per_hour: int,
    report: WazuhSeesReport,
    fields: Mapping[str, List[str]],
) -> Tuple[Optional[str], Dict[str, Any]]:
    """(why no rule can be judged, or None; pattern -> answer, an error string, or
    absent), from a terms search of each pattern by its ``fields``."""
    why, exists = await indices(service, tuple(fields))
    if why:
        return why, {}
    if not any(exists.values()):
        return f"neither {' nor '.join(sorted(fields))} exists on the indexer", {}
    out: Dict[str, Any] = {}
    now = time.monotonic()
    due: List[str] = []
    for pattern in fields:
        if not exists[pattern]:
            out[pattern] = {
                "total": 0,
                "missing": True,
                **{f: {"values": set(), "other": 0} for f in fields[pattern]},
            }
            continue
        hold = held.get((url, pattern))
        if hold and now - hold[0] < HOLD_SECONDS:
            out[pattern] = hold[1]
        else:
            due.append(pattern)

    key = {p: f"wazuh:{p}" for p in due}
    last = search_budget.last_spent(sees.INTEGRATION, key.values())
    never = datetime.min.replace(tzinfo=timezone.utc)
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=HOLD_SECONDS)
    # Searched within 24 h by a process whose answer this one doesn't hold: absent,
    # so its rules are left as that process wrote them.
    due = [p for p in due if last.get(key[p], never) <= cutoff or (url, p) in failed]
    for n, pattern in enumerate(sorted(due, key=lambda p: last.get(key[p], never))):
        if not search_budget.spend(sees.INTEGRATION, per_hour, key[pattern]):
            report.deferred = len(due) - n  # their rules wait for a later sync
            break
        report.searched += 1
        try:
            answer = await service.terms_since(
                pattern, fields[pattern], DAYS, TERMS_SIZE
            )
        except Exception as exc:  # noqa: BLE001 -- that part reads unknown
            out[pattern] = f"search of {pattern} failed: {type(exc).__name__}: {exc}"
            failed.add((url, pattern))
            continue
        held[(url, pattern)] = (time.monotonic(), answer)
        failed.discard((url, pattern))
        out[pattern] = answer
    return None, out


Pair = Tuple[str, str]


def _archived(decs: Set[str], archive: Any) -> Set[str]:
    return decs & archive[DECODER]["values"] if isinstance(archive, dict) else set()


async def _field_answers(
    service: Any,
    url: str,
    per_hour: int,
    pairs: Set[Pair],
    report: WazuhSeesReport,
    pattern: str,
    fields_key: str,
    query: Callable[[str, str], Dict[str, Any]],
) -> Dict[Pair, bool]:
    """Whether events of each (decoder or integration, field) pair hold the field:
    the answers held here, then one search of ``pattern`` for the rest. A pair
    with no answer is absent."""
    now = time.monotonic()
    out: Dict[Pair, bool] = {}
    due: List[Pair] = []
    for pair in sorted(pairs):
        hold = held_fields.get((url, fields_key, *pair))
        if hold and now - hold[0] < HOLD_SECONDS:
            out[pair] = hold[1]
        else:
            due.append(pair)
    if not due:
        return out
    last = search_budget.last_spent(sees.INTEGRATION, [fields_key]).get(fields_key)
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=HOLD_SECONDS)
    ours = any(k[:2] == (url, fields_key) for k in held_fields)
    ours = ours or (url, fields_key) in failed
    # Searched within 24 h by a process whose answers this one doesn't hold: its
    # rules are left as that process wrote them.
    if last is not None and last > cutoff and not ours:
        return out
    if not search_budget.spend(sees.INTEGRATION, per_hour, fields_key):
        report.deferred += 1
        return out
    report.searched += 1
    asked = due[:MAX_PAIRS]
    try:
        answer = await service.counts_since(
            pattern,
            {str(i): query(dec, name) for i, (dec, name) in enumerate(asked)},
            DAYS,
        )
    except Exception as exc:  # noqa: BLE001 -- those rules are left as they are
        logger.warning("detection rules: Wazuh field search failed: %s", exc)
        failed.add((url, fields_key))
        return out
    failed.discard((url, fields_key))
    searched = time.monotonic()
    for i, pair in enumerate(asked):
        held = answer["counts"].get(str(i), 0) > 0
        # With shards failed, an absence there proves nothing.
        if held or not answer["failed"]:
            held_fields[(url, fields_key, *pair)] = (searched, held)
            out[pair] = held
    return out


def _asked(
    verdict: Mapping[str, Any],
    rid: str,
    decs: Set[str],
    fields: List[str],
    archive: Any,
    alerts: Any,
) -> Set[str]:
    """The archived decoders a decoder pass's fields are asked of; none when it
    reads no field, alerted (its fields arrive) or passed on alerts alone."""
    if not fields or verdict["result"] != "pass":
        return set()
    if isinstance(alerts, dict) and rid in alerts[RULE]["values"]:
        return set()
    return _archived(decs, archive)


def _held(
    streams: Set[str], fields: List[str], answers: Mapping[Pair, bool]
) -> Optional[Dict[str, bool]]:
    """Per field, whether events of any of ``streams`` hold it; None when the
    fields aren't asked or a pair has no answer."""
    pairs = [(s, name) for s in streams for name in fields]
    if not pairs or any(p not in answers for p in pairs):
        return None
    return {n: any(answers[(s, n)] for s in streams) for n in fields}


def _with_fields(
    verdict: Dict[str, Any],
    rid: str,
    decs: Set[str],
    fields: List[str],
    archive: Any,
    alerts: Any,
    answers: Mapping[Pair, bool],
) -> Optional[Dict[str, Any]]:
    """A decoder pass, failed when no archived event of its decoders holds a field
    the rule reads; None while a pair it needs has no answer."""
    archived = _asked(verdict, rid, decs, fields, archive, alerts)
    if not archived:
        return verdict
    held = _held(archived, fields, answers)
    if held is None:
        return None
    missing = [n for n in fields if not held[n]]
    if not missing:
        return verdict
    return {
        "result": "fail",
        "reason": (
            f"fail: {', '.join(missing)} in no event decoded as "
            f"{' or '.join(sorted(archived))} in {DAYS}d"
        ),
        "data_source": verdict["data_source"],
        "missing_fields": missing,
    }


# --- Field renames (both paths) ----------------------------------------------------

# (old field, the decoders or stream its new name is counted in)
Gone = Tuple[str, Tuple[str, ...]]


def _gone(answer: Optional[Mapping[str, bool]], old: Mapping[str, Any]) -> List[str]:
    """Fields the stored result saw in events that none holds now, not yet paired."""
    if answer is None:
        return []
    paired = old.get("renamed") or {}
    return [
        f for f in old.get("held") or [] if answer.get(f) is False and f not in paired
    ]


async def _renames(
    service: Any,
    url: str,
    per_hour: int,
    report: WazuhSeesReport,
    gone: Set[Gone],
    pattern: str,
    prefix: str,
    names_key: str,
    query: Callable[[str, str], Dict[str, Any]],
) -> Dict[Gone, List[str]]:
    """Per gone field, the names ``pattern`` maps that ``sees.renamed_to`` pairs with
    it and its events hold; absent while that can't be told."""
    try:
        mapped = await service.field_types(pattern, [f"{prefix}*"])
    except Exception as exc:  # noqa: BLE001 -- no renamed this sweep
        logger.warning("detection rules: Wazuh field names unread: %s", exc)
        return {}
    names = [
        n[len(prefix) :]
        for n, types in mapped.items()
        if n.startswith(prefix)
        and not n.startswith("_")
        and not set(types) <= {"object", "nested"}
    ]
    cands = {g: sees.renamed_to(g[0], names) for g in gone}
    # Mapped is not held: each candidate is counted in the old field's events.
    pairs = {(s, c) for g in gone for s in g[1] for c in cands[g]}
    found = (
        await _field_answers(
            service, url, per_hour, pairs, report, pattern, names_key, query
        )
        if pairs
        else {}
    )
    out: Dict[Gone, List[str]] = {}
    for g in gone:
        held = _held(set(g[1]), cands[g], found)
        if not cands[g]:
            out[g] = []
        elif held is not None:
            out[g] = [c for c in cands[g] if held[c]]
    return out


def _lookup(
    config: Mapping[str, Any], report: WazuhSeesReport, gone: Set[Gone], *args: Any
) -> Dict[Gone, List[str]]:
    """:func:`_renames` on a service of its own."""
    service = kibana.service_of(config)

    async def run() -> Dict[Gone, List[str]]:
        try:
            return await _renames(
                service,
                config["elasticsearch_url"],
                _per_hour(config),
                report,
                gone,
                *args,
            )
        finally:
            await service.close()

    return asyncio.run(run())


def _fielded(
    after: Dict[str, Any],
    reads: List[str],
    asked: List[str],
    answer: Optional[Mapping[str, bool]],
    old: Mapping[str, Any],
    found: Mapping[str, List[str]],
) -> Dict[str, Any]:
    """``after`` with ``reads``, ``held`` and ``renamed``, as splunk_sees records them."""
    if reads:
        after["reads"] = reads
    if answer is None:
        # No field answer this sweep: the last recorded held and pairs stand, so
        # a pair isn't lost to an unreadable sweep (none is raised without one).
        if old.get("held") and reads:
            after["held"] = old["held"]
        if old.get("renamed") and reads:
            after["renamed"] = old["renamed"]
        return after
    # A pair stays while its old field is asked and events don't hold it.
    renamed = {
        f: pair
        for f, pair in (old.get("renamed") or {}).items()
        if f in asked and answer.get(f) is False
    }
    waiting = []
    for f in _gone(answer, old):
        if f in found:
            renamed[f] = {"to": found[f], "last_held": old.get("checked_at")}
        else:  # no lookup yet: kept in held, so a later sweep asks
            waiting.append(f)
    after["held"] = [f for f in asked if answer.get(f) or f in waiting]
    if renamed:
        after["renamed"] = renamed
    return after


def _per_hour(config: Mapping[str, Any]) -> int:
    per_hour = config.get("max_searches_per_hour")
    return sees.DEFAULT_PER_HOUR if per_hour is None else max(int(per_hour), 0)


def _mapped_query(decoder: str, name: str) -> Dict[str, Any]:
    """A candidate is counted at its mapped path, not a static element's."""
    return _pair_query(decoder, name, (f"data.{name}",))


def _verdict(
    decs: Set[str], anc: Set[str], archive: Any, alerts: Any
) -> Optional[Dict[str, Any]]:
    """The rule's Sees, or None when a part it depends on has no answer yet."""
    source = _source(decs)
    names = ", ".join(sorted(decs)) or "no decoder"
    # Any event decoded as one of the rule's decoders, alerted on or archived.
    seen = set().union(
        *(p[DECODER]["values"] for p in (archive, alerts) if isinstance(p, dict))
    )
    if decs & seen:
        return {
            "result": "pass",
            "reason": f"events decoded as {', '.join(sorted(decs & seen))} in {DAYS}d",
            "data_source": source,
        }
    if isinstance(alerts, dict):
        hit = sorted(anc & alerts[RULE]["values"], key=lambda r: (len(r), r))
        if hit:
            return {
                "result": "pass",
                "reason": f"rule {hit[0]} alerted in {DAYS}d",
                "data_source": source,
            }
    # Alerts can still pass any rule; the archive can still pass or fail one with a decoder.
    if alerts is None or (decs and archive is None):
        return None
    parts = (archive if decs else None, alerts)
    errors = [p for p in parts if isinstance(p, str)]
    if errors:
        return _unknown("; ".join(errors), source)
    # Indices whose shards failed: absence in the rest proves nothing, so no fail.
    partial = [f for p in parts if isinstance(p, dict) for f in p.get("failed") or []]

    def unknown(reason: str, data_source: Optional[str]) -> Dict[str, Any]:
        if partial:
            reason += f"; partial answer, shards failed on {'; '.join(partial)}"
        return {"result": "unknown", "reason": reason, "data_source": data_source}

    if not decs:
        return unknown(
            "no decoder: no decoded_as on the rule or its if_sid parents, "
            f"and no alert from it or its parents in {DAYS}d",
            None,
        )
    if not archive["total"]:
        return unknown(
            "alerts only: "
            + (
                f"no {ARCHIVES} index"
                if archive.get("missing")
                else f"{ARCHIVES} has no events in {DAYS}d"
            )
            + ", so no alert "
            f"decoded as {names} does not prove no events arrived",
            source,
        )
    if archive[DECODER]["other"]:
        return unknown(
            f"the archive's decoder list was cut off at {TERMS_SIZE} "
            f"and does not name {names}",
            source,
        )
    if partial:
        return unknown(
            f"no events decoded as {' or '.join(sorted(decs))} in {DAYS}d "
            "in the indices that answered",
            source,
        )
    return {
        "result": "fail",
        "reason": f"fail: no events decoded as {' or '.join(sorted(decs))} in {DAYS}d",
        "data_source": source,
    }


# --- Wazuh 5 ---------------------------------------------------------------------


def _product(content: Any) -> Optional[str]:
    logsource = content.get("logsource") if isinstance(content, Mapping) else None
    product = logsource.get("product") if isinstance(logsource, Mapping) else None
    return product if isinstance(product, str) and product else None


def _required(detection: Mapping[str, Any], cond: Any = None) -> Set[str]:
    """The selections every match needs: the condition's top-level ``and`` terms
    that name one selection (``all of`` a pattern, a parenthesised group). One
    under ``not`` or ``or`` is not needed, and neither is a field it reads."""
    names = [n for n in detection if n not in ("condition", "timeframe")]
    cond = detection.get("condition") if cond is None else cond
    if not isinstance(cond, str):
        return set()
    terms: List[List[str]] = [[]]
    depth = 0
    for tok in re.findall(r"\(|\)|[^\s()]+", cond):
        depth += (tok == "(") - (tok == ")")
        if depth == 0 and tok.lower() == "or":
            return set()  # a top-level or: no selection is needed by every match
        if depth == 0 and tok.lower() == "and":
            terms.append([])
        else:
            terms[-1].append(tok)
    out: Set[str] = set()
    for term in terms:
        low = [t.lower() for t in term]
        if len(term) == 1 and term[0] in names:
            out.add(term[0])
        elif len(term) == 3 and low[:2] == ["all", "of"]:
            if low[2] == "them":  # Sigma leaves _-prefixed names out of them
                out.update(n for n in names if not n.startswith("_"))
            else:
                out.update(n for n in names if fnmatch.fnmatchcase(n, term[2]))
        elif len(term) > 2 and term[0] == "(" and term[-1] == ")":
            out |= _required(detection, " ".join(term[1:-1]))
    return out


def _absent(key: Any, value: Any) -> bool:
    """Whether the selection item matches an absent field: null, or ``|exists: false``."""
    if value is None or (isinstance(value, list) and None in value):
        return True
    return "exists" in str(key).split("|")[1:] and str(value).lower() in (
        "false",
        "no",
        "0",
    )


def _not_null(selection: Mapping[str, Any]) -> Dict[str, Any]:
    """The selection without a field its absence matches."""
    return {k: v for k, v in selection.items() if not _absent(k, v)}


def detection_fields(detection: Any) -> List[str]:
    """The fields every event a 5.x rule matches holds, modifiers dropped."""
    from core.detections.engineering.siem_replay import rule_fields as sigma_fields

    if not isinstance(detection, Mapping):
        return []
    out: List[str] = []
    for name in sorted(_required(detection)):
        selection = detection[name]
        # A list of maps matches any one of them: only a field all of them read.
        maps = selection if isinstance(selection, list) else [selection]
        if not maps or not all(isinstance(m, Mapping) for m in maps):
            continue  # keywords read no field
        each = [
            sigma_fields(yaml.safe_dump({"detection": {name: _not_null(m)}}))
            for m in maps
        ]
        for field in each[0]:
            if all(field in f for f in each[1:]) and field not in out:
                out.append(field)
    return out


def _exists(_: str, field: str) -> Dict[str, Any]:
    return {"exists": {"field": field}}


def _source5(product: Optional[str]) -> Optional[str]:
    return f"wazuh integration {product}" if product else None


def _fired(rid: str, findings: Any) -> bool:
    return isinstance(findings, dict) and rid in findings[RULE5]["values"]


def _verdict5(
    rid: str,
    product: Optional[str],
    fields: List[str],
    findings: Any,
    events: Any,
    answers: Mapping[Pair, bool],
) -> Optional[Dict[str, Any]]:
    """A 5.x rule's Sees, or None when a part it depends on has no answer yet.

    A rule runs over every event in its integration's detector streams, not only
    the events its integration decoded (``linux`` rules match ``system-auth``
    events; ``windows-sysmon`` decodes none), so no event naming the integration
    is not a fail. A field no event holds is.
    """
    source = _source5(product)
    if _fired(rid, findings):
        return {
            "result": "pass",
            "reason": f"rule {rid} fired in {DAYS}d",
            "data_source": source,
        }
    if findings is None or events is None:
        return None
    errors = [p for p in (findings, events) if isinstance(p, str)]
    if errors:
        return _unknown("; ".join(errors), source)
    partial = [f for p in (findings, events) for f in p.get("failed") or []]
    tail = f"; partial answer, shards failed on {'; '.join(partial)}" if partial else ""
    if not events["total"]:
        where = (
            f"no {wazuh.EVENTS} index"
            if events.get("missing")
            else f"{wazuh.EVENTS} has no events in {DAYS}d"
        )
        return _unknown(
            f"findings only: {where}, so no finding from the rule "
            f"does not prove no events arrived{tail}",
            source,
        )
    if any((wazuh.EVENTS, f) not in answers for f in fields):
        return None
    missing = [f for f in fields if not answers[(wazuh.EVENTS, f)]]
    if missing:
        return {
            "result": "fail",
            "reason": f"fail: {', '.join(missing)} in no event in {DAYS}d",
            "data_source": source,
            "missing_fields": missing,
        }
    if product and product in events[INTEGRATION5]["values"]:
        return {
            "result": "pass",
            "reason": f"events from integration {product} in {DAYS}d",
            "data_source": source,
        }
    if fields:
        return {
            "result": "pass",
            "reason": f"events hold {', '.join(fields)} in {DAYS}d",
            "data_source": source,
        }
    named = f"integration {product}" if product else "no integration"
    return _unknown(
        f"no event from {named} and no finding from the rule in {DAYS}d, and its "
        f"detection reads no field to look for{tail}",
        source,
    )


def _judge5(
    active: List[Tuple[RuleKey, str]],
    contents: Dict[str, Mapping[str, Any]],
    report: WazuhSeesReport,
    prior: Mapping[RuleKey, Mapping[str, Any]],
) -> Dict[RuleKey, Dict[str, Any]]:
    """Sees for the rules a Wazuh 5 engine runs."""
    from core.detections.engineering.siem_replay import rule_fields as sigma_fields

    products = {rid: _product(contents.get(rid)) for _, rid in active}
    asks: Dict[str, List[str]] = {}
    reads: Dict[str, List[str]] = {}
    for _, rid in active:
        detection = (contents.get(rid) or {}).get("detection")
        asks[rid] = detection_fields(detection)
        # Every field it names, under not / or and null matches too.
        every = (
            sigma_fields(yaml.safe_dump({"detection": detection}))
            if isinstance(detection, Mapping)
            else []
        )
        reads[rid] = list(dict.fromkeys([*asks[rid], *every]))
    parts: Dict[str, Any] = {}
    answers: Dict[Pair, bool] = {}
    why, config = indexer()
    if why is None:
        per_hour = _per_hour(config)
        service = kibana.service_of(config)
        url = config["elasticsearch_url"]

        async def _run() -> Tuple[Optional[str], Dict[str, Any], Dict[Pair, bool]]:
            try:
                why, parts = await _answers(service, url, per_hour, report, FIELDS)
                findings, events = parts.get(wazuh.FINDINGS), parts.get(wazuh.EVENTS)
                if why or not (isinstance(events, dict) and events["total"]):
                    return why, parts, {}
                # The fields of every rule that didn't fire, asked of every event.
                pairs = {
                    (wazuh.EVENTS, name)
                    for _, rid in active
                    if not _fired(rid, findings)
                    for name in asks[rid]
                }
                if not pairs:
                    return why, parts, {}
                found = await _field_answers(
                    service,
                    url,
                    per_hour,
                    pairs,
                    report,
                    wazuh.EVENTS,
                    FIELDS_KEY5,
                    _exists,
                )
                return why, parts, found
            finally:
                await service.close()

        why, parts, answers = asyncio.run(_run())
    results: Dict[RuleKey, Dict[str, Any]] = {}
    pending: Dict[RuleKey, Tuple[Dict[str, Any], str, Optional[Dict[str, bool]]]] = {}
    findings, events = parts.get(wazuh.FINDINGS), parts.get(wazuh.EVENTS)
    for key, rid in active:
        product = products[rid]
        if why:
            verdict: Optional[Dict[str, Any]] = _unknown(why, _source5(product))
            pending[key] = (verdict, rid, None)
            continue
        verdict = _verdict5(rid, product, asks[rid], findings, events, answers)
        if verdict is None:
            report.left += 1
            continue
        # The fields decide only a rule that didn't fire, judged on events.
        asked = verdict["result"] != "unknown" and not _fired(rid, findings)
        answer = _held({wazuh.EVENTS}, asks[rid], answers) if asked else None
        pending[key] = (verdict, rid, answer)
    stream = (wazuh.EVENTS,)
    gone = {
        (f, stream)
        for k, (_, _, a) in pending.items()
        for f in _gone(a, prior.get(k) or {})
    }
    found = (
        _lookup(config, report, gone, wazuh.EVENTS, "", NAMES_KEY5, _exists)
        if gone
        else {}
    )
    for key, (verdict, rid, answer) in pending.items():
        results[key] = _fielded(
            verdict,
            reads[rid],
            asks[rid],
            answer,
            prior.get(key) or {},
            {f: names for (f, _), names in found.items()},
        )
    return results


def sweep() -> WazuhSeesReport:
    """Check Sees for the active Wazuh rules against the elastic-siem indexer."""
    report = WazuhSeesReport()
    try:
        prior: Dict[RuleKey, Mapping[str, Any]] = {}
        active, contents = _rules(prior)
        report.rules = len(active)
        if wazuh.is_v5():
            results5 = _judge5(active, contents, report, prior)
            report.written = sees.write_check("sees", results5, source=wazuh.SOURCE)
            logger.info("detection rules: Wazuh Sees %s", report)
            return report
        details = {k: c.get("details") or {} for k, c in contents.items()}
        lineage = _lineage(details)
        asks = {rid: lineage_fields(rid, lineage(rid)[1], details) for _, rid in active}
        reads = {
            rid: lineage_fields(rid, lineage(rid)[1], details, negated=True)
            for _, rid in active
        }
        parts: Dict[str, Any] = {}
        answers: Dict[Pair, bool] = {}
        why, config = indexer()
        if why is None:
            per_hour = _per_hour(config)
            service = kibana.service_of(config)
            url = config["elasticsearch_url"]

            async def _run() -> Tuple[Optional[str], Dict[str, Any], Dict[Pair, bool]]:
                try:
                    why, parts = await _answers(
                        service,
                        url,
                        per_hour,
                        report,
                        {ARCHIVES: [DECODER], ALERTS: [DECODER, RULE]},
                    )
                    archive = parts.get(ARCHIVES)
                    pairs = {
                        (dec, name)
                        for _, rid in active
                        for dec in _archived(lineage(rid)[0], archive)
                        for name in asks[rid]
                    }
                    if why or not pairs:
                        return why, parts, {}
                    found = await _field_answers(
                        service,
                        url,
                        per_hour,
                        pairs,
                        report,
                        ARCHIVES,
                        FIELDS_KEY,
                        _pair_query,
                    )
                    return why, parts, found
                finally:
                    await service.close()

            why, parts, answers = asyncio.run(_run())
        results: Dict[RuleKey, Dict[str, Any]] = {}
        # key -> (result, rule id, its field answer, the decoders it was asked of)
        pending: Dict[RuleKey, Tuple[Dict[str, Any], str, Any, Tuple[str, ...]]] = {}
        archive, alerts = parts.get(ARCHIVES), parts.get(ALERTS)
        for key, rid in active:
            decs, anc = lineage(rid)
            if why:
                pending[key] = (_unknown(why, _source(decs)), rid, None, ())
                continue
            verdict = _verdict(decs, anc, archive, alerts)
            if verdict is None:
                report.left += 1
                continue
            streams = _asked(verdict, rid, decs, asks[rid], archive, alerts)
            answer = _held(streams, asks[rid], answers)
            after = _with_fields(
                verdict, rid, decs, asks[rid], archive, alerts, answers
            )
            if after is None:
                report.left += 1
                continue
            pending[key] = (after, rid, answer, tuple(sorted(streams)))
        gone = {
            (f, decs)
            for k, (_, _, answer, decs) in pending.items()
            for f in _gone(answer, prior.get(k) or {})
        }
        found = (
            _lookup(config, report, gone, ARCHIVES, "data.", NAMES_KEY, _mapped_query)
            if gone
            else {}
        )
        for key, (after, rid, answer, decs) in pending.items():
            results[key] = _fielded(
                after,
                reads[rid],
                asks[rid],
                answer,
                prior.get(key) or {},
                {f: names for (f, d), names in found.items() if d == decs},
            )
        report.written = sees.write_check("sees", results, source=wazuh.SOURCE)
    except Exception as exc:  # noqa: BLE001 -- the sync's own report stands
        logger.warning("detection rules: Wazuh Sees sweep failed: %s", exc)
        report.error = f"{type(exc).__name__}: {exc}"
    logger.info("detection rules: Wazuh Sees %s", report)
    return report
