"""Sees for Splunk saved searches: whether the data each active search reads is arriving.

A search's data source is read from its first clause, after its macros are
expanded (definitions read once a sweep, through REST):

- ``index=`` / ``sourcetype=`` terms (``IN (…)`` and ORs too) -> ``index=X
  sourcetype=Y``. A search naming no index is judged against its owner's default
  search indexes, or against any index when those can't be read;
- ``| tstats … from datamodel=DM[.Dataset]``, ``| datamodel DM Dataset …`` or
  ``| from datamodel:DM.Dataset`` -> ``datamodel DM.Dataset``.

Anything else (a lookup, ``| rest``, a subsearch, an eventtype, a real-time
search, an undefined macro) reads ``unknown`` with the reason, never ``pass``.

Searches, each spent against the splunk integration's ``max_searches_per_hour``
with its own key, over the last 7 days: one ``tstats … by index, sourcetype``
answering every index/sourcetype source, and one ``tstats summariesonly=true …
by nodename`` per accelerated data model read (a model not accelerated is not
searched). Each key is searched at most once per 24 h by any Vigil process,
least recently searched first; this process holds its answers for that long, and
rules whose answer another process holds are left as they are, as are rules
whose search waits on the budget. A failed search is tried again on this
process's next sweep. Vigil's Splunk overlay copies in shadow or live (not
handed off to a Splunk saved search) are checked alongside, on the same keyed
searches and budget. Nothing is written to Splunk.

A search that passed on a named index (none internal, not ``*``) is then asked
for the fields its first clause requires: a ``field=value``, ``!=``, ``<`` or
``>`` term not negated and not in an ``OR``, nor a default field (``host``,
``source``, ``_time``…). One search per data source, keyed ``splunk:fields:``
and its source, counts over the same 7 days the events holding each field its
rules require; a field none holds fails the rule with ``missing_fields``, which
the Rules page shows as Missing field. With Splunk's warnings on that search
(a peer down, results cut), a field it didn't find stays unknown. Fields made
later in the search (``eval``, ``rex``) and data-model searches are not asked.

Each result on a parsed index/sourcetype search records ``reads``, every field
its first clause names (OR'd and negated ones too, defaults left out), and, once
its field search answers, ``held``: the fields asked that events hold. When a
field the stored result recorded in ``held`` is now in no event, one search of
that source's field names (keyed ``splunk:fieldnames:`` and its source, held
24 h, on the same budget) looks for the new name, by ``sees.renamed_to``; the
result gains ``renamed: {old: {"to": [names], "last_held": the stored
checked_at}}``, kept while the old field stays missing. With that search
waiting on the budget or failed, the rule keeps its fail with no ``renamed``,
and the field stays in ``held`` so a later sweep still asks.
"""

from __future__ import annotations

import fnmatch
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from sqlalchemy import and_, select

from core.detections.inventory import readers, sees, splunk
from core.integrations._base import search_budget
from core.integrations.splunk.client import spl_terms as _terms
from core.integrations.splunk.client import split_spl as _split
from core.storage.connection import get_db_manager
from core.storage.models import DetectionRule, DetectionRuleVersion

logger = logging.getLogger(__name__)

DAYS = sees.DAYS
HOLD = timedelta(hours=24)
RAW = "splunk:raw"
FIELDS = "splunk:fields:"
NAMES = "splunk:fieldnames:"
# Events the field-names search reads, newest first: enough to see a new name.
NAMES_SLICE = 10000
MAX_DEPTH = 20
# Every event has them, or they steer the search rather than match a field.
DEFAULT_FIELDS = {
    "index",
    "sourcetype",
    "source",
    "host",
    "eventtype",
    "tag",
    "earliest",
    "latest",
    "linecount",
    "punct",
    "savedsearch",
    "splunk_server",
    "splunk_server_group",
    "timeendpos",
    "timestartpos",
}

RuleKey = sees.RuleKey
# ("raw", indexes, sourcetypes, note) or ("dm", model, dataset or None, None).
Need = Tuple[str, Any, Any, Optional[str]]

# (server url, budget key) -> (monotonic time searched, answer). A restart reads last_spent.
held: Dict[Tuple[str, str], Tuple[float, Any]] = {}
# Keys whose last search in this process failed: searched again on the next sweep.
failed: Set[Tuple[str, str]] = set()


@dataclass
class SplunkSeesReport:
    source: str = "splunk:sees"
    rules: int = 0
    searched: int = 0
    deferred: int = 0
    left: int = 0
    written: int = 0
    closed: int = 0
    error: Optional[str] = None


class _Unread(Exception):
    """The rule's data source can't be read; the message is why."""


def _unknown(reason: str, data_source: Optional[str] = None) -> Dict[str, Any]:
    return {"result": "unknown", "reason": reason, "data_source": data_source}


def _macro_table(entries: List[Mapping[str, Any]]) -> Dict[str, List[Mapping]]:
    table: Dict[str, List[Mapping]] = {}
    for e in entries:
        table.setdefault(str(e.get("name")), []).append(e)
    return table


def _lookup(table: Dict[str, List[Mapping]], key: str, app: Optional[str]):
    """The definition the rule's app sees: its own app's, else a global one, else any."""
    found = table.get(key) or []
    for want in (
        lambda e: (e.get("acl") or {}).get("app") == app,
        lambda e: (e.get("acl") or {}).get("sharing") == "global",
        lambda e: True,
    ):
        for e in found:
            if want(e):
                return e.get("content") or {}
    return None


MACRO = re.compile(r"`([^`]*)`")
COMMENT = re.compile(r"```.*?```", re.S)


def expand(search: str, table: Dict[str, List[Mapping]], app: Optional[str]) -> str:
    """``search`` with every macro expanded, argument macros too; raises _Unread."""

    def one(match: re.Match) -> str:
        call = match.group(1).strip()
        name, args = call, []
        with_args = re.fullmatch(r"([^()\s]+)\s*\((.*)\)", call, re.S)
        if with_args:
            name = with_args.group(1)
            args = [a.strip() for a in _split(with_args.group(2), ",")]
        key = f"{name}({len(args)})" if args else name
        content = _lookup(table, key, app)
        if content is None:
            raise _Unread(f"macro `{key}` is not defined")
        if splunk._truthy(content.get("iseval")):
            raise _Unread(f"macro `{key}` is an eval macro: its expansion is not read")
        body = str(content.get("definition") or "")
        names = [a.strip() for a in str(content.get("args") or "").split(",")]
        for arg, value in zip(names, args):
            body = body.replace(f"${arg}$", value)
        return body

    search = COMMENT.sub(" ", search)
    for _ in range(MAX_DEPTH):
        if "`" not in search:
            return search
        search = MACRO.sub(one, search)
    raise _Unread(f"macros nest deeper than {MAX_DEPTH}")


def _dataset(value: str) -> Tuple[str, Optional[str]]:
    model, _, dataset = value.strip('"').partition(".")
    return model, dataset or None


def need_of(search: str) -> Need:
    """The search's data source from its first clause; raises _Unread."""
    parts = _split(search.strip(), "|")
    if parts[0].strip():
        clause = re.sub(r"^\s*search\b", "", parts[0], flags=re.I)
        if "[" in clause:
            raise _Unread(
                "a subsearch in its first clause: its data source is not read"
            )
        if re.search(r"(?<![\w.])eventtype\s*=", clause, re.I):
            raise _Unread("eventtype= in its first clause is not resolved")
        terms = _terms(clause)
        if not terms["index"] and not terms["sourcetype"]:
            raise _Unread("its first clause names no index or sourcetype")
        return "raw", terms["index"], terms["sourcetype"], None
    command = parts[1].strip() if len(parts) > 1 else ""
    word = (command.split() or [""])[0].lower()
    if word == "tstats":
        m = re.search(r'\bfrom\s+datamodel\s*[=:]\s*("[^"]+"|[\w.:-]+)', command, re.I)
        if m:
            return ("dm", *_dataset(m.group(1)), None)
        if re.search(r"\bfrom\b", command, re.I):
            raise _Unread(
                "| tstats from a namespace or sid: its data source is not read"
            )
        terms = _terms(command)
        if not terms["index"]:
            raise _Unread("| tstats names no index or data model")
        return "raw", terms["index"], terms["sourcetype"], None
    if word == "datamodel":
        tokens = command.split()
        if len(tokens) < 2:
            raise _Unread("| datamodel names no data model")
        model = tokens[1]
        dataset = (
            tokens[2]
            if len(tokens) > 2 and tokens[2] not in ("search", "flat")
            else None
        )
        return "dm", model, dataset, None
    if word == "from":
        m = re.search(r'\bdatamodel:("[^"]+"|[\w.-]+)', command, re.I)
        if m:
            return ("dm", *_dataset(m.group(1)), None)
        raise _Unread("| from reads no data model: its data source is not read")
    if word == "inputlookup":
        raise _Unread("| inputlookup reads a lookup, not events")
    if not word:
        raise _Unread("the search has no generating clause")
    raise _Unread(f"| {word} reads no index: its data source is not read")


FIELD_TERM = re.compile(
    r'([A-Za-z][\w.:{}@-]*)\s*(!=|>=|<=|=|>|<)\s*("(?:[^"\\]|\\.)*"|[^\s()"]+)'
)
FIELD_IN = re.compile(r"([A-Za-z][\w.:{}@-]*)\s+IN\s*\(", re.I)
WORD = re.compile(r'[^\s()"]+')
QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')


def _required(
    clause: str, at: int = 0, named: Optional[List[str]] = None
) -> Tuple[List[str], int]:
    """(the fields a clause's matches all hold, where its group ends); every field
    it names goes in ``named``. Splunk joins terms with AND except where OR, which
    binds first, links them."""
    items: List[Tuple[bool, List[str]]] = []  # (negated, fields it requires)
    ored: Set[int] = set()
    negate = link = False
    i = at
    while i < len(clause):
        c = clause[i]
        if c.isspace():
            i += 1
            continue
        if c == ")":
            i += 1
            break
        fields: List[str] = []
        if c == "(":
            fields, i = _required(clause, i + 1, named)
        elif c == '"':
            m = QUOTED.match(clause, i)
            i = m.end() if m else len(clause)
        elif m := FIELD_IN.match(clause, i):
            fields, i = [m.group(1)], _required(clause, m.end())[1]
            if named is not None and m.group(1) not in named:
                named.append(m.group(1))
        elif m := FIELD_TERM.match(clause, i):
            fields, i = [m.group(1)], m.end()
            if named is not None and m.group(1) not in named:
                named.append(m.group(1))
        else:
            m = WORD.match(clause, i)
            word = m.group(0) if m else c
            i += len(word)
            if word.upper() == "NOT":
                negate = True
                continue
            if word.upper() == "OR":
                link = True
                continue
            if word.upper() == "AND":
                continue
            if i < len(clause) and clause[i] == "(":  # TERM(…), CASE(…): text
                _, i = _required(clause, i + 1)
        if link and items:
            ored.update((len(items) - 1, len(items)))
        items.append((negate, fields))
        negate = link = False
    out: List[str] = []
    for n, (negated, fields) in enumerate(items):
        if not negated and n not in ored:
            out.extend(f for f in fields if f not in out)
    return out, i


def _own(fields: List[str]) -> List[str]:
    return [
        f
        for f in fields
        if f.lower() not in DEFAULT_FIELDS
        and not f.lower().startswith(("date_", "tag::"))
    ]


def fields_of(search: str, named: Optional[List[str]] = None) -> List[str]:
    """The fields an expanded search's first clause requires its events hold,
    less the default ones; none for a search starting with a command. With
    ``named``, every field the clause names (OR'd, negated) is added to it."""
    first = _split(search.strip(), "|")[0]
    if not first.strip():
        return []
    clause = re.sub(r"^\s*search\b", "", first, flags=re.I)
    every: List[str] = []
    required = _required(clause, named=every)[0]
    if named is not None:
        named.extend(f for f in _own(every) if f not in named)
    return _own(required)


def _match(value: str, pattern: str) -> bool:
    """Splunk's matching: case-insensitive, and ``*`` covers no internal index."""
    value, pattern = value.lower(), pattern.lower()
    return fnmatch.fnmatchcase(value, pattern) and not (
        value.startswith("_") and not pattern.startswith("_")
    )


def _fmt(field: str, values: List[str]) -> str:
    return (
        f"{field}={values[0]}"
        if len(values) == 1
        else f"{field} IN ({', '.join(values)})"
    )


def _source(need: Need) -> str:
    kind, a, b, _ = need
    if kind == "dm":
        return f"datamodel {a}.{b}" if b else f"datamodel {a}"
    return " ".join([_fmt("index", a)] + ([_fmt("sourcetype", b)] if b else []))


def _key(need: Need) -> str:
    return RAW if need[0] == "raw" else f"splunk:dm:{need[1]}"


def _rules(
    prior: Dict[RuleKey, Mapping[str, Any]],
) -> List[Tuple[RuleKey, Mapping[str, Any]]]:
    """The active saved searches; each one's stored Sees result goes in ``prior``."""
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.latest_version,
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
                DetectionRule.source == splunk.SOURCE, DetectionRule.status == "active"
            )
            .order_by(DetectionRule.id)
        ).all()
    prior.update({(r[0], r[1]): (r[3] or {}).get("sees") or {} for r in rows})
    return [((rid, ver), content or {}) for rid, ver, content, _ in rows]


def _needs(service: Any, rules: List[Tuple[RuleKey, Mapping[str, Any]]]) -> Tuple[
    Dict[RuleKey, Need],
    Dict[RuleKey, Dict[str, Any]],
    Dict[RuleKey, List[str]],
    Dict[RuleKey, List[str]],
]:
    """Each rule's data source, or its unknown result; the fields its first
    clause requires; and every field that clause names. REST reads only."""
    needs: Dict[RuleKey, Need] = {}
    results: Dict[RuleKey, Dict[str, Any]] = {}
    asked: Dict[RuleKey, List[str]] = {}
    reads: Dict[RuleKey, List[str]] = {}
    table: Optional[Dict[str, List[Mapping]]] = None
    macro_error: Optional[str] = None
    owners: Dict[str, Optional[List[str]]] = {}
    for key, content in rules:
        search = str(content.get("search") or "")
        if str(content.get("dispatch.earliest_time") or "").startswith("rt"):
            results[key] = _unknown("real-time search: its data source is not checked")
            continue
        try:
            if "`" in search:
                if table is None and macro_error is None:
                    try:
                        table = _macro_table(service.macros())
                    except Exception as exc:  # noqa: BLE001 -- macro rules read unknown
                        macro_error = f"macros could not be read: {exc}"
                if macro_error:
                    raise _Unread(macro_error)
                search = expand(search, table or {}, content.get("app"))
            need = need_of(search)
        except _Unread as exc:
            results[key] = _unknown(str(exc))
            continue
        if need[0] == "raw":
            reads[key] = []
            asked[key] = fields_of(search, reads[key])
        if need[0] == "raw" and not need[1]:
            owner = str(content.get("owner") or "")
            if owner not in owners:
                owners[owner] = service.default_indexes(owner) if owner else None
            defaults = owners[owner]
            if defaults == []:
                results[key] = _unknown(
                    f"no index named, and {owner}'s roles set no default search index"
                )
                continue
            note = (
                f"no index named: judged against {owner}'s default search indexes"
                if defaults
                else "no index named and its owner's default search indexes could "
                "not be read: judged against any index"
            )
            need = ("raw", defaults or ["*"], need[2], note)
        needs[key] = need
    return needs, results, asked, reads


def _internal(needs: List[Need]) -> bool:
    return any(i.startswith("_") for n in needs for i in n[1])


def _search(service: Any, key: str, needs: List[Need]) -> Any:
    """One keyed search's answer: (index, sourcetype) pairs, or a model's nodenames."""
    earliest = f"-{DAYS}d"
    if key == RAW:
        internal = _internal(needs)
        where = "(index=* OR index=_*)" if internal else "index=*"
        rows = service.search(
            f"| tstats count where {where} by index, sourcetype",
            earliest_time=earliest,
            max_count=0,
        ).results
        pairs = {
            (str(r.get("index")), str(r.get("sourcetype")))
            for r in rows
            if int(r.get("count") or 0)
        }
        return pairs, internal
    model = key.split(":", 2)[2]
    rows = service.search(
        f"| tstats summariesonly=true count from datamodel={model} by nodename",
        earliest_time=earliest,
        max_count=0,
    ).results
    return {str(r.get("nodename")) for r in rows if int(r.get("count") or 0)}


def _verdict(need: Need, answer: Any, allowed: Any) -> Dict[str, Any]:
    source = _source(need)
    if isinstance(answer, str):
        return _unknown(answer, source)
    kind, a, b, note = need
    if kind == "dm":
        seen = any(
            b is None or f".{n}.".find(f".{b}.") >= 0 for n in answer
        )  # the dataset, or a child of it
    else:
        seen = any(
            any(_match(i, p) for p in a) and (not b or any(_match(s, p) for p in b))
            for i, s in answer[0]
        )
    if seen:
        return {"result": "pass", "reason": note, "data_source": source}
    if kind == "raw":
        concrete = [i for i in a if "*" not in i]
        if concrete and len(concrete) == len(a) and all(allowed(i) is False for i in a):
            return {
                **_unknown(
                    f"Vigil's Splunk user cannot search {_fmt('index', a)}", source
                ),
                "unreadable": True,  # rollout holds an overlay copy's runs
            }
    reason = f"fail: no events in {source} in {DAYS}d"
    return {
        "result": "fail",
        "reason": f"{reason} ({note})" if note else reason,
        "data_source": source,
    }


def _fields_key(need: Need) -> Optional[str]:
    """The field search's budget key for a named, non-internal index; else None."""
    kind, indexes, _, note = need
    if kind != "raw" or note or not indexes:
        return None
    if any(i == "*" or i.startswith("_") for i in indexes):
        return None
    return FIELDS + _source(need)


def _any(field: str, values: List[str]) -> str:
    quoted = (v.replace("\\", "\\\\").replace('"', '\\"') for v in values)
    terms = [f'{field}="{v}"' for v in quoted]
    return terms[0] if len(terms) == 1 else f"({' OR '.join(terms)})"


def _where(need: Need) -> str:
    _, indexes, sourcetypes, _ = need
    return " ".join(
        [_any("index", indexes)]
        + ([_any("sourcetype", sourcetypes)] if sourcetypes else [])
    )


def _field_search(service: Any, need: Need, names: List[str]) -> Dict[str, Any]:
    """Per field, True when an event of the source in 7 days holds it, False
    when none does, None when Splunk warned and none it read did."""
    counts = ", ".join(f'count("{n}") AS f{i}' for i, n in enumerate(names))
    found = service.search(
        f"search {_where(need)} | stats {counts}",
        earliest_time=f"-{DAYS}d",
        max_count=1,
    )
    row = (found.results or [{}])[0]
    absent = None if found.warnings else False
    return {
        n: True if int(row.get(f"f{i}") or 0) else absent for i, n in enumerate(names)
    }


def _names_search(service: Any, need: Need, _: Any = None) -> List[str]:
    """The field names the source's newest events in 7 days hold."""
    found = service.search(
        f"search {_where(need)} | head {NAMES_SLICE} "
        "| fieldsummary maxvals=1 | fields field",
        earliest_time=f"-{DAYS}d",
        max_count=0,
    )
    return sorted({str(r["field"]) for r in found.results or [] if r.get("field")})


def _answers(
    service: Any,
    url: str,
    per_hour: int,
    wanted: Dict[str, Tuple[Need, Any]],
    run: Callable[[Any, Need, Any], Any],
    covers: Callable[[Any, Any], bool],
    report: SplunkSeesReport,
    integration: str = splunk.SOURCE,
) -> Dict[str, Any]:
    """Budget key -> ``run``'s answer: held here (when ``covers(asked, held)``),
    else searched, least recently searched first, as far as the budget goes."""
    out: Dict[str, Any] = {}
    now = time.monotonic()
    due = []
    for key, (_, ask) in wanted.items():
        hold = held.get((url, key))
        fresh = hold is not None and now - hold[0] < HOLD.total_seconds()
        if hold is not None and fresh and covers(ask, hold[1]):
            out[key] = hold[1]
            continue
        due.append(key)
        if fresh:
            failed.add((url, key))  # a field this process's answer lacks: search again
    last = search_budget.last_spent(integration, due)
    never = datetime.min.replace(tzinfo=timezone.utc)
    cutoff = datetime.now(timezone.utc) - HOLD
    due = [k for k in due if last.get(k, never) <= cutoff or (url, k) in failed]
    for n, key in enumerate(sorted(due, key=lambda k: last.get(k, never))):
        if not search_budget.spend(integration, per_hour, key):
            report.deferred += len(due) - n
            break
        report.searched += 1
        try:
            out[key] = run(service, *wanted[key])
        except Exception as exc:  # noqa: BLE001 -- its rules are left as they are
            logger.warning("detection rules: Splunk search %s failed: %s", key, exc)
            failed.add((url, key))
            continue
        held[(url, key)] = (time.monotonic(), out[key])
        failed.discard((url, key))
    return out


def _with_fields(
    verdict: Dict[str, Any],
    need: Need,
    fields: List[str],
    answer: Optional[Mapping[str, Any]],
) -> Optional[Dict[str, Any]]:
    """A data-source pass, failed when no event of the source holds a field the
    search requires; None while its field search has no answer."""
    if verdict["result"] != "pass" or not fields or _fields_key(need) is None:
        return verdict
    if answer is None:
        return None
    missing = [f for f in fields if answer.get(f) is False]
    if not missing:
        return verdict
    return {
        "result": "fail",
        "reason": f"fail: {', '.join(missing)} in no event of {_source(need)} in {DAYS}d",
        "data_source": verdict["data_source"],
        "missing_fields": missing,
    }


def _check(
    service: Any,
    rules: List[Tuple[RuleKey, Mapping[str, Any]]],
    url: str,
    per_hour: int,
    report: SplunkSeesReport,
    prior: Optional[Mapping[RuleKey, Mapping[str, Any]]] = None,
    integration: str = splunk.SOURCE,
) -> Dict[RuleKey, Dict[str, Any]]:
    prior = prior or {}
    needs, results, asked, reads = _needs(service, rules)
    answers: Dict[str, Any] = {}
    by_key: Dict[str, List[Need]] = {}
    for need in needs.values():
        by_key.setdefault(_key(need), []).append(need)

    models: Optional[Dict[str, bool]] = None
    model_error: Optional[str] = None
    now = time.monotonic()
    due = []
    for key in by_key:
        if key != RAW:
            model = key.split(":", 2)[2]
            if models is None and model_error is None:
                try:
                    models = service.datamodels()
                except Exception as exc:  # noqa: BLE001 -- its rules read unknown
                    model_error = f"data models could not be read: {exc}"
            if model_error:
                answers[key] = model_error
                continue
            if model not in (models or {}):
                answers[key] = f"data model {model} is not defined"
                continue
            if not models[model]:
                answers[key] = (
                    f"data model {model} is not accelerated; "
                    "not searched to spare the SIEM"
                )
                continue
        hold = held.get((url, key))
        # A raw answer without the internal indexes doesn't answer a rule reading one.
        stale = key == RAW and hold and _internal(by_key[key]) and not hold[1][1]
        if hold and not stale and now - hold[0] < HOLD.total_seconds():
            answers[key] = hold[1]
        else:
            due.append(key)
            if stale:
                failed.add((url, key))  # this process's own answer: search again

    last = search_budget.last_spent(integration, due)
    never = datetime.min.replace(tzinfo=timezone.utc)
    cutoff = datetime.now(timezone.utc) - HOLD
    # Searched within 24 h by a process whose answer this one doesn't hold: left as is.
    due = [k for k in due if last.get(k, never) <= cutoff or (url, k) in failed]
    for n, key in enumerate(sorted(due, key=lambda k: last.get(k, never))):
        if not search_budget.spend(integration, per_hour, key):
            report.deferred += len(due) - n
            break
        report.searched += 1
        try:
            answers[key] = _search(service, key, by_key[key])
            held[(url, key)] = (time.monotonic(), answers[key])
            failed.discard((url, key))
        except Exception as exc:  # noqa: BLE001 -- its rules read unknown
            answers[key] = f"search failed: {type(exc).__name__}: {exc}"
            failed.add((url, key))

    allowed_cache: Dict[str, Optional[bool]] = {}

    def allowed(index: str) -> Optional[bool]:
        if index not in allowed_cache:
            allowed_cache[index] = service.can_search_index(index)
        return allowed_cache[index]

    verdicts: Dict[RuleKey, Dict[str, Any]] = {}
    for rule, need in needs.items():
        key = _key(need)
        if key not in answers:
            report.left += 1  # waits for the budget, or another process holds it
            continue
        verdicts[rule] = _verdict(need, answers[key], allowed)

    def fields_asked(rule: RuleKey) -> bool:
        return bool(
            _fields_key(needs[rule])
            and asked.get(rule)
            and verdicts[rule]["result"] == "pass"
        )

    wanted: Dict[str, Tuple[Need, List[str]]] = {}
    for rule in verdicts:
        if fields_asked(rule):
            names = wanted.setdefault(
                _fields_key(needs[rule]) or "", (needs[rule], [])
            )[1]
            names.extend(f for f in asked[rule] if f not in names)
    found = (
        _answers(
            service,
            url,
            per_hour,
            wanted,
            _field_search,
            lambda ask, hold: set(ask) <= set(hold),
            report,
            integration,
        )
        if wanted
        else {}
    )

    def answer_of(rule: RuleKey) -> Optional[Mapping[str, Any]]:
        return found.get(_fields_key(needs[rule]) or "") if fields_asked(rule) else None

    def newly_gone(rule: RuleKey) -> List[str]:
        """Fields the stored result saw in events that none holds now, not yet paired.
        Only a False answer: None (Splunk warned) leaves the field unknown."""
        answer, old = answer_of(rule), prior.get(rule) or {}
        if answer is None:
            return []
        paired = old.get("renamed") or {}
        return [
            f
            for f in old.get("held") or []
            if answer.get(f) is False and f not in paired
        ]

    # One field-names search per source with a newly missing field.
    lookups = {
        NAMES + _source(needs[rule]): (needs[rule], None)
        for rule in verdicts
        if newly_gone(rule)
    }
    seen_names = (
        _answers(
            service,
            url,
            per_hour,
            lookups,
            _names_search,
            lambda a, h: True,
            report,
            integration,
        )
        if lookups
        else {}
    )

    for rule, verdict in verdicts.items():
        answer = answer_of(rule)
        after = _with_fields(verdict, needs[rule], asked.get(rule) or [], answer)
        if after is None:
            report.left += 1
            continue
        if rule in reads:
            after["reads"] = reads[rule]
        old = prior.get(rule) or {}
        if answer is None:
            # No field answer this sweep: the last recorded held stands.
            if old.get("held") and rule in reads:
                after["held"] = old["held"]
        else:
            # A pair stays while its old field is asked and events don't hold it.
            renamed = {
                f: pair
                for f, pair in (old.get("renamed") or {}).items()
                if f in asked[rule] and answer.get(f) is not True
            }
            names = seen_names.get(NAMES + _source(needs[rule]))
            waiting = []
            for f in newly_gone(rule):
                if names is None:  # no lookup yet: kept in held, so a later sweep asks
                    waiting.append(f)
                else:
                    renamed[f] = {
                        "to": sees.renamed_to(f, names),
                        "last_held": old.get("checked_at"),
                    }
            # Unknown (Splunk warned) keeps what the stored result recorded.
            after["held"] = [
                f
                for f in asked[rule]
                if answer.get(f) is True
                or f in waiting
                or (answer.get(f) is None and f in (old.get("held") or []))
            ]
            if renamed:
                after["renamed"] = renamed
        results[rule] = after
    return results


def sweep(config: Optional[Mapping[str, Any]]) -> SplunkSeesReport:
    """Check Sees for the active Splunk saved searches (when ``config`` is set)
    and the stageful Splunk overlay copies (each on its named instance, or the
    base when it names none), as far as each hour's budget goes."""
    from core.detections.inventory import rollout

    report = SplunkSeesReport()
    try:
        prior: Dict[RuleKey, Mapping[str, Any]] = {}
        rules = _rules(prior) if config is not None else []
        try:
            copies = sees.overlay_copies("splunk", splunk.SOURCE, prior)
        except Exception as exc:  # noqa: BLE001 -- the saved searches still get Sees
            logger.warning("detection rules: overlay copies unread for Sees: %s", exc)
            report.error = f"overlay: {type(exc).__name__}: {exc}"
            copies = []
        else:  # left-out copies close only when the selection was read
            report.closed = sees.close_unchecked("splunk", {k[0] for k, _ in copies})
        by_instance: Dict[Optional[str], List[Tuple[RuleKey, Mapping[str, Any]]]] = {}
        for item in copies:
            by_instance.setdefault(rollout.splunk_instance(item[1]), []).append(item)
        results: Dict[RuleKey, Dict[str, Any]] = {}
        checked_copies = 0
        if config is not None:
            base_copies = by_instance.pop(None, [])
            checked_copies += len(base_copies)
            try:
                service = splunk.service_of(config)
                results.update(
                    _check(
                        service,
                        rules + base_copies,
                        service.server_url,
                        splunk.per_hour_of(config),
                        report,
                        prior,
                        splunk.SOURCE,
                    )
                )
            except Exception as exc:  # noqa: BLE001 -- named instances still get Sees
                logger.warning("detection rules: Splunk Sees for base failed: %s", exc)
                report.error = (
                    report.error or f"{splunk.SOURCE}: {type(exc).__name__}: {exc}"
                )
        else:
            by_instance.pop(None, None)
        for instance, group in by_instance.items():
            if not instance:
                continue
            inst_config = rollout._splunk_config(instance)
            if inst_config is None:
                continue  # unresolvable instance: its Runs already fail
            checked_copies += len(group)
            try:
                inst_service = splunk.service_of(inst_config, instance)
                results.update(
                    _check(
                        inst_service,
                        group,
                        inst_service.server_url,
                        splunk.per_hour_of(inst_config),
                        report,
                        prior,
                        instance,
                    )
                )
            except Exception as exc:  # noqa: BLE001 -- other instances still get Sees
                logger.warning(
                    "detection rules: Splunk Sees for %s failed: %s", instance, exc
                )
                report.error = (
                    report.error or f"{instance}: {type(exc).__name__}: {exc}"
                )
        report.rules = len(rules) + checked_copies
        report.written = sees.write_check(
            "sees",
            {k: results[k] for k, _ in rules if k in results},
            source=splunk.SOURCE,
        ) + sees.write_check(
            "sees",
            {k: results[k] for k, _ in copies if k in results},
            source=readers.OVERLAY_SOURCE,
        )
    except Exception as exc:  # noqa: BLE001 -- the sync's own report stands
        logger.warning("detection rules: Splunk Sees sweep failed: %s", exc)
        report.error = f"{type(exc).__name__}: {exc}"
    logger.info("detection rules: Splunk Sees %s", report)
    return report
