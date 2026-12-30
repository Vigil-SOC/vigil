import asyncio
import fnmatch
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

# Spawned as ``python3 core/integrations/splunk/tool.py`` with a narrowed env, so
# the repo root is not on sys.path and PYTHONPATH is not forwarded. Add it here so
# the ``core.*`` imports below resolve; otherwise they fail and every query
# silently reports "Splunk not configured".
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import mcp.types as types

try:
    from dotenv import load_dotenv

    # Spawned as a server, .env is the config source. Imported into a process
    # that already decided where its config comes from (the test suite sets
    # VIGIL_DISABLE_DOTENV), loading it would write .env into os.environ, which
    # pydantic reads regardless of env_file.
    if not os.environ.get("VIGIL_DISABLE_DOTENV"):
        load_dotenv()
except ImportError:
    pass

from core.integrations._base.config import resolve
from core.integrations._base.failure_kind import typed_error
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.splunk.descriptor import SPLUNK, splunk_missing

logger = logging.getLogger(__name__)


def _instance_id() -> Optional[str]:
    """This server's instance id (#5353, ``splunk-emea``), None on the base server."""
    try:
        from core.integrations.integration_bridge_service import base_of

        named = os.environ.get("VIGIL_INTEGRATION_ID")  # noqa: ENV001 - set per server
        return named if named and base_of(named) == SPLUNK.id else None
    except Exception:  # noqa: BLE001 - read as the base, as resolve() would
        return None


INSTANCE = _instance_id()
SPL_TEMPLATES = {
    "failed login": "index=* (failed OR failure) (login OR logon) | stats count by src_ip, user | sort -count",
    "powershell": "index=* sourcetype=WinEventLog:Security EventCode=4688 powershell.exe | table _time, Computer, User, CommandLine",
    "brute force": "index=* (failed OR failure) login | stats count by src_ip | where count > 10",
    "c2 beacon": "index=* sourcetype=firewall action=allowed | stats count by dest_ip, dest_port | where count > 100",
    "lateral movement": "index=* (EventCode=4624 OR psexec) Logon_Type=3 | stats dc(dest) as hosts by user | where hosts > 5",
}


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


# The one way this server reads its config: the descriptor resolver. server_url
# and username are not secrets, so Settings writes them onto the integration row
# and the secrets store never sees them -- a get_secret-only read returned None
# forever and every hunt reported "Splunk not configured" (#1113). resolve()
# still falls back to SPLUNK_URL / SPLUNK_USERNAME / SPLUNK_PASSWORD when nothing
# is stored, so an env-only deployment keeps working.
def get_splunk_service():
    try:
        from core.integrations.splunk.client import service_from

        config = resolve(SPLUNK, INSTANCE)
        # A way to sign in, not just the URL: a URL alone builds a client whose
        # every search fails at auth, which reads as "search failed" rather than
        # "not configured".
        absent = splunk_missing(config)
        if absent:
            # DEBUG, not INFO: an unconfigured install reaches here on every
            # call. Field names only, never what was found.
            logger.debug("Splunk not configured: missing %s", ", ".join(absent))
            return None
        return service_from(config, INSTANCE or SPLUNK.id)
    except Exception as exc:  # noqa: BLE001
        # A DB, decrypt or descriptor failure must not read as "not configured":
        # that silence is how #1113 went undiagnosed. The class name only: a
        # secret-backend or decrypt error can carry the value it choked on in
        # its message, and a traceback would carry the same text.
        logger.warning("Splunk config could not be resolved (%s)", type(exc).__name__)
        return None


def generate_spl(query: str, indexes=None):
    query_lower = query.lower()
    spl, pattern = None, "generic"
    for p, template in SPL_TEMPLATES.items():
        if p in query_lower:
            spl, pattern = template, p
            break
    if not spl:
        terms = query_lower.replace("show me", "").replace("find", "").strip()
        spl = f"index=* {terms} | head 100"
    if indexes:
        spl = spl.replace("index=*", "index=" + " OR index=".join(indexes))
    return {"spl_query": spl, "pattern": pattern}


# What this deployment actually holds, in the tool's own description. Told only
# "Execute SPL query", a model guesses an index and a time range, and a wrong guess
# comes back empty rather than wrong -- which reads as "no evidence" when it is
# really "no visibility". In the description rather than as a tool the lead must
# remember to call: there is no turn to spend on it and no way to skip it.
#
# The index list comes from eventcount and the REST index catalogue, neither of
# which reads events, so a large estate answers in seconds; a 20-year tstats timed
# out on one and left the agent no list at all (#6493). Sourcetypes are a second
# layer from a tstats bounded in window and wall time; when it does not finish, the
# index list still stands.
_COUNT_SPL = "| eventcount summarize=false index=*"
_TYPES_SPL = (
    "| tstats count WHERE index=* BY index, sourcetype | sort - count | head 200"
)
_TYPES_ROWS = 200
_TYPES_DAYS = 7
_LIST_DEADLINE_S = 20.0
_TYPES_DEADLINE_S = 30.0
# A list that could not be read is retried at most this often, so a failing Splunk
# costs list_tools and the scope note nothing between tries.
_RETRY_AFTER_S = 60.0
_TYPES_RETRY_S = 900.0
# Sourcetypes named per index before the rest are counted rather than listed: this
# description is charged on every call the tool is offered on.
_TYPES_NAMED = 12
_UNREAD = (
    "\n\nThe index list for this deployment could not be read, so this description "
    "does not say which indexes hold data. Name an index rather than guessing or "
    "using index=*: a search over every index is the one most likely to time out, "
    "and an empty result from a wrong guess reads as no evidence. "
    "`| eventcount summarize=false index=* | dedup index | table index` lists them."
)
# Every accepted form was tried against this path rather than taken from Splunk's
# docs: the console's own MM/DD/YYYY:HH:MM:SS is silently empty through REST search.
_WHY_THE_SPAN_MATTERS = (
    "`earliest` defaults to 0, which is all time, so a query reaches the whole span "
    "above unless you narrow it deliberately. Empty results against a span you did "
    "narrow are a gap in what you looked at, not an absence of evidence. This used to "
    "default to -24h, and every telemetry query in a hunt over a 2018 dataset came "
    "back empty while reading as though nothing was there.\n"
    "`earliest` takes a relative offset (-15y), an ISO 8601 timestamp "
    "(2018-08-19T00:00:00) or an epoch second. It does NOT take Splunk's console "
    "form (08/19/2018:00:00:00), which returns nothing here.\n"
    "The window ends now unless the query bounds it. To end it earlier -- a count of "
    "events before a time T -- put `latest=<epoch seconds>` in spl_query, e.g. "
    '`"<value>" latest=1704164400 | stats count`. An inline `latest=` rejects ISO '
    "times, so convert to epoch first."
)
# Without this a bare `index=x term` search returns whole events, and nothing else the
# model sees says a count would usually do. stats/count stay the endorsed shape.
_RESULT_SIZE_GUIDANCE = (
    "Execute SPL query.\n"
    "A search with no shaping returns up to max_results (default 100) full events, "
    "including _raw and Splunk's internal fields. When a count, distinct values, a "
    "time range or a few columns would answer the question, ask for that with stats, "
    "tstats, top, dedup, table, fields <list> or head. Pull raw events only when the "
    "event text itself is the evidence, and then keep head and max_results small."
)
# Splunk's own all-time earliest: a narrower default is a silent zero on any data
# older than it.
_ALL_TIME = "0"

# search_by_ip and search_by_hostname build their window as -{hours}h, and their client
# is also the daemon's, so widening here leaves the daemon's polling window alone.
# ponytail: hours arithmetic, not an epoch -- the helpers take no earliest to pass.
_ALL_TIME_HOURS = 876_000

_summary_cache: Optional[str] = None
# The indexes the summary found holding data, cached with it (#6492).
_held_indexes: Optional[list] = None
# The standard-mode federated indexes this account may read, cached with the summary:
# (name, provider) pairs, [] when there are none.
_federated: list = []
# Every federated provider's name, whatever its mode, cached with the summary.
_providers: set = set()

# Index and sourcetype names come from whoever sends events (a HEC token holder can pick
# any sourcetype), and this description is read as Vigil's own documentation. Only names
# shaped like identifiers are written into it -- no spaces, so no sentences; the rest are
# counted, not named.
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:\-/@]{0,79}", re.ASCII)


def _plain(name: object) -> Optional[str]:
    name = str(name or "")
    return name if _NAME.fullmatch(name) else None


# Rounded and marked approximate, because relative magnitude is all a query needs and
# an exact number gets believed.
def _approx(count: int) -> str:
    if count >= 1_000_000:
        return f"~{count / 1_000_000:.1f}M"
    if count >= 1_000:
        return f"~{count / 1_000:.0f}k"
    return str(count)


def _day(value: object) -> Optional[str]:
    # An epoch second (search results) or ISO 8601 with offset (the index catalogue).
    try:
        if isinstance(value, str) and "T" in value:
            when = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S%z")
        else:
            when = datetime.fromtimestamp(float(value), timezone.utc)
        return when.astimezone(timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError):
        return None


def _count(value: object) -> int:
    try:
        return int(float(value or 0))
    except (TypeError, ValueError):
        return 0


# index -> events and date span, for each non-internal index holding events, as
# index=* would cover them. eventcount names the indexes: it runs on every indexer
# and honours the role's allowed indexes, where a search head's catalogue lists only
# its own. The catalogue gives the spans where it holds them, and the whole list when
# eventcount fails. Raises when neither answers.
def _read_indexes(service) -> dict:
    catalogue: dict = {}
    try:
        for e in (
            service._get_json("/services/data/indexes", count=0).get("entry") or []
        ):
            c = e.get("content") or {}
            if str(c.get("disabled")).lower() not in ("1", "true"):
                catalogue[e.get("name")] = c
    except Exception as exc:  # noqa: BLE001
        if not service.signed_in:  # login or transport failed: a search would too
            raise
        logger.info("Splunk index catalogue unread: %s", exc)
    try:
        found = service.search(
            _COUNT_SPL, "0", "now", 10_000, deadline_s=_LIST_DEADLINE_S
        ).results
        rows = [(r.get("index"), r.get("count")) for r in found]
    except Exception as exc:  # noqa: BLE001
        if not catalogue:
            raise
        logger.info("Splunk eventcount unread (%s); using the catalogue", exc)
        rows = [(name, c.get("totalEventCount")) for name, c in catalogue.items()]
    held: dict = {}
    for name, count in rows:
        index = _plain(name)
        if not index or index.startswith("_") or _count(count) <= 0:
            continue
        at = held.setdefault(index, {"count": 0, "types": [], "days": []})
        at["count"] += _count(count)  # eventcount answers once per indexer
        c = catalogue.get(index) or {}
        at["days"] += [d for d in (_day(c.get("minTime")), _day(c.get("maxTime"))) if d]
    return held


# Sourcetypes per index over the last _TYPES_DAYS days, added to ``held``. tstats reads
# the index rather than the events, so its totals are right about which sourcetype is
# large and wrong about how large -- hence _approx. Best effort: False when unread.
def _add_types(service, held: dict) -> bool:
    try:
        rows = service.search(
            _TYPES_SPL,
            f"-{_TYPES_DAYS}d",
            "now",
            _TYPES_ROWS,
            deadline_s=_TYPES_DEADLINE_S,
        ).results
    except Exception as exc:  # noqa: BLE001
        logger.warning("Splunk sourcetypes unread: %s", exc)
        return False
    for row in rows:
        at = held.get(_plain(row.get("index")))
        if at is not None:
            at["types"].append(
                (_count(row.get("count")), _plain(row.get("sourcetype")) or "?")
            )
    return True


def _render_index(index: str, held: dict) -> str:
    days = sorted(held["days"])
    if not days:
        span = ""
    elif days[0] == days[-1]:
        span = f" {days[0]}"
    else:
        span = f" {days[0]}..{days[-1]}"
    line = f"  index={index} events={_approx(held['count'])}{span}"
    if not held["types"]:
        return line
    plain = [t for t in held["types"] if t[1] != "?"]
    withheld = len(held["types"]) - len(plain)
    named = sorted(plain, reverse=True)[:_TYPES_NAMED]
    rest = len(plain) - len(named)
    types = " ".join(f"{name}:{_approx(count)}" for count, name in named)
    more = f" +{rest} more sourcetypes" if rest > 0 else ""
    if withheld:
        more += f" +{withheld} sourcetypes with unusual names (not shown)"
    return f"{line}\n    {types}{more}".rstrip()


# Federated search (#7377). A standard-mode provider's datasets are searched only
# through a ``federated:<name>`` index; index=* and a role's defaults never reach them.
# How each dataset type is searched (forms tried against a real search head); other
# types are listed without syntax.
_FED_SYNTAX = {
    "index": "index=federated:{name}",
    "metricindex": "| mstats ... WHERE index=federated:{name}",
    "datamodel": "| from federated:{name}",
}


def _read_federated(service) -> Optional[dict]:
    """Federated providers and the indexes this account may read; None when that
    could not be read. A Splunk without the endpoints, or that refuses them, has none.
    """
    from core.integrations.splunk.client import SplunkSearchError

    path = "/services/data/federated/provider"
    try:
        providers = service._get_json(path, count=0).get("entry") or []
        if not providers:
            return {"providers": [], "indexes": [], "withheld": 0}
        path = "/services/data/federated/index"
        entries = service._get_json(path, count=0).get("entry") or []
    except SplunkSearchError as exc:
        if exc.status_code in (403, 404):
            # An account without the capability gets this 403 with no federation too,
            # so the line names what is missing, not that providers exist.
            if exc.status_code == 403:
                logger.info(
                    "Splunk refused %s: this account cannot read federated providers; "
                    "if this search head has any, its role needs the "
                    "list_all_objects capability (docs/federated-search.md, "
                    "'The Splunk account's role')",
                    path,
                )
            return {"providers": [], "indexes": [], "withheld": 0}
        logger.info("Splunk federated providers unread: %s", exc)
        return None
    except Exception as exc:  # noqa: BLE001 -- the local list still stands
        logger.info("Splunk federated providers unread: %s", exc)
        return None
    # A role grants ``federated:<name>``; ``*`` covers it too (tried live).
    patterns = service.allowed_index_patterns()
    if patterns is None:
        return None
    modes = {}
    for e in providers:
        c = e.get("content") or {}
        modes[e.get("name")] = str(c.get("mode") or "standard").lower()
    indexes, withheld = [], 0
    for e in entries:
        c = e.get("content") or {}
        # Splunk names the entry ``federated:<name>``, the form a search and a role use.
        full = str(e.get("name") or "")
        if str(c.get("disabled")).lower() in ("1", "true") or not _in_scope(
            full, patterns
        ):
            continue
        dataset_type, _, dataset = str(c.get("federated.dataset") or "").partition(":")
        name = _plain(full.removeprefix("federated:"))
        provider = _plain(c.get("federated.provider"))
        if not (name and provider and _plain(dataset) and _plain(dataset_type)):
            withheld += 1
            continue
        indexes.append(
            {
                "name": name,
                "provider": provider,
                "type": dataset_type.lower(),
                "dataset": dataset,
                "mode": modes.get(c.get("federated.provider"), "standard"),
            }
        )
    named = [(_plain(n), m) for n, m in modes.items()]
    return {
        "providers": sorted((n, m) for n, m in named if n),
        "indexes": sorted(indexes, key=lambda i: (i["provider"], i["name"])),
        "withheld": withheld + sum(1 for n, _ in named if not n),
    }


def _render_federated(fed: dict) -> str:
    """The federated section of the summary; "" when there are no providers."""
    if not fed["providers"]:
        return ""
    lines = [
        "\n\nFederated search providers (remote Splunk deployments this search head "
        "searches on your behalf): "
        + ", ".join(f"{n} ({m} mode)" for n, m in fed["providers"])
        + "."
    ]
    standard = [i for i in fed["indexes"] if i["mode"] != "transparent"]
    if standard:
        lines.append(
            "Federated indexes this account may read. index=* and an index-less "
            "search do not reach them; search each by its federated name:"
        )
        for i in standard:
            form = _FED_SYNTAX.get(i["type"])
            how = f" search: {form.format(name=i['name'])}" if form else ""
            lines.append(
                f"  federated:{i['name']} provider={i['provider']} "
                f"dataset={i['type']}:{i['dataset']}{how}"
            )
    elif any(m != "transparent" for _, m in fed["providers"]):
        lines.append("This account may read none of their federated indexes.")
    if fed["withheld"]:
        lines.append(
            f"  +{fed['withheld']} federated indexes or providers with unusual names "
            "(not shown)"
        )
    return "\n".join(lines)


# Best effort, but never silent: a list that cannot be read says so (_UNREAD). Only a
# whole summary is kept for good -- this server starts before a credential may have
# been entered, and keeping that first failure would leave every hunt for the life of
# the process with no index map. A failure or an empty Splunk is kept _RETRY_AFTER_S,
# a summary missing its sourcetypes _TYPES_RETRY_S, so retries stay cheap.
_cache_until: Optional[float] = None  # None: kept for good


def _keep(text: str, for_s: Optional[float] = None) -> str:
    global _summary_cache, _cache_until
    _summary_cache = text
    _cache_until = None if for_s is None else time.monotonic() + for_s
    return text


def _telemetry_summary() -> str:
    global _held_indexes, _federated, _providers
    if _summary_cache and (_cache_until is None or time.monotonic() < _cache_until):
        return _summary_cache

    service = get_splunk_service()
    if service is None:
        return _UNREAD  # not kept: nothing was tried
    try:
        by_index = _read_indexes(service)
    except Exception as exc:  # noqa: BLE001
        logger.warning("could not list Splunk indexes: %s", exc)
        return _keep(_UNREAD, _RETRY_AFTER_S)

    ordered = sorted(by_index.items(), key=lambda pair: -pair[1]["count"])
    _held_indexes = [index for index, _ in ordered]
    fed = _read_federated(service)
    # An unread federated list costs only that section, retried like the sourcetypes.
    federated = _render_federated(fed) if fed else ""
    _providers = {n for n, _ in (fed or {}).get("providers", [])}
    _federated = [
        (i["name"], i["provider"])
        for i in (fed or {}).get("indexes", [])
        if i["mode"] != "transparent"
    ]
    if not ordered:
        return _keep(
            "\n\nNo index this Splunk account can see holds events yet."
            f"{federated}\n\n" + _WHY_THE_SPAN_MATTERS,
            _RETRY_AFTER_S,
        )
    typed = _add_types(service, by_index)
    if typed:
        types = (
            f"then sourcetype:events seen in the last {_TYPES_DAYS} days "
            "(none listed: none in that window)"
        )
    else:
        types = (
            "no sourcetypes: they could not be read in time "
            "(`| metadata type=sourcetypes index=<name>` lists an index's)"
        )
    body = "\n".join(_render_index(index, held) for index, held in ordered)
    return _keep(
        f"\n\nWhat this deployment holds, per index: events and UTC date span, "
        f"{types}. Counts approximate.\n"
        f"{body}{federated}\n\n{_WHY_THE_SPAN_MATTERS}",
        None if typed and fed is not None else _TYPES_RETRY_S,
    )


def _first_clause_indexes(spl: str) -> Optional[list]:
    """The indexes the search's first clause, or a leading ``| tstats``, names: [] when
    none, so it falls to the role's default indexes. None when a macro, eventtype or
    other generating command may carry or not read one."""
    from core.integrations.splunk.client import spl_terms, split_spl

    parts = split_spl(spl.strip(), "|")
    clause = parts[0]
    if not clause.strip():
        command = parts[1].strip() if len(parts) > 1 else ""
        if (command.split() or [""])[0].lower() != "tstats":
            return None
        if re.search(r"\bfrom\b", command, re.I):  # a data model or namespace
            return None
        clause = command
    if "`" in clause or re.search(r"(?<![\w.])eventtype\s*=", clause, re.I):
        return None
    return spl_terms(clause)["index"]


def _names_no_index(spl: str) -> bool:
    return _first_clause_indexes(spl) == []


_FROM_FEDERATED = re.compile(r"^\s*from\s+\"?federated:", re.I)


def _names_federated(spl: str) -> bool:
    """Whether any stage names a ``federated:`` index: ``index=federated:x``, an
    ``mstats ... WHERE index=federated:x`` or ``| from federated:x``."""
    from core.integrations.splunk.client import spl_terms, split_spl

    return any(
        _FROM_FEDERATED.match(part)
        or any(i.lower().startswith("federated:") for i in spl_terms(part)["index"])
        for part in split_spl(spl, "|")
    )


def _federated_note(spl: str) -> str:
    """For an empty result: the standard-mode federated indexes the search did not
    read, or "" when there are none, it named one, or its scope cannot be told."""
    if _held_indexes is None:
        _telemetry_summary()
    if not _federated or _names_federated(spl) or _first_clause_indexes(spl) is None:
        return ""
    named = ", ".join(f"federated:{n} (provider {p})" for n, p in _federated)
    return (
        f"The search named no federated index, so it did not read [{named}]. An empty "
        "result is not evidence the activity is absent from them: search them by "
        "name, as this tool's description shows."
    )


def _nothing_read(found) -> bool:
    """No rows, or only the zero row a bare count gives over nothing. A tstats or
    mstats row reports no events, so rows, not the event count, decide."""
    rows = found.results
    return not rows or (
        not found.event_count
        and len(rows) == 1
        and all(str(v) == "0" for v in rows[0].values())
    )


def _empty_scope(splunk, spl: str, found) -> Optional[str]:
    """The one ``index_scope`` note for an empty result, or None."""
    notes = []
    # The index-less note keeps its own test (#6492); the federated one reads rows.
    if not found.event_count and _names_no_index(spl):
        try:
            notes.append(_scope_note(splunk))
        except Exception as exc:  # noqa: BLE001 -- a note, never an error
            logger.info("Splunk index scope unread: %s", exc)
    if _nothing_read(found):
        try:
            notes.append(_federated_note(spl))
        except Exception as exc:  # noqa: BLE001
            logger.info("Splunk federated scope unread: %s", exc)
    # Events matched but the pipeline kept none: not the same as finding nothing.
    if found.event_count and not found.results:
        notes.append(
            f"The search matched {found.event_count} events, but no rows came out of "
            "its pipeline. An empty result here is not evidence the activity is "
            "absent: stats, chart and timechart drop every event missing a field "
            "named in their by clause (check those field names against the events), "
            "and a later where or search can remove the rest. A threshold filter can "
            "also correctly leave nothing."
        )
    return " ".join(n for n in notes if n) or None


# What a finished job says when a federated provider did not answer, as Splunk 10
# wrote it with the provider stopped: the first for index= and mstats searches, the
# second for ``| from``. The first is also how a down distributed peer reads, so only a
# known provider's name counts.
_PROVIDER_DOWN = (
    re.compile(r"Unknown error for indexer: \[([^\]]+)\]"),
    re.compile(r"from deployment providerName='([^']+)'"),
)


def _unanswered(errors: list) -> list:
    """Each federated provider a finished job's errors say did not answer."""
    if not errors:
        return []
    if _held_indexes is None:
        _telemetry_summary()
    # Several unanswered providers share one message: ``[apac_tp,emea_prov]``.
    found = {
        name.strip()
        for e in errors
        for p in _PROVIDER_DOWN
        for m in p.finditer(e)
        for name in m.group(1).split(",")
    }
    return sorted(found & _providers)


# The window and index scope a timed-out search ran over, without echoing the SPL.
def _timeout_error(reason: str, spl: str, earliest: str, latest: str) -> str:
    shown = "0 (all time)" if str(earliest) == _ALL_TIME else earliest
    text = f"{reason}, searching earliest={shown} to latest={latest} (unless the query sets its own)."
    indexes = _first_clause_indexes(spl)
    if indexes == []:
        scope = "It named no index, so Splunk searched this account's default indexes."
    elif indexes and "*" in indexes:
        scope = "It used index=*, so Splunk searched every index this account may read."
    elif indexes is None:  # a macro, eventtype or data model may name them
        return f"{text} Narrowing earliest or the indexes it reads is the usual fix."
    else:
        return f"{text} It named its indexes; a narrower earliest or a stats/tstats shape is the usual fix."
    return (
        f"{text} {scope} Naming specific indexes (listed in this tool's description), "
        "and narrowing earliest, is the usual fix."
    )


def _in_scope(index: str, patterns: list) -> bool:
    # As can_search_index: ``*`` covers no internal (``_``) index.
    return any(
        fnmatch.fnmatchcase(index, p)
        and not (index.startswith("_") and not p.startswith("_"))
        for p in patterns
    )


def _scope_note(splunk) -> str:
    """What an index-less search ran against, for an empty result (#6492)."""
    defaults = splunk.default_indexes(splunk.current_user())
    if _held_indexes is None:
        _telemetry_summary()  # kept once read; a failure is retried at most once a minute
    held = _held_indexes
    if defaults is None or not held:
        return (
            "The search named no index, so Splunk ran it against this account's "
            "default search indexes, which could not be read. An empty result may "
            "mean the data is outside that scope: name an index to be sure."
        )
    searched = [i for i in held if _in_scope(i, defaults)]
    missed = [i for i in held if i not in searched]
    scope = ", ".join(defaults) or "none"
    if not searched:
        return (
            f"The search named no index, so Splunk ran it against this account's "
            f"default search indexes [{scope}], which hold none of the indexes with "
            f"data [{', '.join(held)}]. Name an index (e.g. index={held[0]}) to "
            "search them; this result does not mean there was no such activity."
        )
    note = (
        f"The search named no index, so Splunk ran it against this account's "
        f"default search indexes [{scope}], which cover these indexes with data: "
        f"[{', '.join(searched)}]."
    )
    if missed:
        note += f" Not searched: [{', '.join(missed)}]; name an index to search them."
    return note


def _which_splunk() -> str:
    """On an instance, which Splunk its tools search, so an agent offered two
    can tell them apart. The base server's descriptions stay as they were."""
    if not INSTANCE:
        return ""
    try:
        url = resolve(SPLUNK, INSTANCE).get("server_url")
    except Exception:  # noqa: BLE001 - the name alone still tells them apart
        url = None
    if url:  # never a user:password@ an operator may have typed into it
        parts = urlsplit(str(url))
        url = parts._replace(netloc=parts.netloc.rpartition("@")[2]).geturl()
    at = f" at {url}" if url else ""
    return (
        f"Searches the Splunk instance {INSTANCE}{at} only, not the other "
        "connected Splunk deployments."
    )


async def handle_list_tools():
    # Blocking REST and search reads: off the MCP loop, as handle_call_tool's search.
    telemetry = await asyncio.to_thread(_telemetry_summary)
    which = await asyncio.to_thread(_which_splunk)
    tools = [
        types.Tool(
            name="splunk_generate_spl",
            description="Generate SPL from natural language",
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "indexes": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["query"],
            },
        ),
        types.Tool(
            name="splunk_execute",
            description=_RESULT_SIZE_GUIDANCE + telemetry,
            inputSchema={
                "type": "object",
                "properties": {
                    "spl_query": {"type": "string"},
                    "earliest": {"type": "string", "default": "0"},
                    "max_results": {
                        "type": "integer",
                        "default": 100,
                        "description": "Events returned. The default is 100 full "
                        "events; use a smaller number when you need raw events.",
                    },
                },
                "required": ["spl_query"],
            },
        ),
        types.Tool(
            name="splunk_search_ip",
            description="Search events for IP",
            inputSchema={
                "type": "object",
                "properties": {
                    "ip_address": {"type": "string"},
                    "hours": {"type": "integer"},
                },
                "required": ["ip_address"],
            },
        ),
        types.Tool(
            name="splunk_search_host",
            description="Search events for hostname",
            inputSchema={
                "type": "object",
                "properties": {
                    "hostname": {"type": "string"},
                    "hours": {"type": "integer"},
                },
                "required": ["hostname"],
            },
        ),
        types.Tool(
            name="splunk_nl_search",
            description="Natural language search (generate + execute). Takes no "
            "time range and reaches all time. Prefer splunk_execute, "
            "whose description lists what is held and which windows "
            "cover it, and which lets you narrow the span yourself.",
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "max_results": {"type": "integer", "default": 100},
                },
                "required": ["query"],
            },
        ),
    ]
    if which:
        for tool in tools:
            if tool.name != "splunk_generate_spl":  # reaches no Splunk
                tool.description = f"{which}\n{tool.description}"
    return tools


async def _with_federated_note(payload: dict, found, spl: str) -> dict:
    """The federated part of the scope note on an empty result of a fixed-SPL tool."""
    if _nothing_read(found):
        try:
            note = await asyncio.to_thread(_federated_note, spl)
        except Exception as exc:  # noqa: BLE001 -- a note, never an error
            logger.info("Splunk federated scope unread: %s", exc)
            note = ""
        if note:
            payload["index_scope"] = note
    return payload


async def handle_call_tool(name: str, arguments: dict | None):
    args = arguments or {}

    if name == "splunk_generate_spl":
        query = args.get("query")
        if not query:
            return result({"error": "query required"})
        return result(generate_spl(query, args.get("indexes")))

    elif name == "splunk_execute":
        spl = args.get("spl_query")
        if not spl:
            return result({"error": "spl_query required"})
        splunk = get_splunk_service()
        if not splunk:
            return result({"error": "Splunk not configured", "kind": "unavailable"})
        from core.integrations.splunk.client import SplunkSearchTimeout

        try:
            # search() polls the job with time.sleep; keep it off the MCP loop.
            found = await asyncio.to_thread(
                splunk.search,
                spl,
                args.get("earliest", _ALL_TIME),
                # "now" unless a re-decision replaced the bound with the close.
                str(args.get("latest") or "now"),
                args.get("max_results", 100),
            )
            payload = {
                "success": True,
                "query": spl,
                "count": len(found.results),
                "event_count": found.event_count,
                "results": found.results,
            }
            down = await asyncio.to_thread(_unanswered, found.errors)
            # A provider did not answer and nothing was read: a visibility gap, not
            # an empty result.
            if down and _nothing_read(found):
                return result(
                    {
                        "error": f"Federated provider {', '.join(down)} did not "
                        f"answer, so this search read nothing"
                        f"{' from it' if len(down) == 1 else ' from them'}: "
                        f"{'; '.join(found.errors)}",
                        "kind": "unavailable",
                    }
                )
            # A finished job's errors join its warnings where a provider can be
            # partial; elsewhere the result stays as it was.
            warnings = found.warnings + (found.errors if _providers else [])
            if warnings:
                payload["warnings"] = warnings
            note = await asyncio.to_thread(_empty_scope, splunk, spl, found)
            if note:
                payload["index_scope"] = note
            return result(payload)
        except SplunkSearchTimeout as e:
            # Typed, so it reads as the timeout it is (run_tool carries the kind).
            error = _timeout_error(
                str(e),
                spl,
                args.get("earliest", _ALL_TIME),
                str(args.get("latest") or "now"),
            )
            return result({"error": error, "kind": "timeout"})
        except Exception as e:
            # The SPL is not echoed: the error is the failure's reason, not the query.
            # Typed from the status or transport error it carries (run_tool carries it).
            return result(typed_error(str(e), e))

    elif name == "splunk_search_ip":
        ip = args.get("ip_address")
        if not ip:
            return result({"error": "ip_address required"})
        splunk = get_splunk_service()
        if not splunk:
            return result({"error": "Splunk not configured"})
        try:
            found = await asyncio.to_thread(
                splunk.search_by_ip, ip, args.get("hours") or _ALL_TIME_HOURS
            )
            payload = {
                "success": True,
                "ip": ip,
                "count": len(found.results),
                "results": found.results,
            }
            return result(await _with_federated_note(payload, found, "index=*"))
        except Exception as e:
            return result({"error": str(e)})

    elif name == "splunk_search_host":
        host = args.get("hostname")
        if not host:
            return result({"error": "hostname required"})
        splunk = get_splunk_service()
        if not splunk:
            return result({"error": "Splunk not configured"})
        try:
            found = await asyncio.to_thread(
                splunk.search_by_hostname, host, args.get("hours") or _ALL_TIME_HOURS
            )
            payload = {
                "success": True,
                "hostname": host,
                "count": len(found.results),
                "results": found.results,
            }
            return result(await _with_federated_note(payload, found, "index=*"))
        except Exception as e:
            return result({"error": str(e)})

    elif name == "splunk_nl_search":
        query = args.get("query")
        if not query:
            return result({"error": "query required"})
        spl_result = generate_spl(query)
        splunk = get_splunk_service()
        if not splunk:
            return result({"error": "Splunk not configured"})
        try:
            found = await asyncio.to_thread(
                splunk.search,
                spl_result["spl_query"],
                _ALL_TIME,
                str(args.get("latest") or "now"),
                args.get("max_results", 100),
            )
            payload = {
                "success": True,
                "query": query,
                "spl": spl_result["spl_query"],
                "pattern": spl_result["pattern"],
                "count": len(found.results),
                "results": found.results,
            }
            return result(
                await _with_federated_note(payload, found, spl_result["spl_query"])
            )
        except Exception as e:
            return result({"error": str(e)})

    return result({"error": f"Unknown tool: {name}"})


server = tool_server("splunk", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
