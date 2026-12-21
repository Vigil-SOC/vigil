"""Amazon Security Lake MCP tool server.

One tool, ``security_lake_query``: Athena SQL over the OCSF sources of one region
per call. Discovery runs at start and its findings are the tool's description.
"""

import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/amazon_security_lake/tool.py`` with a
# narrowed env: put the repo root on sys.path so the ``core.*`` imports resolve.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import mcp.types as types

from core.integrations._base import aws
from core.integrations._base.config import resolve
from core.integrations._base.failure_kind import failure_kind
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.amazon_security_lake import lake, schema
from core.integrations.amazon_security_lake.descriptor import AMAZON_SECURITY_LAKE

logger = logging.getLogger(__name__)

TOOL = "security_lake_query"
_START_BUDGET_S = 12.0
_REGION_BUDGET_S = 6.0

_discovery: Optional[asyncio.Task] = None
# The card's session fields (aws.SESSION_FIELDS) -> (credential files' fingerprint, session)
_sessions: Dict[Tuple[Any, ...], Tuple[Any, Any]] = {}


def result(data):
    return [
        types.TextContent(type="text", text=json.dumps(data, indent=2, default=str))
    ]


def _config() -> Dict[str, Any]:
    config = resolve(AMAZON_SECURITY_LAKE)
    return {
        **config,
        "workgroup": config.get("workgroup") or "primary",
        "allowed": lake.parse_regions(config.get("allowed_regions")),
    }


def _aws_files() -> Tuple[Any, ...]:
    """A fingerprint of the shared config and credentials files. botocore loads
    their keys once per session, so a replaced file (the runner swaps its copy in
    with a rename) must rebuild the session to drop the previous identity."""
    marks = []
    for var, default in (
        ("AWS_CONFIG_FILE", "~/.aws/config"),
        ("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"),
    ):
        try:
            st = os.stat(os.path.expanduser(os.environ.get(var) or default))
            marks.append((st.st_ino, st.st_mtime_ns, st.st_size))
        except OSError:
            marks.append(None)
    return tuple(marks)


def _session(config: Dict[str, Any]):
    # Every field the session is built from, a new certificate or key included.
    key = tuple(config.get(f) for f in aws.SESSION_FIELDS)
    files = _aws_files()
    cached = _sessions.get(key)
    if cached is None or cached[0] != files:
        cached = _sessions[key] = (files, lake.build_session(config))
    return cached[1]


def _discover_all() -> lake.Discovery:
    try:
        config = _config()
    except Exception as exc:  # noqa: BLE001 - reported in the tool description
        return lake.Discovery("aws", {}, error=lake.describe_exc(exc))
    return lake.discover(lambda: _session(config), _START_BUDGET_S)


def _start_discovery() -> asyncio.Task:
    global _discovery
    if _discovery is None:
        _discovery = asyncio.ensure_future(asyncio.to_thread(_discover_all))
    return _discovery


# The FROM example, and the one source AWS's CloudTrail examples describe. Its
# structs are the first a column summary opens.
_EXAMPLE_SOURCE = "cloud_trail_mgmt"
# The OCSF envelope: opened in no summary. Queries filter on the event, not on it.
_ENVELOPE = ("metadata", "observables")
# Column lists, in characters: one region's, and every region's together. A list
# that would pass a limit is not shown. The region, its mode and every source
# with its OCSF version are outside the limits and always stay.
_REGION_COLUMNS = 2500
_ALL_COLUMNS = 6000
_NOT_SHOWN = "columns not shown"
_LEGEND = (
    "In the lists below: {} struct, [] array, <> map, (type) non-string type. "
    "name{} has unlisted fields."
)
# Opened first, and so kept longest, when there is not room to open every struct
# of the example source: the ones the recorded failures guessed inside. The rest
# follow in Glue's order.
_OPEN_FIRST = ("api", "dst_endpoint", "cloud", "actor", "src_endpoint")

Columns = Dict[str, schema.Node]


def _has(source: lake.Source, column: str) -> bool:
    return column in source.columns or column in source.partitions


def _columns(source: lake.Source) -> Optional[Columns]:
    """A source's columns and partition keys with their parsed types, in Glue's
    order. None when discovery kept no types for it."""
    shown = lake.typed_columns(source)
    return dict(shown) if shown is not None else None


def _is(node: Optional[schema.Node], type_word: str) -> bool:
    return node is not None and node.kind == schema.SCALAR and node.type == type_word


def _time_pair(source: lake.Source) -> bool:
    """Whether Glue reports time as a bigint and time_dt as a timestamp here.
    That justifies naming the two types. It says nothing of time's unit, which
    the catalogue does not record, so the rule words the unit as a condition."""
    columns = _columns(source)
    return bool(
        columns
        and _is(columns.get("time"), "bigint")
        and _is(columns.get("time_dt"), "timestamp")
    )


def _allowed_sources(
    found: lake.Discovery, allowed: Tuple[str, ...]
) -> List[lake.Source]:
    return [
        source
        for region in found.named(lake.READABLE)
        if region in allowed
        for source in found.regions[region].sources.values()
    ]


def _allowed_by_region(
    found: lake.Discovery, allowed: Tuple[str, ...]
) -> List[Tuple[str, lake.Source]]:
    return [
        (region, source)
        for region in found.named(lake.READABLE)
        if region in allowed
        for source in found.regions[region].sources.values()
    ]


def _guidance(found: lake.Discovery, allowed: Tuple[str, ...]) -> str:
    """The query rules. A column's name decides only whether an example is shown:
    the example's own wording says what it assumes about the column's type."""
    sources = _allowed_sources(found, allowed)
    names = sorted({source.name for source in sources})
    example = _EXAMPLE_SOURCE if _EXAMPLE_SOURCE in names or not names else names[0]
    # Quoted as the server binds it: a source can be named with a reserved word.
    quoted = lake._ident(example)  # noqa: SLF001 - the one identifier formatter

    opening = (
        "Run one read-only Athena (Trino) SELECT or WITH statement over Amazon "
        "Security Lake (OCSF), in one AWS region per call. Use a source's short "
        f"name as the table (e.g. SELECT ... FROM {quoted}); do not name Security "
        "Lake databases or tables."
    )
    region = (
        "Region: the region argument chooses the lake to query. It is not a filter "
        "on events. Start with a region listed below. A lake can hold other "
        "regions' events, so do not narrow a search for a global service such as "
        "IAM by event region."
    )

    filters = (
        "2. Filters: compare scalar fields, never a whole struct. Name a field by "
        "its dot path"
    )
    if any(_api_operation(s) for s in sources):
        filters += (
            "; for CloudTrail management events AWS's examples use api.operation "
            "(api.operation = 'AttachRolePolicy')"
        )
    filters += ". LIKE takes strings; = and IN need compatible types."
    placed = _allowed_by_region(found, allowed)
    readable = found.named(lake.READABLE)
    filters += _nested(placed, len(readable) > 1)
    epoch: Dict[str, List[str]] = {}
    for lake_region, source in placed:
        if _time_pair(source):
            epoch.setdefault(lake_region, []).append(source.name)
    if epoch:
        # Said without a scope only when it is true wherever SQL can run: a
        # region that returns no rows still runs the query, and two regions can
        # hold a source of one name. Otherwise it names where it holds: a region
        # whose sources all qualify, or the sources and their region.
        everywhere = all(r in allowed for r in readable) and sum(
            len(found_names) for found_names in epoch.values()
        ) == len(placed)
        scope = ""
        if not everywhere:
            scope = (
                "In "
                + "; ".join(
                    (
                        lake_region
                        if len(found_names) == len(found.regions[lake_region].sources)
                        else f"{', '.join(found_names)} ({lake_region})"
                    )
                    for lake_region, found_names in epoch.items()
                )
                + ", "
            )
        # The types are Glue's. The unit is not in the catalogue, so it is a
        # condition, and the sentence is true of any source with these types.
        literals = (
            f"3. Other time comparisons: {scope}time is a bigint: if it holds "
            "epoch milliseconds, compare it with an integer in milliseconds. "
            "time_dt is a timestamp: compare it with a TIMESTAMP literal (time_dt "
            ">= TIMESTAMP '2026-11-01 00:00:00')."
        )
    else:
        literals = (
            "3. Other time comparisons: use a literal of the column's type, not a "
            "bare string."
        )
        if any(_time_dt(s) for s in sources):
            literals += (
                " If your source exposes time_dt as a timestamp: time_dt >= "
                "TIMESTAMP '2026-11-01 00:00:00'."
            )
    rules = "\n".join(
        [
            "SQL rules:",
            "1. Time window: pass it in start and end, and leave it out of the SQL. "
            "The server limits every source to [start, end) by event time.",
            filters,
            literals,
        ]
    )

    answers = (
        "Answers: a region that returns rows puts them under ocsf_events. A "
        "pointer-only region still runs the query and returns its query id, range "
        "and source names: no rows, counts or outcome. A query still running when "
        "the call ends keeps running; collect it with the same region and its "
        "query_id."
    )
    return "\n\n".join([opening, region, rules, answers])


def _api_operation(source: lake.Source) -> bool:
    """Whether the CloudTrail example fits: the source AWS's examples describe,
    with a column named api. When its type is known, api.operation is a string."""
    if source.name != _EXAMPLE_SOURCE or not _has(source, "api"):
        return False
    columns = _columns(source)
    if columns is None:
        return True
    return _is(schema.field(columns.get("api"), "operation"), "string")


def _nested(placed: List[Tuple[str, lake.Source]], name_region: bool) -> str:
    """How to read an array of structs and a map, each with one example taken
    from the example source where its types show it has one. The example is
    labelled with its source, and with its region when more than one region is
    readable, because another region's source of the same name may have neither
    column. Both forms were run on Athena against a source-version-2 CloudTrail
    table: an array of structs unnests to one column, whose fields are then
    named by dot path."""
    array = mapped = ""
    for region, source in placed:
        if source.name != _EXAMPLE_SOURCE:
            continue
        where = f"{source.name} ({region})" if name_region else source.name
        for name, node in (_columns(source) or {}).items():
            item = node.item if node.kind == schema.ARRAY else None
            if not array and name not in _ENVELOPE and item is not None:
                inner = next(
                    (
                        f
                        for f, child in (
                            item.fields if item.kind == schema.STRUCT else ()
                        )
                        if child.kind == schema.SCALAR
                        and schema.plain(f)
                        and lake.scrub(f) == f
                    ),
                    None,
                )
                if inner is not None:
                    array = (
                        " Read an array of structs with UNNEST, e.g. in "
                        f"{where}: CROSS JOIN UNNEST({schema.sql_name(name)}) AS "
                        f"t(item), then item.{schema.sql_name(inner)}."
                    )
            # A quoted key fits a map keyed by strings, and no other.
            if not mapped and node.kind == schema.MAP and _is(node.key, "string"):
                mapped = (
                    " Read a string-keyed map by key, e.g. in "
                    f"{where}: {schema.sql_name(name)}['key']."
                )
    return array + mapped


def _time_dt(source: lake.Source) -> bool:
    """Whether the time_dt example fits: a column of that name, and a timestamp
    when its type is known."""
    if not _has(source, "time_dt"):
        return False
    columns = _columns(source)
    return columns is None or _is(columns.get("time_dt"), "timestamp")


@dataclass
class _Summary:
    """The column lists of one region that returns rows, and what they cost."""

    sources: Dict[str, lake.Source]
    typed: Dict[str, Optional[Columns]]
    shared: List[str]
    head: str
    lists: Dict[str, str]
    size: int
    dot_path: str = ""

    def open(self, spare: int) -> int:
        """Open every source's structs, as many as ``spare`` characters allow,
        and return the characters used. A closed struct is one an agent guesses
        inside, so no source is left closed while there is room.

        The example source comes first. The others follow, the one whose
        structs cost least first, so one wide source does not keep the rest
        closed. In a source ``_OPEN_FIRST`` come first and the rest in Glue's
        order. One that does not fit stays closed, marked ``name{}``, and the
        next is tried. The envelope is never opened."""
        used = 0
        for name in self._open_order():
            used += self._open_source(name, spare - used)
        self.size += used
        return used

    def _own(self, name: str) -> List[str]:
        """The columns a source's own list shows, in order. Empty when the
        source has no list to open."""
        columns = self.typed.get(name)
        if not columns or name not in self.lists:
            return []
        return [c for c in columns if c not in self.shared]

    def _open_order(self) -> List[str]:
        def cost(name: str) -> int:
            columns = self.typed[name] or {}
            return sum(
                len(schema.opened(c, columns[c], lake.scrub))
                - len(schema.mark(c, columns[c]))
                for c in self._own(name)
                if c not in _ENVELOPE
            )

        others = [n for n in self.lists if n != _EXAMPLE_SOURCE and self._own(n)]
        first = [_EXAMPLE_SOURCE] if self._own(_EXAMPLE_SOURCE) else []
        return first + sorted(others, key=lambda n: (cost(n), n))

    def _open_source(self, name: str, spare: int) -> int:
        """Open one source's structs inside ``spare`` characters, and return
        the characters used."""
        columns = self.typed[name] or {}
        own = self._own(name)
        order = [c for c in _OPEN_FIRST if c in own]
        order += [c for c in own if c not in order and c not in _ENVELOPE]
        text = {c: schema.mark(c, columns[c]) for c in own}
        used = 0
        for column in order:
            wide = schema.opened(column, columns[column], lake.scrub)
            cost = len(wide) - len(text[column])
            if 0 < cost <= spare - used:
                text[column] = wide
                used += cost
                if not self.dot_path:
                    self.dot_path = _dot_path(column, columns[column])
        self.lists[name] = ", ".join(text[c] for c in own)
        return used

    def lines(self) -> List[str]:
        """The text after the region's name and mode, then a line a source."""
        lines = [f". In every source: {self.head}." if self.head else "."]
        for name, source in self.sources.items():
            text = self.lists.get(name)
            if text is None:
                text = _NOT_SHOWN
            elif not text:
                text = "no other columns"
            lines.append(f"- {name} (OCSF {source.ocsf_version}): {text}")
        return lines


def _dot_path(column: str, node: schema.Node) -> str:
    """One opened struct spelled both ways, for the legend: as the list shows it
    and as SQL names it. Empty when the column has no scalar field that can be
    shown."""
    if node.kind != schema.STRUCT:
        return ""
    for name, child in node.fields:
        # A scalar field, so the example is a path SQL can compare.
        if child.kind != schema.SCALAR:
            continue
        if schema.plain(name) and lake.scrub(name) == name:
            outer, inner = schema.sql_name(column), schema.sql_name(name)
            return f"{outer}{{{inner}}} -> {outer}.{inner}"
    return ""


def _top_level(sources: Dict[str, lake.Source], budget: int) -> Optional[_Summary]:
    """A region's top-level columns, marked by kind and not opened. None when
    discovery kept no types or nothing fits ``budget``, and the plain line stands.

    Columns with one name and one parsed type in every source are listed once.
    When the lists would pass ``budget``, sources lose theirs in reverse
    alphabetical order, then the shared list goes. A source is never dropped,
    only its list.
    """
    typed = {name: _columns(source) for name, source in sources.items()}
    if not any(typed.values()):
        return None
    shared: List[str] = []
    known = [columns for columns in typed.values() if columns]
    if len(typed) > 1 and len(known) == len(typed):
        first, *rest = known
        shared = [
            name
            for name, node in first.items()
            if all(other.get(name) == node for other in rest)
        ]
    head = ", ".join(schema.mark(c, known[0][c]) for c in shared)
    own = {
        name: ", ".join(
            schema.mark(column, node)
            for column, node in columns.items()
            if column not in shared
        )
        for name, columns in typed.items()
        if columns
    }
    names = sorted(own)
    for keep in range(len(names), -1, -1):
        lists = {name: own[name] for name in names[:keep]}
        size = len(head) + sum(len(text) for text in lists.values())
        if size <= budget and (lists or head):
            return _Summary(sources, typed, shared, head, lists, size)
    return None


def _plan(
    found: lake.Discovery, allowed: Tuple[str, ...]
) -> Dict[str, Optional[_Summary]]:
    """Every readable region's column lists, inside both limits. None for a
    region that keeps its plain line.

    Top-level lists are placed first, for every region in turn. Only what is
    left of the limits then opens structs, so an opened region never takes a
    later region's lists.
    """
    plans: Dict[str, Optional[_Summary]] = {}
    left = _ALL_COLUMNS
    for region in found.named(lake.READABLE):
        plan = None
        if region in allowed:
            sources = found.regions[region].sources
            plan = _top_level(sources, min(_REGION_COLUMNS, left))
        plans[region] = plan
        if plan:
            left -= plan.size
    for plan in plans.values():
        if plan:
            left -= plan.open(min(_REGION_COLUMNS - plan.size, left))
    return plans


def _region_line(
    region: str, sources: Dict[str, lake.Source], returns_rows: bool
) -> str:
    listed = ", ".join(f"{s.name} (OCSF {s.ocsf_version})" for s in sources.values())
    if not returns_rows:
        return f"{region} [pointer only, no rows]: {listed}."
    line = f"{region} [returns rows]: {listed}."
    # Reported as discovered. What the columns mean is in docs/security-lake-aws.md.
    both = [
        s.name for s in sources.values() if _has(s, "accountid") and _has(s, "region")
    ]
    if both and len(both) == len(sources):
        line += " Every source here has accountid and region columns."
    elif both:
        line += f" accountid and region are columns of: {', '.join(both)}."
    return line


def _describe(found: lake.Discovery, allowed: Tuple[str, ...]) -> str:
    lines: List[str] = []
    if found.error:
        lines.append(f"Discovery could not read AWS at start ({found.error}).")
    plans = _plan(found, allowed)
    if any(plans.values()):
        legend = _LEGEND
        if spelled := next(
            (p.dot_path for p in plans.values() if p and p.dot_path), ""
        ):
            legend += f" Read struct fields by dot path, e.g. {spelled}."
        if any(
            "[]" in text
            for plan in plans.values()
            if plan
            for text in (plan.head, *plan.lists.values())
        ):
            legend += " Use UNNEST to access fields inside arrays of structs."
        lines.append(legend)
    for region, plan in plans.items():
        if plan is None:
            lines.append(
                _region_line(region, found.regions[region].sources, region in allowed)
            )
            continue
        head, *rest = plan.lines()
        lines.append(f"{region} [returns rows]{head}")
        lines.extend(rest)
    if refused := found.named(lake.REFUSED):
        lines.append(
            f"Refused by Glue or Lake Formation (a visibility gap): {', '.join(refused)}."
        )
    if unreachable := found.named(lake.UNREACHABLE):
        lines.append(f"Did not answer discovery: {', '.join(unreachable)}.")
    guidance = _guidance(found, allowed)
    return f"{guidance}\n\n" + "\n".join(lines) if lines else guidance


def _no_lake(region: str, found: lake.Discovery) -> str:
    readable = ", ".join(found.named(lake.READABLE)) or "none"
    return (
        f"No Security Lake source is readable in {region}. Readable regions: "
        f"{readable}. The region argument chooses a lake; an event's own region is "
        "in the region column."
    )


async def handle_list_tools():
    found = await asyncio.shield(_start_discovery())
    try:
        allowed = _config()["allowed"]
    except Exception:  # noqa: BLE001 - no config reads as no region returning rows
        allowed = ()
    return [
        types.Tool(
            name=TOOL,
            description=lake.scrub(_describe(found, allowed)),
            inputSchema={
                "type": "object",
                "properties": {
                    "region": {
                        "type": "string",
                        "description": "The AWS region whose lake is queried: start with one listed in the description. Not a filter on events",
                    },
                    "sql": {
                        "type": "string",
                        "description": "Athena (Trino) SQL naming sources by short name. Leave the time window to start and end",
                    },
                    "start": {
                        "type": "string",
                        "description": "Range start, ISO 8601 (inclusive). Required with sql",
                    },
                    "end": {
                        "type": "string",
                        "description": "Range end, ISO 8601 (exclusive). Required with sql",
                    },
                    "max_results": {
                        "type": "integer",
                        "default": 100,
                        "maximum": lake.MAX_RESULTS,
                    },
                    "query_id": {
                        "type": "string",
                        "description": "Collect an earlier query in this region instead of running sql",
                    },
                },
                "required": ["region"],
            },
        )
    ]


async def _region_state(config, region: str) -> lake.RegionState:
    found = await asyncio.shield(_start_discovery())
    state = found.regions.get(region)
    if state is None or state.state != lake.READABLE:
        # Look again: access may have been granted since the server started.
        state = await asyncio.wait_for(
            asyncio.to_thread(lake.discover_region, _session(config), region),
            _REGION_BUDGET_S,
        )
        found.regions[region] = state
    return state


async def _query(args: Dict[str, Any]) -> Dict[str, Any]:
    # The deadline counts from here, so waiting on discovery spends it too.
    started = time.monotonic()
    config = _config()
    region = str(args.get("region") or "").strip().lower()
    if not region:
        raise lake.LakeError("region is required: one AWS region per call.")
    found = await asyncio.shield(_start_discovery())
    if found.regions and region not in found.regions:
        raise lake.LakeError(
            f"{region} is not a region of the {found.partition} partition."
        )
    try:
        max_results = int(args.get("max_results") or 100)
    except (TypeError, ValueError):
        raise lake.LakeError("max_results must be an integer.") from None
    ctx = lake.QueryContext(
        region=region,
        allowed=region in config["allowed"],
        workgroup=config["workgroup"],
        max_results=max(1, min(max_results, lake.MAX_RESULTS)),
    )
    session = _session(config)
    query_id = str(args.get("query_id") or "").strip()
    state = found.regions.get(region) or lake.RegionState(lake.ABSENT)
    if query_id:
        return await asyncio.to_thread(
            lake.collect, session, ctx, query_id, state.sources, started
        )
    ctx.start = lake.parse_time(args.get("start"), "start")
    ctx.end = lake.parse_time(args.get("end"), "end")
    if ctx.start >= ctx.end:
        raise lake.LakeError("start must be before end.")
    sql = args.get("sql")
    if not isinstance(sql, str) or not sql.strip():
        raise lake.LakeError("sql is required unless collecting by query_id.")
    state = await _region_state(config, region)
    if state.state == lake.REFUSED:
        raise lake.LakeError(
            f"Region {region} is refused: Glue or Lake Formation denied read access "
            f"({state.detail}). It is a visibility gap until access is granted.",
            "unavailable",
        )
    if state.state == lake.UNREACHABLE:
        raise lake.LakeError(
            f"Region {region} did not answer ({state.detail}).", "unavailable"
        )
    if state.state == lake.ABSENT:
        raise lake.LakeError(_no_lake(region, found))
    return await asyncio.to_thread(
        lake.run_query, session, ctx, sql, state.sources, started
    )


async def handle_call_tool(name: str, arguments: Optional[dict]):
    if name != TOOL:
        return result({"error": f"Unknown tool: {name}"})
    args = arguments or {}
    kind: Optional[str] = None
    try:
        return result(await _query(args))
    except lake.LakeError as exc:
        message, kind = str(exc), exc.kind
    except asyncio.TimeoutError:
        message = f"Region {args.get('region')} did not answer discovery in time."
        kind = "timeout"
    except Exception as exc:  # noqa: BLE001 - never pass AWS text through raw
        message = f"Security Lake query in {args.get('region')} failed ({lake.describe_exc(exc)})."
        kind = failure_kind(exc)
    return result(
        {
            "error": lake.scrub(message),
            **({"kind": kind} if kind else {}),
            "region": args.get("region"),
            **({"query_id": args["query_id"]} if args.get("query_id") else {}),
        }
    )


server = tool_server("amazon-security-lake", handle_list_tools, handle_call_tool)


async def main():
    _start_discovery()
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
