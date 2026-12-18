"""The column summary and the time rule in the Security Lake tool description.

Discovery is run against a stub Glue that answers from
``security_lake_tables.json``: five source-version-2 tables, names and types
only, shaped like a ``GetTables`` response. The file says where it came from.
Nothing here reaches AWS.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from core.integrations.amazon_security_lake import lake, schema, tool

pytestmark = pytest.mark.unit

ALLOWED = "eu-central-1"
NOT_ALLOWED = "ap-southeast-2"
TABLES = json.loads(
    (Path(__file__).parent / "security_lake_tables.json").read_text(encoding="utf-8")
)["TableList"]

EPOCH = (
    "3. Other time comparisons: time is a bigint: if it holds epoch milliseconds, "
    "compare it with an integer in milliseconds. time_dt is a timestamp: compare it "
    "with a TIMESTAMP literal (time_dt >= TIMESTAMP '2026-11-01 00:00:00')."
)
PLAIN_RULE = (
    "3. Other time comparisons: use a literal of the column's type, not a bare string."
)

# The region's block for the five tables, as an agent gets it.
RENDERED = """\
In the lists below: {} struct, [] array, <> map, (type) non-string type. name{} has unlisted fields. Read struct fields by dot path, e.g. api{operation} -> api.operation. Use UNNEST to access fields inside arrays of structs.
eu-central-1 [returns rows]. In every source: time (bigint), time_dt (timestamp), class_name, class_uid (int), category_name, category_uid (int), severity_id (int), severity, activity_name, activity_id (int), type_uid (bigint), type_name, accountid, region, asl_version, observables[].
- cloud_trail_mgmt (OCSF 1.1.0): metadata{}, cloud{region, provider}, api{response{error, message, data}, operation, version, service{name}, request{data, uid}}, dst_endpoint{svc_name}, actor{user{type, name, uid_alt, uid, account{uid}, credential_uid}, session{created_time_dt (timestamp), is_mfa (boolean), issuer}, invoked_by, idp{name}}, http_request{user_agent}, src_endpoint{uid, ip, domain}, session{uid, uid_alt, credential_uid, issuer}, policy{uid}, resources[]{uid, owner{account{uid}}, type}, user{uid_alt, uid, name}, status, is_mfa (boolean), unmapped<>
- route53 (OCSF 1.1.0): metadata{}, cloud{account{uid}, region, provider}, src_endpoint{vpc_uid, ip, port (int), instance_uid}, query{hostname, type, class}, answers[]{type, rdata, class}, connection_info{protocol_name, direction, direction_id (int)}, dst_endpoint{instance_uid, interface_uid}, firewall_rule{uid}, rcode_id (int), rcode, disposition, action, action_id (int), unmapped<>
- sh_findings (OCSF 1.1.0): metadata{}, confidence_score (int), message, cloud{account{uid}, region, provider}, resource{type, uid, cloud_partition, region, labels[], data, criticality}, finding_info{created_time_dt (timestamp), uid, desc, title, modified_time_dt (timestamp), first_seen_time_dt (timestamp), last_seen_time_dt (timestamp), related_events[]{product_uid, uid}, types[], src_url}, remediation{desc, references[]}, compliance{standards[], requirements[], control, status, status_detail, status_code}, vulnerabilities[], resources[], evidences[], status, unmapped<>
- vpc_flow (OCSF 1.1.0): metadata{}, cloud{account{uid}, region, zone, provider}, src_endpoint{port (int), svc_name, ip, intermediate_ips[], interface_uid, vpc_uid, instance_uid, subnet_uid}, dst_endpoint{port (int), svc_name, ip, intermediate_ips[], interface_uid, vpc_uid, instance_uid, subnet_uid}, connection_info{protocol_num (int), tcp_flags (int), protocol_ver, boundary_id (int), boundary, direction_id (int), direction}, traffic{packets (bigint), bytes (bigint)}, start_time_dt (timestamp), end_time_dt (timestamp), status_code, action, action_id (int), disposition, unmapped<>
- waf (OCSF 1.1.0): metadata{}, src_endpoint{svc_name, uid, ip, location{country}}, firewall_rule{uid, type, condition, match_location, match_details[], rate_limit (int)}, http_status (int), cloud{provider}, action, action_id (int), disposition, disposition_id (int)"""


class _Pages:
    def __init__(self, pages: List[Dict[str, Any]]):
        self._pages = pages

    def paginate(self, **_kwargs):
        return self._pages


class _Glue:
    """Answers the two calls discovery makes, from the tables it is given."""

    def __init__(self, tables: List[Dict[str, Any]]):
        self._tables = tables

    def get_paginator(self, name: str) -> _Pages:
        if name == "get_databases":
            return _Pages([{"DatabaseList": [{"Name": f"{lake.DB_PREFIX}_x"}]}])
        return _Pages([{"TableList": self._tables}])


def _discover(monkeypatch, tables: List[Dict[str, Any]]) -> lake.RegionState:
    monkeypatch.setattr(lake, "client", lambda *_args, **_kwargs: _Glue(tables))
    return lake.discover_region(None, ALLOWED)


def _table(name: str, columns: List[Tuple[str, Optional[str]]], keys=()):
    def entry(column, glue_type):
        return (
            {"Name": column}
            if glue_type is None
            else {
                "Name": column,
                "Type": glue_type,
            }
        )

    return {
        "Name": f"amazon_security_lake_table_eu_central_1_{name}",
        "StorageDescriptor": {"Columns": [entry(*c) for c in columns]},
        "PartitionKeys": [entry(*k) for k in keys],
    }


def _describe(*states: Tuple[str, lake.RegionState]) -> str:
    return tool._describe(lake.Discovery("aws", dict(states)), (ALLOWED,))


def _rule3(text: str) -> str:
    return next(line for line in text.splitlines() if line.startswith("3. "))


def test_discovery_keeps_each_columns_type_and_the_partition_keys(monkeypatch):
    state = _discover(
        monkeypatch,
        [
            _table(
                "cloud_trail_mgmt_1_0",
                [("time", "bigint"), ("api", "struct<operation:string>"), ("x", None)],
                [("eventday", "string")],
            ),
            _table("edr_events", [("payload", "string")]),
        ],
    )

    cloudtrail = state.sources["cloud_trail_mgmt"]
    assert cloudtrail.columns == ("time", "api", "x")
    assert cloudtrail.column_types == ("bigint", "struct<operation:string>", None)
    assert cloudtrail.partitions == ("eventday",)
    assert cloudtrail.partition_types == ("string",)
    # The parsed form the description uses, built once from what discovery kept.
    assert tool._columns(cloudtrail) == {
        "time": schema.Node(schema.SCALAR, type="bigint"),
        "api": schema.parse("struct<operation:string>"),
        "x": schema.Node(schema.UNKNOWN),
        "eventday": schema.Node(schema.SCALAR, type="string"),
    }


def test_the_five_tables_are_summarised_as_the_design_says(monkeypatch):
    state = _discover(monkeypatch, TABLES)

    text = _describe((ALLOWED, state))

    assert text.endswith(RENDERED)
    assert _rule3(text) == EPOCH
    assert lake.scrub(text) == text


def test_the_five_tables_fit_the_region_budget_with_their_structs_opened(monkeypatch):
    state = _discover(monkeypatch, TABLES)

    plan = tool._plan(lake.Discovery("aws", {ALLOWED: state}), (ALLOWED,))[ALLOWED]
    lines = plan.lines()

    assert plan.size == 2489 <= tool._REGION_COLUMNS
    # The fields a hunt guessed wrongly on 2026-12-15, each inside a struct that
    # was closed then: query.query_name, and vpc_flow's
    # connection_info.protocol_name and dst_endpoint.domain.
    assert "query{hostname, type, class}" in lines[2]
    assert "connection_info{protocol_num (int), " in lines[4]
    assert "protocol_name" not in lines[4] and "domain" not in lines[4]
    # Four sources are opened whole: only the envelope stays closed.
    for line in (lines[1], lines[2], lines[4], lines[5]):
        assert line.count("{}") == 1 and "metadata{}" in line
    # The widest keeps what does not fit closed, and says so by its marks.
    assert "vulnerabilities[], resources[], evidences[]" in lines[3]
    assert "api{response{error, message, data}" in lines[1]
    # What the recorded queries guessed is answered by what the line shows.
    assert "dst_endpoint{svc_name}" in lines[1]
    assert "request{data, uid}" in lines[1]
    assert ", status, " in lines[1]
    assert "cloud{region, provider}" in lines[1]
    assert "metadata{}" in lines[1] and "observables[]" in lines[0]


def _region_plan(monkeypatch, budget, tables=TABLES):
    """One region's lists when a region may take ``budget`` characters."""
    state = _discover(monkeypatch, tables)
    monkeypatch.setattr(tool, "_REGION_COLUMNS", budget)
    plan = tool._plan(lake.Discovery("aws", {ALLOWED: state}), (ALLOWED,))[ALLOWED]
    if plan is not None:
        assert plan.size <= budget
        names = [f"- {name} (OCSF 1.1.0): " for name in state.sources]
        assert [
            line[: len(name)] for line, name in zip(plan.lines()[1:], names)
        ] == names
    return plan


def test_structs_close_before_any_source_loses_its_list(monkeypatch):
    # One character short of everything: one struct closes, no list is lost.
    lines = _region_plan(monkeypatch, 1451).lines()
    assert tool._NOT_SHOWN not in "\n".join(lines)
    assert lines[1].count("{}") == 2  # the envelope's metadata, and one more
    # The structs the recorded failures guessed inside are opened first, so
    # they are the last to close.
    for kept in ("api{response{", "dst_endpoint{svc_name}", "cloud{region, provider}"):
        assert kept in lines[1]

    # Room for the top-level lists and little else: the small ones open.
    tight = _region_plan(monkeypatch, 1082 + 30).lines()[1]
    assert "dst_endpoint{svc_name}" in tight and "cloud{region, provider}" in tight
    assert "api{}" in tight and "actor{}" in tight

    # Exactly the top-level lists: nothing opens, and nothing is lost.
    closed = _region_plan(monkeypatch, 1082)
    assert closed.size == 1082
    assert "{}" in closed.lines()[1] and "{response" not in closed.lines()[1]
    assert tool._NOT_SHOWN not in "\n".join(closed.lines())


def test_the_example_source_opens_first_then_the_cheapest_to_open(monkeypatch):
    # Room for CloudTrail's structs (370 characters) and the next cheapest
    # source's (waf, 115): the others stay closed, and none loses its list.
    lines = _region_plan(monkeypatch, 1082 + 370 + 115).lines()
    assert "api{response{error, message, data}" in lines[1]
    assert "src_endpoint{svc_name, uid, ip, location{country}}" in lines[5]
    assert "query{}" in lines[2] and "traffic{}" in lines[4]
    assert "resource{}" in lines[3]
    assert tool._NOT_SHOWN not in "\n".join(lines)

    # Then route53 (182), then vpc_flow (365). sh_findings, the widest, is last.
    lines = _region_plan(monkeypatch, 1082 + 370 + 115 + 182).lines()
    assert "query{hostname, type, class}" in lines[2] and "traffic{}" in lines[4]
    lines = _region_plan(monkeypatch, 1082 + 370 + 115 + 182 + 365).lines()
    assert "traffic{packets (bigint), bytes (bigint)}" in lines[4]
    assert "resource{}" in lines[3]


def test_a_struct_inside_a_struct_is_opened_in_any_source(monkeypatch):
    # The waf table as Glue lists it has http_request, which the five-table
    # file lacks. A hunt wrote http_request.url LIKE '...' when it was closed.
    state = _discover(
        monkeypatch,
        [
            _table(
                "waf_2_0",
                [
                    ("time", "bigint"),
                    (
                        "http_request",
                        "struct<url:struct<path:string,hostname:string>,"
                        "http_method:string,"
                        "http_headers:array<struct<name:string,value:string>>>",
                    ),
                ],
            )
        ],
    )

    assert _describe((ALLOWED, state)).endswith(
        "- waf (OCSF 1.1.0): time (bigint), http_request{url{path, hostname}, "
        "http_method, http_headers[]{name, value}}"
    )


def test_then_sources_lose_their_lists_and_every_source_stays_listed(monkeypatch):
    # Last in the alphabet first.
    one_gone = _region_plan(monkeypatch, 1000).lines()
    assert one_gone[5] == f"- waf (OCSF 1.1.0): {tool._NOT_SHOWN}"
    assert tool._NOT_SHOWN not in "\n".join(one_gone[:5])
    two_gone = _region_plan(monkeypatch, 800).lines()
    assert two_gone[4].endswith(tool._NOT_SHOWN)
    assert two_gone[5].endswith(tool._NOT_SHOWN)
    # Then only the shared list is left, and at last the plain line.
    shared_only = _region_plan(monkeypatch, 300).lines()
    assert shared_only[0].startswith(". In every source: time (bigint)")
    assert all(line.endswith(tool._NOT_SHOWN) for line in shared_only[1:])
    assert _region_plan(monkeypatch, 100) is None


def test_columns_are_listed_only_for_allowed_regions(monkeypatch):
    state = _discover(monkeypatch, TABLES)

    text = _describe((ALLOWED, state), (NOT_ALLOWED, state))

    pointer = next(line for line in text.splitlines() if line.startswith(NOT_ALLOWED))
    assert pointer == (
        f"{NOT_ALLOWED} [pointer only, no rows]: cloud_trail_mgmt (OCSF 1.1.0), "
        "route53 (OCSF 1.1.0), sh_findings (OCSF 1.1.0), vpc_flow (OCSF 1.1.0), "
        "waf (OCSF 1.1.0)."
    )
    assert text.count("In every source") == 1


def test_no_summary_and_no_legend_when_no_region_is_allowed(monkeypatch):
    state = _discover(monkeypatch, TABLES)

    text = tool._describe(lake.Discovery("aws", {NOT_ALLOWED: state}), (ALLOWED,))

    assert tool._LEGEND not in text
    assert "In every source" not in text
    assert _rule3(text) == PLAIN_RULE


def test_top_level_lists_come_before_any_opening_across_regions(monkeypatch):
    state = _discover(monkeypatch, TABLES)
    regions = [f"eu-west-{n}" for n in range(1, 6)]
    found = lake.Discovery("aws", {region: state for region in regions})

    plans = tool._plan(found, tuple(regions))

    # Five regions of top-level lists take 5,410 of the 6,000. Opening the
    # first region fully would have left the fifth with no lists at all.
    assert sum(plan.size for plan in plans.values()) <= tool._ALL_COLUMNS
    for plan in plans.values():
        assert tool._NOT_SHOWN not in "\n".join(plan.lines())
    # What is left (590) opens structs, in region order, until it runs out:
    # in the first region CloudTrail's, the next source's, and part of a third.
    assert plans[regions[0]].size == 1664
    assert "api{response{" in plans[regions[0]].lines()[1]
    assert "src_endpoint{svc_name, " in plans[regions[0]].lines()[5]
    # The crumbs open only structs small enough to fit, and "api" is not one.
    for region in regions[1:]:
        assert 1082 <= plans[region].size < 1100
        assert "api{}" in plans[region].lines()[1]


def test_the_lists_of_all_regions_together_have_a_limit(monkeypatch):
    state = _discover(monkeypatch, TABLES)
    regions = [f"eu-west-{n}" for n in range(1, 9)]
    found = lake.Discovery("aws", {region: state for region in regions})

    plans = tool._plan(found, tuple(regions))
    text = tool._describe(found, tuple(regions))

    assert sum(plan.size for plan in plans.values() if plan) <= tool._ALL_COLUMNS
    # The sixth region gets what is left, and the last keeps its plain line:
    # every source, no columns.
    assert tool._NOT_SHOWN in "\n".join(plans[regions[5]].lines())
    assert plans[regions[-1]] is None
    assert f"{regions[-1]} [returns rows]: cloud_trail_mgmt (OCSF 1.1.0)," in text


def test_a_single_source_lists_its_own_columns(monkeypatch):
    state = _discover(
        monkeypatch,
        [_table("vpc_flow_2_0", [("time", "bigint"), ("traffic", "struct<b:bigint>")])],
    )

    text = _describe((ALLOWED, state))

    assert f"{ALLOWED} [returns rows]." in text.splitlines()
    assert text.endswith("- vpc_flow (OCSF 1.1.0): time (bigint), traffic{b (bigint)}")


def test_a_column_glue_gives_no_type_is_listed_as_unknown(monkeypatch):
    state = _discover(
        monkeypatch, [_table("vpc_flow_2_0", [("time", "bigint"), ("odd", None)])]
    )

    assert _describe((ALLOWED, state)).endswith("time (bigint), odd (unknown)")


def test_a_name_that_cannot_be_shown_is_left_out_of_the_summary(monkeypatch):
    state = _discover(
        monkeypatch,
        [
            _table(
                "cloud_trail_mgmt_2_0",
                [
                    ("timeout_ms", "bigint"),
                    ("event-name", "string"),
                    ("api", "struct<timeout:int,operation:string,`a b`:string>"),
                    ("group", "struct<end:int>"),
                ],
            )
        ],
    )

    text = _describe((ALLOWED, state))

    assert text.endswith(
        '- cloud_trail_mgmt (OCSF 1.1.0): api{operation, +2 not shown}, "group"{"end" (int)}'
    )
    assert lake.scrub(text) == text


def test_the_time_sentence_follows_glues_types_for_any_source(monkeypatch):
    columns = [("time", "bigint"), ("time_dt", "timestamp")]
    native = _discover(monkeypatch, [_table("vpc_flow_2_0", columns)])
    # A custom source with the same types gets the same advice: the sentence
    # names the types Glue reports and makes no claim about the unit.
    custom = _discover(monkeypatch, [_table("edr_events", columns)])
    ext = _discover(monkeypatch, [_table("ext_cloud_trail_mgmt_2_0", columns)])
    for state in (native, custom, ext):
        assert _rule3(_describe((ALLOWED, state))) == EPOCH

    # A custom source whose types differ keeps the plain rule, and its time_dt
    # example only when time_dt is a timestamp.
    differs = _discover(
        monkeypatch,
        [_table("edr_events", [("time", "timestamp"), ("time_dt", "timestamp")])],
    )
    assert _rule3(_describe((ALLOWED, differs))) == (
        f"{PLAIN_RULE} If your source exposes time_dt as a timestamp: time_dt >= "
        "TIMESTAMP '2026-11-01 00:00:00'."
    )
    strings = _discover(
        monkeypatch, [_table("edr_events", [("time", "string"), ("time_dt", "string")])]
    )
    assert _rule3(_describe((ALLOWED, strings))) == PLAIN_RULE

    # Not true of every source: the ones it holds for are named, with their region.
    mixed = _discover(
        monkeypatch,
        [
            _table("edr_events", [("time", "string"), ("time_dt", "timestamp")]),
            _table("vpc_flow_2_0", columns),
        ],
    )
    assert _rule3(_describe((ALLOWED, mixed))) == EPOCH.replace(
        "time is a bigint", f"In vpc_flow ({ALLOWED}), time is a bigint"
    )


def test_the_time_sentence_names_the_region_when_one_name_is_two_sources(
    monkeypatch,
):
    typed = _discover(
        monkeypatch,
        [_table("vpc_flow_2_0", [("time", "bigint"), ("time_dt", "timestamp")])],
    )
    other = _discover(
        monkeypatch,
        [_table("vpc_flow_2_0", [("time", "string"), ("time_dt", "timestamp")])],
    )
    found = lake.Discovery("aws", {"eu-west-1": typed, "eu-west-2": other})

    text = tool._describe(found, ("eu-west-1", "eu-west-2"))

    # The same short name in two regions, and only one of them qualifies. Every
    # source of that region does, so the region alone is named.
    assert _rule3(text) == EPOCH.replace(
        "time is a bigint", "In eu-west-1, time is a bigint"
    )


def test_the_time_sentence_does_not_speak_for_a_pointer_only_region(monkeypatch):
    typed = _discover(
        monkeypatch,
        [_table("vpc_flow_2_0", [("time", "bigint"), ("time_dt", "timestamp")])],
    )
    other = _discover(
        monkeypatch,
        [_table("vpc_flow_2_0", [("time", "string"), ("time_dt", "string")])],
    )

    # A region that returns no rows still runs SQL, and its columns are not read
    # for the description: the sentence must not reach it.
    text = _describe((ALLOWED, typed), (NOT_ALLOWED, other))

    assert _rule3(text) == EPOCH.replace(
        "time is a bigint", f"In {ALLOWED}, time is a bigint"
    )


@pytest.mark.parametrize(
    "columns",
    [
        [("time", "string"), ("time_dt", "timestamp")],
        [("time", "bigint"), ("time_dt", "string")],
        [("time", "bigint")],
    ],
)
def test_the_time_sentence_needs_both_columns_with_their_types(monkeypatch, columns):
    state = _discover(monkeypatch, [_table("vpc_flow_2_0", columns)])

    assert "epoch" not in _describe((ALLOWED, state))


def test_a_column_named_time_dt_that_is_not_a_timestamp_earns_no_example(monkeypatch):
    state = _discover(
        monkeypatch, [_table("edr_events", [("time", "bigint"), ("time_dt", "string")])]
    )

    assert _rule3(_describe((ALLOWED, state))) == PLAIN_RULE


@pytest.mark.parametrize(
    "api, shown",
    [
        ("struct<operation:string>", True),
        ("struct<operation:struct<name:string>>", False),
        ("struct<name:string>", False),
        ("string", False),
        (None, False),
    ],
)
def test_the_cloudtrail_example_needs_api_operation_to_be_a_string(
    monkeypatch, api, shown
):
    state = _discover(
        monkeypatch,
        [_table("cloud_trail_mgmt_2_0", [("time", "bigint"), ("api", api)])],
    )

    assert (
        "api.operation = 'AttachRolePolicy'" in _describe((ALLOWED, state))
    ) is shown


def _rule2(text: str) -> str:
    return next(line for line in text.splitlines() if line.startswith("2. "))


def test_rule_two_says_how_to_read_an_array_and_a_map_the_source_has(monkeypatch):
    state = _discover(monkeypatch, TABLES)

    assert _rule2(_describe((ALLOWED, state))).endswith(
        "LIKE takes strings; = and IN need compatible types. Read an array of "
        "structs with UNNEST, e.g. in cloud_trail_mgmt: CROSS JOIN "
        "UNNEST(resources) AS t(item), then item.uid. Read a string-keyed map by "
        "key, e.g. in cloud_trail_mgmt: unmapped['key']."
    )


def test_the_array_and_map_examples_name_the_region_they_come_from(monkeypatch):
    plain = _discover(monkeypatch, [_table("cloud_trail_mgmt_2_0", [("x", "int")])])
    rich = _discover(monkeypatch, TABLES)
    found = lake.Discovery("aws", {"eu-west-1": plain, "eu-west-2": rich})

    # The first region's CloudTrail table has neither column, so the examples
    # are not instructions for it: each says which source and region it is from.
    rule = _rule2(tool._describe(found, ("eu-west-1", "eu-west-2")))

    assert "e.g. in cloud_trail_mgmt (eu-west-2): CROSS JOIN UNNEST(resources)" in rule
    assert "e.g. in cloud_trail_mgmt (eu-west-2): unmapped['key']." in rule


@pytest.mark.parametrize(
    "columns, said",
    [
        ([("time", "bigint")], ""),
        ([("tags", "array<string>")], ""),
        ([("observables", "array<struct<name:string>>")], ""),
        (
            [("items", "array<struct<owner:struct<x:int>,end:int>>")],
            " Read an array of structs with UNNEST, e.g. in cloud_trail_mgmt: CROSS "
            'JOIN UNNEST(items) AS t(item), then item."end".',
        ),
        (
            [("labels", "map<string,string>")],
            " Read a string-keyed map by key, e.g. in cloud_trail_mgmt: labels['key'].",
        ),
    ],
)
def test_the_array_and_map_sentences_follow_the_example_sources_types(
    monkeypatch, columns, said
):
    state = _discover(monkeypatch, [_table("cloud_trail_mgmt_2_0", columns)])

    assert _rule2(_describe((ALLOWED, state))).endswith(
        f"= and IN need compatible types.{said}"
    )


def test_another_sources_arrays_earn_no_sentence(monkeypatch):
    state = _discover(
        monkeypatch, [_table("vpc_flow_2_0", [("hops", "array<struct<ip:string>>")])]
    )

    assert "CROSS JOIN UNNEST" not in _describe((ALLOWED, state))


def test_a_map_that_is_not_keyed_by_strings_earns_no_example(monkeypatch):
    state = _discover(
        monkeypatch,
        [_table("cloud_trail_mgmt_2_0", [("counts", "map<int,string>")])],
    )

    assert "['key']" not in _describe((ALLOWED, state))


def test_the_legend_says_only_what_the_lists_use(monkeypatch):
    opened = _describe((ALLOWED, _discover(monkeypatch, TABLES)))
    other = _describe(
        (
            ALLOWED,
            _discover(monkeypatch, [_table("vpc_flow_2_0", [("t", "struct<a:int>")])]),
        )
    )
    plain = _describe(
        (ALLOWED, _discover(monkeypatch, [_table("vpc_flow_2_0", [("t", "int")])]))
    )

    assert "Read struct fields by dot path, e.g. api{operation} -> api.operation." in (
        opened
    )
    assert "Use UNNEST to access fields inside arrays of structs." in opened
    # The example is the first struct opened, whichever source it is in.
    assert "Read struct fields by dot path, e.g. t{a} -> t.a." in other
    assert "UNNEST" not in other
    legend = next(line for line in plain.splitlines() if line.startswith("In the"))
    assert legend == tool._LEGEND
