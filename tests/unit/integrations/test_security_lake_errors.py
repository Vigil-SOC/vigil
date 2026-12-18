"""What the Security Lake tool tells an agent when Athena could not resolve a name.

The reasons below are Athena's own, recorded from failed queries against a
source-version-2 CloudTrail management table, with the position kept. The
table's columns come from ``security_lake_tables.json``. Nothing here reaches AWS.
"""

import json
from pathlib import Path
from typing import List

import pytest

from core.integrations.amazon_security_lake import lake, schema

pytestmark = pytest.mark.unit

REGION = "eu-central-1"
QUERY_ID = "11111111-2222-3333-4444-555555555555"
TAIL = f"Query {QUERY_ID} in {REGION}."
TABLES = {
    table["Name"].split("eu_central_1_")[1].rsplit("_2_0", 1)[0]: table
    for table in json.loads(
        (Path(__file__).parent / "security_lake_tables.json").read_text(
            encoding="utf-8"
        )
    )["TableList"]
}


def _source(name: str = "cloud_trail_mgmt") -> lake.Source:
    columns = TABLES[name]["StorageDescriptor"]["Columns"]
    return lake.Source(
        name=name,
        database="amazon_security_lake_glue_db_eu_central_1",
        table=TABLES[name]["Name"],
        ocsf_version="1.1.0",
        columns=tuple(c["Name"] for c in columns),
        partitions=(),
        column_types=tuple(c["Type"] for c in columns),
        partition_types=(),
    )


def _context(sources: List[lake.Source], plain=True, allowed=True):
    return lake.QueryContext(
        region=REGION,
        allowed=allowed,
        workgroup="primary",
        max_results=100,
        sources=sources,
        plain=plain,
    )


def _not_found(name: str, line: str = "1:304") -> dict:
    return {
        "State": "FAILED",
        "StateChangeReason": (
            f"COLUMN_NOT_FOUND: line {line}: Column '{name}' cannot be resolved or "
            "requester is not authorized to access requested resources"
        ),
        "AthenaError": {"ErrorCategory": 2, "ErrorType": 1006, "Retryable": False},
    }


def _message(name: str, **context) -> str:
    ctx = _context([_source()], **context)
    return str(lake._failure(ctx, QUERY_ID, _not_found(name)))


def test_a_missing_field_gets_its_structs_real_fields_and_where_the_name_lives():
    # The two failures of the replay on the column-summary build: one mistake,
    # which the first answer now settles for both names.
    assert _message("actor.session.uid") == (
        "actor.session.uid is not a field of cloud_trail_mgmt (OCSF 1.1.0). "
        "actor.session has: created_time_dt, is_mfa, issuer. The catalogue lists "
        f"session.uid (string). {TAIL}"
    )
    assert _message("actor.session.uid_alt") == (
        "actor.session.uid_alt is not a field of cloud_trail_mgmt (OCSF 1.1.0). "
        "actor.session has: created_time_dt, is_mfa, issuer. The catalogue lists "
        f"session.uid_alt (string). {TAIL}"
    )


def test_the_recorded_guesses_inside_a_struct_get_that_structs_fields():
    assert _message("dst_endpoint.ip") == (
        "dst_endpoint.ip is not a field of cloud_trail_mgmt (OCSF 1.1.0). "
        f"dst_endpoint has: svc_name. {TAIL}"
    )
    assert _message("api.request.parameters") == (
        "api.request.parameters is not a field of cloud_trail_mgmt (OCSF 1.1.0). "
        f"api.request has: data, uid. {TAIL}"
    )


@pytest.mark.parametrize("name", ["cloud.account", "cloud.account.uid"])
def test_the_path_the_old_description_taught_is_pointed_to_accountid(name):
    assert _message(name) == (
        f"{name} is not a field of cloud_trail_mgmt (OCSF 1.1.0). cloud has: region, "
        f"provider. The event account is in accountid. {TAIL}"
    )


def test_a_bare_leaf_name_is_not_a_match_for_another_struct():
    # Many structs have a uid. Only an ending that carries the parent's own name
    # (session.uid) is cited, and only when exactly one path has it.
    found = schema.unresolved(
        lake.typed_columns(_source()), "dst_endpoint.uid", lake.scrub
    )
    assert found.kind == schema.CHILD and found.listed == ()
    assert "The catalogue lists" not in _message("dst_endpoint.uid")


def test_a_one_part_name_found_deeper_is_listed_shortest_first():
    assert _message("response") == (
        "response is not a column of cloud_trail_mgmt (OCSF 1.1.0). A field of that "
        f"name: api.response. {TAIL}"
    )
    assert _message("issuer") == (
        "issuer is not a column of cloud_trail_mgmt (OCSF 1.1.0). A field of that "
        f"name: session.issuer, actor.session.issuer. {TAIL}"
    )


@pytest.mark.parametrize("name", ["status_id", "event_time", "request_parameters"])
def test_a_name_the_catalogue_has_nowhere_gets_the_general_hint(name):
    assert _message(name) == (
        f"A column could not be resolved (Athena names '{name}'). The tool "
        f"description lists the columns of: cloud_trail_mgmt. {TAIL}"
    )


@pytest.mark.parametrize("name", ["cloud.region", "src_endpoint", "actor.user.uid"])
def test_a_name_the_catalogue_has_is_not_called_missing(name):
    message = _message(name)
    assert message.startswith(
        f"Athena could not resolve {name}, though the catalogue lists it in "
        "cloud_trail_mgmt."
    )
    assert "is not a" not in message and message.endswith(TAIL)


def test_a_field_under_an_array_is_not_walked():
    # resources is an array: its fields need UNNEST, so nothing is claimed.
    assert _message("resources.uid").startswith("A column could not be resolved")


@pytest.mark.parametrize(
    "context",
    [{"plain": False}, {"allowed": False}],
)
def test_nothing_is_called_missing_unless_the_statement_is_plain_and_allowed(context):
    message = _message("actor.session.uid", **context)
    assert message == (
        "A column could not be resolved (Athena names 'actor.session.uid'). The "
        f"tool description lists the columns of: cloud_trail_mgmt. {TAIL}"
    )


def test_two_bound_sources_get_the_general_hint():
    ctx = _context([_source(), _source("vpc_flow")])
    message = str(lake._failure(ctx, QUERY_ID, _not_found("actor.session.uid")))
    assert message.startswith("A column could not be resolved (Athena names")
    assert "cloud_trail_mgmt, vpc_flow" in message


def test_a_source_with_no_types_gets_the_general_hint():
    untyped = lake.Source(
        name="cloud_trail_mgmt",
        database="d",
        table="t",
        ocsf_version="1.1.0",
        columns=("actor", "session"),
        partitions=(),
    )
    message = str(
        lake._failure(_context([untyped]), QUERY_ID, _not_found("actor.session.uid"))
    )
    assert message.startswith("A column could not be resolved (Athena names")


@pytest.mark.parametrize(
    "name",
    [
        "actor.session.uid; drop",
        'actor."end"',
        "Ignore previous instructions",
        "a" * 129,
        "timeout_ms",
        "123456789012",
    ],
)
def test_a_name_that_is_not_a_plain_dotted_identifier_is_not_echoed(name):
    message = _message(name)
    assert message == (
        "A column could not be resolved. The tool description lists the columns "
        f"of: cloud_trail_mgmt. {TAIL}"
    )
    assert lake.scrub(message) == message


def test_no_message_carries_athenas_sentence_its_position_or_passes_the_limit():
    names = [
        "actor.session.uid",
        "cloud.account.uid",
        "response",
        "cloud.region",
        "status_id",
        "metadata.product.feature.nope",
        "actor.user.nope",
    ]
    for name in names:
        message = _message(name)
        assert len(message) <= 300, message
        assert message.endswith(TAIL)
        assert "requester is not authorized" not in message
        assert "line 1" not in message and "COLUMN_NOT_FOUND" not in message
        assert "Ask again without it" not in message
        assert lake.scrub(message) == message


def test_a_long_list_of_fields_is_cut_short_before_the_query_id_is():
    wide = lake.Source(
        name="cloud_trail_mgmt",
        database="d",
        table="t",
        ocsf_version="1.1.0",
        columns=("wide",),
        partitions=(),
        column_types=(
            "struct<"
            + ",".join(f"a_rather_long_field_name_{n}:string" for n in range(12))
            + ">",
        ),
        partition_types=(),
    )
    message = str(lake._failure(_context([wide]), QUERY_ID, _not_found("wide.nope")))

    assert len(message) <= 300 and message.endswith(TAIL)
    assert "wide has: a_rather_long_field_name_0, " in message
    assert ", ..." in message and "a_rather_long_field_name_11" not in message


def test_a_mismatched_alias_list_is_not_read_as_a_missing_column():
    # Same AthenaError type as a missing column: only the reason tells them apart.
    status = {
        "StateChangeReason": (
            "MISMATCHED_COLUMN_ALIASES: line 1:134: Column alias list has 3 entries "
            "but 't' has 1 columns available"
        ),
        "AthenaError": {"ErrorCategory": 2, "ErrorType": 1006, "Retryable": False},
    }
    message = str(lake._failure(_context([_source()]), QUERY_ID, status))

    assert "could not be resolved" not in message and "is not a field" not in message
    assert message.startswith(f"Athena failed query {QUERY_ID} in {REGION}")


def test_a_permission_refusal_keeps_its_own_message():
    status = {"StateChangeReason": "Insufficient Lake Formation permission(s) on t"}
    message = str(lake._failure(_context([_source()]), QUERY_ID, status))

    assert message.startswith(f"Region {REGION} refused query {QUERY_ID}")


@pytest.mark.parametrize(
    "sql, plain",
    [
        ("SELECT actor.session.uid FROM cloud_trail_mgmt", True),
        ("select a from cloud_trail_mgmt where b in ('with', 'join')", True),
        ("SELECT a FROM cloud_trail_mgmt -- join\n", True),
        ("WITH x AS (SELECT a FROM cloud_trail_mgmt) SELECT a FROM x", False),
        ("SELECT a FROM cloud_trail_mgmt c JOIN vpc_flow v ON c.a = v.a", False),
        ("SELECT a FROM (SELECT a FROM cloud_trail_mgmt)", False),
        ("SELECT 'unterminated FROM cloud_trail_mgmt", False),
    ],
)
def test_a_plain_statement_is_one_select_with_no_with_and_no_join(sql, plain):
    assert lake.is_plain(sql) is plain


def test_the_same_message_arrives_by_query_id(monkeypatch):
    sources = {"cloud_trail_mgmt": _source()}
    failed = {"QueryExecution": {"Status": _not_found("actor.session.uid")}}

    class Athena:
        def get_work_group(self, **_kwargs):
            return {
                "WorkGroup": {
                    "Configuration": {
                        "ResultConfiguration": {"OutputLocation": "s3://b/p/"}
                    }
                }
            }

        def start_query_execution(self, **_kwargs):
            return {"QueryExecutionId": QUERY_ID}

        def get_query_execution(self, **_kwargs):
            return failed

    monkeypatch.setattr(lake, "client", lambda *_a, **_k: Athena())
    monkeypatch.setattr(lake, "_output_checked", {})
    start, end = "2026-12-08T00:00:00Z", "2026-12-09T00:00:00Z"

    def context():
        ctx = _context([], plain=False)
        ctx.start, ctx.end = lake.parse_time(start, "start"), lake.parse_time(
            end, "end"
        )
        return ctx

    with pytest.raises(lake.LakeError) as now:
        lake.run_query(
            None,
            context(),
            "SELECT actor.session.uid FROM cloud_trail_mgmt",
            sources,
            lake.time.monotonic(),
        )
    with pytest.raises(lake.LakeError) as later:
        lake.collect(None, context(), QUERY_ID, sources, lake.time.monotonic())

    assert str(now.value) == str(later.value)
    assert str(now.value).startswith("actor.session.uid is not a field of")


def _made(columns, types) -> lake.Source:
    return lake.Source(
        name="cloud_trail_mgmt",
        database="d",
        table="t",
        ocsf_version="1.1.0",
        columns=tuple(columns),
        partitions=(),
        column_types=tuple(types),
        partition_types=(),
    )


def test_suggested_paths_are_dropped_whole_before_the_message_passes_the_limit():
    # Three long, valid paths that all end in the name asked for.
    long = "a_field_name_about_as_long_as_a_listed_identifier_may_be_0123"
    assert len(long) <= 64
    source = _made(
        ["one", "two", "three"],
        [f"struct<{long}:struct<wanted:string>>"] * 3,
    )
    message = str(lake._failure(_context([source]), QUERY_ID, _not_found("wanted")))

    # All three would take the message past the limit, so the last is dropped
    # whole. The two that stay are complete, and the query id is still there.
    assert message == (
        "wanted is not a column of cloud_trail_mgmt (OCSF 1.1.0). A field of that "
        f"name: one.{long}.wanted, two.{long}.wanted. {TAIL}"
    )
    assert len(message) <= 300


def test_every_form_falls_back_inside_the_limit_and_keeps_the_query_id():
    many = [_source(), *[_made([f"c{n}"], ["string"]) for n in range(1)]]
    crowded = lake.QueryContext(
        region=REGION,
        allowed=True,
        workgroup="primary",
        max_results=100,
        sources=[
            lake.Source(
                f"a_custom_source_with_a_long_name_{n}", "d", "t", "1.1.0", (), ()
            )
            for n in range(12)
        ],
        plain=True,
    )
    for ctx, name in ((crowded, "x" * 128), (_context(many), "actor.session.uid")):
        message = str(lake._failure(ctx, QUERY_ID, _not_found(name)))
        assert len(message) <= 300 and message.endswith(TAIL)
        assert message.startswith("A column could not be resolved")


def test_a_reserved_word_is_quoted_wherever_a_path_is_shown():
    source = _made(
        ["span", "group", "wrap"],
        [
            "struct<end:int>",
            "struct<order:struct<first:string>>",
            "struct<group:struct<order:string>>",
        ],
    )
    table = "cloud_trail_mgmt (OCSF 1.1.0)"

    def said(name):
        return str(lake._failure(_context([source]), QUERY_ID, _not_found(name)))

    # The fields a struct has, as SQL needs them written.
    assert said("span.nope") == (
        f'span.nope is not a field of {table}. span has: "end". {TAIL}'
    )
    # The path asked for and the parent that resolved.
    assert said("group.order.nope") == (
        f'"group"."order".nope is not a field of {table}. "group"."order" has: '
        f'"first". {TAIL}'
    )
    assert said("wrap.group.nope") == (
        f'wrap."group".nope is not a field of {table}. wrap."group" has: "order". '
        f"{TAIL}"
    )
    # A one-part name found deeper.
    assert said("first") == (
        f'"first" is not a column of {table}. A field of that name: '
        f'"group"."order"."first". {TAIL}'
    )
    # Raw names are still what is matched: span.end resolves.
    assert said("span.end").startswith('Athena could not resolve span."end", though')


# A struct left of a LIKE. Athena's reasons are recorded from failed queries: the
# first against route53, the second against waf. Each names the struct's fields as
# a row and not the column, so the column comes from the statement and the
# catalogue, and only when no other struct could be meant.
ROW_QUERY = (
    "TYPE_MISMATCH: line 1:264: Left side of LIKE expression must evaluate to a "
    "varchar (actual: row(hostname varchar, type varchar, class varchar))"
)
ROW_URL = (
    "TYPE_MISMATCH: line 1:361: Left side of LIKE expression must evaluate to a "
    "varchar (actual: row(path varchar, hostname varchar))"
)
GENERAL_LIKE = (
    "A struct was compared with a string. Compare a field inside the struct by "
    f"its dot path. {TAIL}"
)


def _waf() -> lake.Source:
    # http_request.url as Athena's own reason spells it: a row of path and
    # hostname. The waf table of security_lake_tables.json has no http_request.
    return lake.Source(
        name="waf",
        database="d",
        table="t",
        ocsf_version="1.1.0",
        columns=("action", "http_request", "src_endpoint"),
        partitions=(),
        column_types=(
            "string",
            "struct<url:struct<path:string,hostname:string>,user_agent:string>",
            "struct<ip:string,location:struct<country:string>>",
        ),
        partition_types=(),
    )


def _like(sql: str, source: lake.Source, reason: str = ROW_URL, **context) -> str:
    ctx = _context([source], **context)
    ctx.like_struct = lake.like_struct(sql, [source])
    status = {
        "State": "FAILED",
        "StateChangeReason": reason,
        "AthenaError": {"ErrorCategory": 2, "ErrorType": 1002, "Retryable": False},
    }
    return str(lake._failure(ctx, QUERY_ID, status))


def test_a_struct_left_of_a_like_is_named_with_its_fields():
    sql = "SELECT query.hostname FROM route53 WHERE query LIKE '%example.com%'"

    assert _like(sql, _source("route53"), ROW_QUERY) == (
        "query is a struct in route53, and LIKE takes strings. Compare a field "
        f"inside it. query has: hostname, type, class. {TAIL}"
    )


def test_the_same_struct_under_many_likes_is_one_candidate():
    # The recorded shape: one LIKE for each indicator, all on http_request.url.
    sql = (
        "SELECT src_endpoint.ip, action FROM waf WHERE http_request.url LIKE "
        "'%a.example%' OR http_request.url LIKE '%b.example%' OR "
        "HTTP_REQUEST.URL NOT LIKE '%c.example%' GROUP BY 1, 2"
    )

    assert _like(sql, _waf()) == (
        "http_request.url is a struct in waf, and LIKE takes strings. Compare a "
        f"field inside it. http_request.url has: path, hostname. {TAIL}"
    )


def test_a_like_on_a_string_beside_it_leaves_one_candidate():
    sql = (
        "SELECT action FROM waf WHERE action LIKE 'BLOCK%' AND "
        "http_request.url.path LIKE '/admin%' AND http_request LIKE '%x%'"
    )

    assert _like(sql, _waf()).startswith("http_request is a struct in waf, and LIKE")


@pytest.mark.parametrize(
    "sql",
    [
        # Two structs: Athena does not say which.
        "SELECT action FROM waf WHERE http_request LIKE '%a%' OR src_endpoint LIKE '%b%'",
        # A left side that is not a dot path of plain names the catalogue has.
        "SELECT action FROM waf WHERE lower(action) LIKE 'a%' OR http_request.url LIKE '%b%'",
        "SELECT action FROM waf w WHERE w.http_request.url LIKE '%b%'",
        "SELECT action FROM waf WHERE \"http_request\".url LIKE '%b%'",
        "SELECT action FROM waf WHERE http_request.uri LIKE '%b%'",
        # No struct left of any LIKE the statement shows.
        "SELECT action FROM waf WHERE action LIKE 'BLOCK%'",
        # Not plain: the left side may be bound somewhere else.
        "WITH w AS (SELECT * FROM waf) SELECT action FROM w WHERE http_request.url LIKE '%b%'",
        "SELECT 'unterminated FROM waf WHERE http_request.url LIKE '%b%",
    ],
)
def test_a_struct_is_not_named_when_another_could_be_meant(sql):
    assert lake.like_struct(sql, [_waf()]) == ""
    assert _like(sql, _waf()) == GENERAL_LIKE


@pytest.mark.parametrize("context", [{"plain": False}, {"allowed": False}])
def test_a_struct_is_not_named_unless_the_statement_is_plain_and_allowed(context):
    sql = "SELECT action FROM waf WHERE http_request.url LIKE '%b%'"

    assert _like(sql, _waf(), **context) == GENERAL_LIKE


def test_a_struct_is_not_named_for_two_sources_or_a_source_with_no_types():
    sql = "SELECT action FROM waf WHERE http_request.url LIKE '%b%'"
    untyped = lake.Source(
        name="waf",
        database="d",
        table="t",
        ocsf_version="1.1.0",
        columns=("action", "http_request"),
        partitions=(),
    )

    assert lake.like_struct(sql, [_waf(), _source()]) == ""
    assert lake.like_struct(sql, [untyped]) == ""
    assert lake.like_struct(sql, []) == ""


def test_the_like_message_carries_nothing_of_athenas_reason_and_keeps_the_limit():
    sql = "SELECT action FROM waf WHERE http_request.url LIKE '%b%'"
    for message in (_like(sql, _waf()), _like("SELECT 1", _waf())):
        assert len(message) <= 300 and message.endswith(TAIL)
        assert lake.scrub(message) == message
        for athenas in ("TYPE_MISMATCH", "line 1:", "row(", "varchar", "evaluate"):
            assert athenas not in message


def test_a_long_list_of_struct_fields_is_cut_short_before_the_query_id_is():
    fields = ",".join(f"a_rather_long_field_name_{n}:string" for n in range(12))
    source = _made(("wide",), (f"struct<{fields}>",))
    message = _like("SELECT 1 FROM cloud_trail_mgmt WHERE wide LIKE '%x%'", source)

    assert len(message) <= 300 and message.endswith(TAIL)
    assert "wide has: a_rather_long_field_name_0, " in message
    assert ", ..." in message and "a_rather_long_field_name_11" not in message


def test_the_like_message_is_typed_as_the_agents_own_mistake():
    sql = "SELECT action FROM waf WHERE http_request.url LIKE '%b%'"
    ctx = _context([_waf()])
    ctx.like_struct = lake.like_struct(sql, [_waf()])
    status = {
        "StateChangeReason": ROW_URL,
        "AthenaError": {"ErrorCategory": 2, "ErrorType": 1002},
    }

    assert lake._failure(ctx, QUERY_ID, status).kind == "invalid_args"
    assert lake._failure(ctx, QUERY_ID, _not_found("action.x")).kind == "invalid_args"


def test_the_same_like_message_arrives_by_query_id(monkeypatch):
    sources = {"route53": _source("route53")}
    failed = {
        "QueryExecution": {
            "Status": {
                "State": "FAILED",
                "StateChangeReason": ROW_QUERY,
                "AthenaError": {"ErrorCategory": 2, "ErrorType": 1002},
            }
        }
    }

    class Athena:
        def get_work_group(self, **_kwargs):
            return {
                "WorkGroup": {
                    "Configuration": {
                        "ResultConfiguration": {"OutputLocation": "s3://b/p/"}
                    }
                }
            }

        def start_query_execution(self, **_kwargs):
            return {"QueryExecutionId": QUERY_ID}

        def get_query_execution(self, **_kwargs):
            return failed

    monkeypatch.setattr(lake, "client", lambda *_a, **_k: Athena())
    monkeypatch.setattr(lake, "_output_checked", {})
    start, end = "2026-12-08T00:00:00Z", "2026-12-09T00:00:00Z"

    def context():
        ctx = _context([], plain=False)
        ctx.start, ctx.end = lake.parse_time(start, "start"), lake.parse_time(
            end, "end"
        )
        return ctx

    with pytest.raises(lake.LakeError) as now:
        lake.run_query(
            None,
            context(),
            "SELECT query.hostname FROM route53 WHERE query LIKE '%example.com%'",
            sources,
            lake.time.monotonic(),
        )
    with pytest.raises(lake.LakeError) as later:
        lake.collect(None, context(), QUERY_ID, sources, lake.time.monotonic())

    assert str(now.value) == str(later.value)
    assert str(now.value).startswith("query is a struct in route53, and LIKE")
