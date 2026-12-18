"""Glue column types, parsed and listed as the paths an agent can name.

The table below is Athena ``DESCRIBE`` output for a source-version-2 CloudTrail
management table, names and types only, normalized to Hive syntax (no spaces).
It has not yet been compared with the Glue ``GetTables`` entry discovery reads.
Nothing here reaches AWS.
"""

import pytest

from core.integrations.amazon_security_lake import lake, schema

pytestmark = pytest.mark.unit


def _flatten(columns, partitions=()):
    return schema.flatten(columns, partitions, lake.scrub)


CLOUDTRAIL_COLUMNS = (
    (
        "metadata",
        "struct<product:struct<version:string,name:string,vendor_name:string,"
        "feature:struct<name:string>>,event_code:string,uid:string,"
        "profiles:array<string>,version:string>",
    ),
    ("time", "bigint"),
    ("time_dt", "timestamp"),
    ("cloud", "struct<region:string,provider:string>"),
    (
        "api",
        "struct<response:struct<error:string,message:string,data:string>,"
        "operation:string,version:string,service:struct<name:string>,"
        "request:struct<data:string,uid:string>>",
    ),
    ("dst_endpoint", "struct<svc_name:string>"),
    (
        "actor",
        "struct<user:struct<type:string,name:string,uid_alt:string,uid:string,"
        "account:struct<uid:string>,credential_uid:string>,"
        "session:struct<created_time_dt:timestamp,is_mfa:boolean,issuer:string>,"
        "invoked_by:string,idp:struct<name:string>>",
    ),
    ("http_request", "struct<user_agent:string>"),
    ("src_endpoint", "struct<uid:string,ip:string,domain:string>"),
    (
        "session",
        "struct<uid:string,uid_alt:string,credential_uid:string,issuer:string>",
    ),
    ("policy", "struct<uid:string>"),
    (
        "resources",
        "array<struct<uid:string,owner:struct<account:struct<uid:string>>,"
        "type:string>>",
    ),
    ("class_name", "string"),
    ("class_uid", "int"),
    ("category_name", "string"),
    ("category_uid", "int"),
    ("severity_id", "int"),
    ("severity", "string"),
    ("user", "struct<uid_alt:string,uid:string,name:string>"),
    ("activity_name", "string"),
    ("activity_id", "int"),
    ("type_uid", "bigint"),
    ("type_name", "string"),
    ("status", "string"),
    ("is_mfa", "boolean"),
    ("unmapped", "map<string,string>"),
    ("accountid", "string"),
    ("region", "string"),
    ("asl_version", "string"),
    (
        "observables",
        "array<struct<name:string,value:string,type:string,type_id:int>>",
    ),
)


def test_struct_array_and_map_types_parse_into_a_tree():
    api = schema.parse(dict(CLOUDTRAIL_COLUMNS)["api"])
    assert api.kind == schema.STRUCT
    assert [name for name, _ in api.fields] == [
        "response",
        "operation",
        "version",
        "service",
        "request",
    ]
    request = dict(api.fields)["request"]
    assert request.kind == schema.STRUCT
    assert [name for name, _ in request.fields] == ["data", "uid"]

    resources = schema.parse(dict(CLOUDTRAIL_COLUMNS)["resources"])
    assert resources.kind == schema.ARRAY
    assert resources.item.kind == schema.STRUCT

    unmapped = schema.parse("map<string,string>")
    assert unmapped.kind == schema.MAP
    assert (unmapped.key.type, unmapped.value.type) == ("string", "string")

    assert schema.parse("decimal(3, 1)") == schema.Node(
        schema.SCALAR, type="decimal(3,1)"
    )


def test_spaces_inside_a_type_string_do_not_change_the_tree():
    spaced = "struct<region: string, provider: string>"
    assert schema.parse(spaced) == schema.parse(dict(CLOUDTRAIL_COLUMNS)["cloud"])


@pytest.mark.parametrize(
    "text",
    [
        "",
        "struct<",
        "struct<>",
        "struct<region string>",
        "array<string",
        "map<string>",
        "string>",
        "struct<a:string>>",
        "<string>",
        None,
        "array",
        "struct",
        "frobnicate",
        "timestamp(3)",
        "string(10)",
        "row(a varchar)",
    ],
)
def test_a_type_the_parser_does_not_know_becomes_an_unknown_leaf(text):
    assert schema.parse(text) == schema.Node(schema.UNKNOWN)
    assert _flatten([("odd", text)]).leaves == (("odd", "unknown"),)


def test_every_leaf_of_the_cloudtrail_table_is_listed_with_its_type():
    listing = _flatten(CLOUDTRAIL_COLUMNS)
    leaves = dict(listing.leaves)

    assert listing.hidden == 0
    assert len(listing.leaves) == 67
    assert leaves["accountid"] == "string"
    assert leaves["time"] == "bigint"
    assert leaves["time_dt"] == "timestamp"
    assert leaves["cloud.region"] == "string"
    assert leaves["api.operation"] == "string"
    assert leaves["api.service.name"] == "string"
    assert leaves["actor.user.uid"] == "string"
    assert leaves["unmapped"] == "map<string,string>"
    assert leaves["metadata.profiles"] == "array<string>"
    assert not [path for path in leaves if path.startswith("cloud.account")]
    # What the recorded queries guessed, and what the table holds instead.
    for guessed in ("status_id", "dst_endpoint.ip", "api.request.parameters"):
        assert guessed not in leaves
    assert leaves["status"] == "string"
    assert [p for p in leaves if p.startswith("dst_endpoint")] == [
        "dst_endpoint.svc_name"
    ]
    assert [p for p in leaves if p.startswith("api.request")] == [
        "api.request.data",
        "api.request.uid",
    ]
    # Glue's column order, then depth first.
    assert [path for path, _ in listing.leaves][:3] == [
        "metadata.product.version",
        "metadata.product.name",
        "metadata.product.vendor_name",
    ]


def test_fields_inside_an_array_are_marked_with_brackets():
    leaves = dict(_flatten(CLOUDTRAIL_COLUMNS).leaves)
    assert leaves["resources[].uid"] == "string"
    assert leaves["resources[].owner.account.uid"] == "string"
    assert leaves["observables[].type_id"] == "int"
    assert "resources" not in leaves


def test_a_struct_inside_a_map_is_not_opened():
    listing = _flatten([("tags", "map<string,struct<a:string,b:int>>")])
    assert listing.leaves == (("tags", "map<string,struct>"),)


def test_a_partition_key_is_listed_and_marked():
    listing = _flatten([("time_dt", "timestamp")], [("eventday", "string")])
    assert listing.leaves == (
        ("time_dt", "timestamp"),
        ("eventday", "string partition"),
    )


def test_a_name_that_is_not_a_plain_identifier_is_counted_and_not_shown():
    listing = _flatten(
        [
            ("event-name", "string"),
            ("actor", "struct<user:struct<uid:string>,odd-field:struct<x:string>>"),
            ("x" * 65, "string"),
        ]
    )
    assert listing.leaves == (("actor.user.uid", "string"),)
    assert listing.hidden == 3


def test_a_name_scrub_would_change_is_not_shown():
    listing = _flatten(
        [("timeout_ms", "bigint"), ("api", "struct<timeout:int,operation:string>")]
    )
    assert listing.leaves == (("api.operation", "string"),)
    assert listing.hidden == 2
    shown = " ".join(path for path, _ in listing.leaves)
    assert lake.scrub(shown) == shown


def test_a_column_glue_gives_no_type_is_still_listed():
    listing = _flatten([("accountid", "string"), ("odd", None)])
    assert listing.leaves == (("accountid", "string"), ("odd", "unknown"))


@pytest.mark.parametrize(
    "text",
    ["boolean", "tinyint", "int", "integer", "bigint", "double", "date", "binary"],
)
def test_the_scalar_words_of_athena_ddl_are_read(text):
    assert schema.parse(text) == schema.Node(schema.SCALAR, type=text)


def test_scalar_arguments_are_kept_without_spaces():
    assert schema.parse("decimal(15)").type == "decimal(15)"
    assert schema.parse("varchar( 10 )").type == "varchar(10)"
    assert schema.parse("char(3)").type == "char(3)"


@pytest.mark.parametrize(
    "struct",
    [
        "struct<`my field`:string,ok:string>",
        'struct<"my field":string,ok:string>',
        "struct<my field:string,ok:string>",
        "struct<`a:b`:string,ok:string>",
        "struct<`tick``name`:struct<x:int>,ok:string>",
    ],
)
def test_a_field_that_cannot_be_shown_does_not_take_its_siblings_with_it(struct):
    listing = _flatten([("s", struct)])
    assert listing.leaves == (("s.ok", "string"),)
    assert listing.hidden == 1


def test_a_name_must_be_a_plain_identifier_to_its_last_character():
    assert not schema.plain("abc\n")
    listing = _flatten([("abc\n", "string"), ("s", "struct<`x\n`:string,y:int>")])
    assert listing.leaves == (("s.y", "int"),)
    assert listing.hidden == 2


def test_a_reserved_word_is_shown_in_double_quotes():
    listing = _flatten(
        [
            ("group", "string"),
            ("span", "struct<end:int,first:struct<order:string>,line:int>"),
            ("items", "array<struct<table:string>>"),
        ]
    )
    assert listing.leaves == (
        ('"group"', "string"),
        ('span."end"', "int"),
        ('span."first"."order"', "string"),
        ("span.line", "int"),
        ('items[]."table"', "string"),
    )
    assert listing.hidden == 0


def test_no_name_in_the_cloudtrail_table_is_reserved():
    names = {
        part
        for path, _ in _flatten(CLOUDTRAIL_COLUMNS).leaves
        for part in path.replace("[]", "").split(".")
    }
    assert not [name for name in names if name.startswith('"')]
    # user and time are reserved in Athena DDL only, not in SELECT statements.
    assert "user" in names and "time" in names
    assert not {"user", "time"} & schema.RESERVED
