"""What the Security Lake tool tells an agent before it writes SQL.

The description is built from what discovery found, so each case below hands
``_describe`` a small discovery and reads the text it returns. Nothing here
reaches AWS.
"""

from datetime import datetime, timezone
from typing import Dict, Iterable, Tuple

import pytest

from core.integrations.amazon_security_lake import lake, tool

pytestmark = pytest.mark.unit

ALLOWED = "eu-central-1"
NOT_ALLOWED = "ap-southeast-2"

WINDOW = (
    "1. Time window: pass it in start and end, and leave it out of the SQL. The "
    "server limits every source to [start, end) by event time."
)
TIME_DT = "If your source exposes time_dt as a timestamp"
CLOUDTRAIL = "for CloudTrail management events AWS's examples use api.operation"

# The whole description for the two-region discovery below, as an agent gets it.
RENDERED = """\
Run one read-only Athena (Trino) SELECT or WITH statement over Amazon Security Lake (OCSF), in one AWS region per call. Use a source's short name as the table (e.g. SELECT ... FROM "cloud_trail_mgmt"); do not name Security Lake databases or tables.

Region: the region argument chooses the lake to query. It is not a filter on events. Start with a region listed below. A lake can hold other regions' events, so do not narrow a search for a global service such as IAM by event region.

SQL rules:
1. Time window: pass it in start and end, and leave it out of the SQL. The server limits every source to [start, end) by event time.
2. Filters: compare scalar fields, never a whole struct. Name a field by its dot path; for CloudTrail management events AWS's examples use api.operation (api.operation = 'AttachRolePolicy'). LIKE takes strings; = and IN need compatible types.
3. Other time comparisons: use a literal of the column's type, not a bare string. If your source exposes time_dt as a timestamp: time_dt >= TIMESTAMP '2026-11-01 00:00:00'.

Answers: a region that returns rows puts them under ocsf_events. A pointer-only region still runs the query and returns its query id, range and source names: no rows, counts or outcome. A query still running when the call ends keeps running; collect it with the same region and its query_id.

ap-southeast-2 [pointer only, no rows]: cloud_trail_mgmt (OCSF 1.1.0), vpc_flow (OCSF 1.1.0).
eu-central-1 [returns rows]: cloud_trail_mgmt (OCSF 1.1.0), vpc_flow (OCSF 1.1.0). Every source here has accountid and region columns."""


def _source(
    name: str,
    ocsf_version: str,
    columns: Iterable[str],
    partitions: Iterable[str] = (),
) -> lake.Source:
    return lake.Source(
        name=name,
        database="amazon_security_lake_glue_db_eu_central_1",
        table=f"amazon_security_lake_table_eu_central_1_{name}",
        ocsf_version=ocsf_version,
        columns=tuple(columns),
        partitions=tuple(partitions),
    )


def _found(
    regions: Dict[str, Iterable[lake.Source]], partition: str = "aws"
) -> lake.Discovery:
    return lake.Discovery(
        partition,
        {
            region: lake.RegionState(lake.READABLE, {s.name: s for s in sources})
            for region, sources in regions.items()
        },
    )


def _v2_sources() -> Tuple[lake.Source, lake.Source]:
    shared = ["accountid", "region", "time", "time_dt"]
    return (
        _source("cloud_trail_mgmt", "1.1.0", [*shared, "api", "cloud"]),
        _source("vpc_flow", "1.1.0", shared),
    )


def _v2() -> lake.Discovery:
    """Source version 2 in a region that returns rows and one that does not."""
    return _found({ALLOWED: _v2_sources(), NOT_ALLOWED: _v2_sources()})


def _v1() -> lake.Discovery:
    """Source version 1: no time_dt, and the account and region are partition keys."""
    cloudtrail = _source(
        "cloud_trail_mgmt",
        "1.0.0-rc.2",
        ["time", "api", "cloud"],
        ["eventday", "region", "accountid"],
    )
    return _found({ALLOWED: [cloudtrail]})


def _other_api() -> lake.Discovery:
    """A source that is not CloudTrail and happens to have a column named api."""
    return _found(
        {ALLOWED: [_source("edr_events", "unknown (custom source)", ["time", "api"])]}
    )


def _bare() -> lake.Discovery:
    """A source with none of the columns an example or a sentence depends on."""
    return _found(
        {ALLOWED: [_source("edr_events", "unknown (custom source)", ["payload"])]}
    )


def _describe(found: lake.Discovery) -> str:
    return tool._describe(found, (ALLOWED,))


def _line(text: str, region: str) -> str:
    return next(line for line in text.splitlines() if line.startswith(f"{region} ["))


@pytest.mark.parametrize("build", [_v2, _v1, _other_api, _bare])
def test_the_description_never_names_cloud_account_uid(build):
    found = build()

    text = _describe(found)

    assert "cloud.account" not in text
    assert "to keep each row's provenance" not in text


@pytest.mark.parametrize("build", [_v2, _v1, _other_api, _bare])
def test_the_three_sql_rules_are_numbered_under_one_heading(build):
    found = build()

    lines = _describe(found).splitlines()

    at = lines.index("SQL rules:")
    assert [line[:3] for line in lines[at + 1 : at + 4]] == ["1. ", "2. ", "3. "]
    assert lines[at + 1] == WINDOW
    assert lines[at + 2].startswith("2. Filters: compare scalar fields, never a whole")
    assert lines[at + 3].startswith("3. Other time comparisons: use a literal of the")


def test_a_regions_line_reports_only_that_the_columns_exist():
    found = _v2()

    line = _line(_describe(found), ALLOWED)

    assert line.endswith("Every source here has accountid and region columns.")


def test_a_regions_line_counts_partition_keys_as_columns():
    found = _v1()

    line = _line(_describe(found), ALLOWED)

    assert line.endswith("Every source here has accountid and region columns.")


def test_a_regions_line_names_the_sources_that_have_the_columns_when_some_do_not():
    cloudtrail, _ = _v2_sources()
    other = _source("edr_events", "unknown (custom source)", ["payload"])
    found = _found({ALLOWED: [cloudtrail, other]})

    line = _line(_describe(found), ALLOWED)

    assert line.endswith("accountid and region are columns of: cloud_trail_mgmt.")


def test_a_regions_line_says_nothing_of_the_columns_when_no_source_has_them():
    found = _bare()

    line = _line(_describe(found), ALLOWED)

    assert (
        line == f"{ALLOWED} [returns rows]: edr_events (OCSF unknown (custom source))."
    )


@pytest.mark.parametrize("build, shown", [(_v2, True), (_v1, False), (_bare, False)])
def test_the_time_dt_example_needs_a_source_that_lists_time_dt(build, shown):
    found = build()

    text = _describe(found)

    assert (TIME_DT in text) is shown
    assert ("TIMESTAMP '" in text) is shown


@pytest.mark.parametrize(
    "build, shown", [(_v2, True), (_v1, True), (_other_api, False), (_bare, False)]
)
def test_the_cloudtrail_example_needs_cloud_trail_mgmt_with_api(build, shown):
    found = build()

    text = _describe(found)

    assert (CLOUDTRAIL in text) is shown
    assert ("api.operation" in text) is shown


def test_examples_come_only_from_regions_that_return_rows():
    found = _found({NOT_ALLOWED: _v2_sources()})

    text = _describe(found)

    assert TIME_DT not in text
    assert CLOUDTRAIL not in text


def test_examples_are_worded_as_conditions_not_as_facts():
    found = _v2()

    text = _describe(found)

    assert (
        "If your source exposes time_dt as a timestamp: time_dt >= TIMESTAMP "
        "'2026-11-01 00:00:00'."
    ) in text
    assert "AWS's examples use api.operation (api.operation = " in text
    assert "time_dt is a timestamp" not in text


def test_the_description_separates_the_queried_region_from_an_events_region():
    found = _v2()

    text = _describe(found)

    assert "Region: the region argument chooses the lake to query." in text
    assert "It is not a filter on events." in text
    assert "A lake can hold other regions' events" in text
    assert "do not narrow a search for a global service such as IAM by event" in text


def test_the_description_says_to_start_with_a_listed_region():
    found = _v2()

    text = _describe(found)

    assert "Start with a region listed below." in text
    assert "use only" not in text.lower()


def test_the_description_names_no_region_that_discovery_did_not_find():
    found = _v2()

    text = _describe(found)

    assert "us-east-1" not in text


def test_like_takes_strings_and_equality_takes_compatible_types():
    found = _bare()

    text = _describe(found)

    assert "LIKE takes strings; = and IN need compatible types." in text
    assert "never a whole struct" in text


def test_a_region_not_allowed_keeps_its_line_unchanged():
    found = _v2()

    line = _line(_describe(found), NOT_ALLOWED)

    assert line == (
        f"{NOT_ALLOWED} [pointer only, no rows]: cloud_trail_mgmt (OCSF 1.1.0), "
        "vpc_flow (OCSF 1.1.0)."
    )


def test_a_region_with_no_lake_names_the_readable_regions():
    found = _v2()

    message = tool._no_lake("us-east-1", found)

    assert message == (
        "No Security Lake source is readable in us-east-1. Readable regions: "
        "ap-southeast-2, eu-central-1. The region argument chooses a lake; an "
        "event's own region is in the region column."
    )


def test_a_region_with_no_lake_says_so_when_no_region_is_readable():
    found = lake.Discovery("aws", {})

    message = tool._no_lake("us-east-1", found)

    assert "Readable regions: none." in message


def test_the_rendered_description_matches_the_design():
    found = _v2()

    text = _describe(found)

    assert text == RENDERED
    assert lake.scrub(text) == text


def test_the_pointer_sentence_names_only_what_a_pointer_holds():
    found = _v2()
    ctx = lake.QueryContext(
        region=NOT_ALLOWED,
        allowed=False,
        workgroup="primary",
        max_results=100,
        start=datetime(2026, 11, 1, tzinfo=timezone.utc),
        end=datetime(2026, 11, 2, tzinfo=timezone.utc),
        sources=list(_v2_sources()),
    )

    text = _describe(found)
    pointer = lake.withheld(ctx, "0a1b2c3d-1111-2222-3333-444455556666")

    assert (
        "A pointer-only region still runs the query and returns its query id, "
        "range and source names: no rows, counts or outcome."
    ) in text
    assert "Every answer reports" not in text
    assert {"query_id", "start", "end", "sources"} <= set(pointer)
    assert not {"row_count", "bytes_scanned", "ocsf_events"} & set(pointer)


def test_a_source_other_than_cloudtrail_is_the_from_example_when_cloudtrail_is_absent():
    found = _other_api()

    text = _describe(found)

    assert '(e.g. SELECT ... FROM "edr_events")' in text


def test_a_source_named_with_a_reserved_word_is_quoted_in_the_from_example():
    reserved = _source("group", "unknown (custom source)", ["time", "payload"])
    found = _found({ALLOWED: [reserved]})
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    end = datetime(2026, 11, 2, tzinfo=timezone.utc)

    text = _describe(found)
    bound, used = lake.build_sql(
        'SELECT * FROM "group" LIMIT 1', {"group": reserved}, start, end
    )

    assert '(e.g. SELECT ... FROM "group")' in text
    assert "FROM group)" not in text
    assert [source.name for source in used] == ["group"]
    assert bound.startswith('WITH "group" AS (')
