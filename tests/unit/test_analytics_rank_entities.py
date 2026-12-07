"""Affected entities: how (severity, entity value, sightings) rows become the ranked list."""

from core.reporting.analytics_service import rank_entities


def test_counts_each_sighting_and_weighs_severity():
    rows = [
        ("critical", "host-a", 1),
        ("high", "host-a", 1),
        ("low", "host-b", 1),
        ("medium", "host-b", 1),
    ]
    assert rank_entities(rows, limit=15) == [
        {
            "entity": "host-a",
            "count": 2,
            "critical": 1,
            "high": 1,
            "medium": 0,
            "low": 0,
            "riskScore": 15,
        },
        {
            "entity": "host-b",
            "count": 2,
            "critical": 0,
            "high": 0,
            "medium": 1,
            "low": 1,
            "riskScore": 3,
        },
    ]


def test_a_grouped_row_counts_as_many_sightings():
    ranked = rank_entities([("high", "host-a", 3), ("low", "host-a", 2)], limit=15)
    assert ranked[0]["count"] == 5
    assert ranked[0]["high"] == 3
    assert ranked[0]["riskScore"] == 17


def test_values_with_the_same_text_are_one_entity():
    ranked = rank_entities([("low", 42, 1), ("low", "42", 1)], limit=15)
    assert [(e["entity"], e["count"]) for e in ranked] == [("42", 2)]


def test_skips_empty_values_and_the_null_string():
    rows = [("high", v, 1) for v in (None, "", 0, "null", [])]
    assert rank_entities(rows, limit=15) == []


def test_a_missing_severity_counts_as_low_and_an_unknown_one_only_as_a_sighting():
    ranked = rank_entities([(None, "host-a", 1), ("weird", "host-a", 1)], limit=15)
    assert ranked[0]["count"] == 2
    assert ranked[0]["low"] == 1
    assert ranked[0]["riskScore"] == 1


def test_a_value_that_is_not_text_is_named_by_its_text():
    ranked = rank_entities([("low", 42, 1), ("low", ["h1"], 1)], 15)
    assert [e["entity"] for e in ranked] == ["42", "['h1']"]


def test_ties_are_ordered_by_name_and_the_list_is_cut_at_the_limit():
    rows = [("low", "b", 1), ("low", "c", 1), ("low", "a", 1)]
    assert [e["entity"] for e in rank_entities(rows, limit=2)] == ["a", "b"]
