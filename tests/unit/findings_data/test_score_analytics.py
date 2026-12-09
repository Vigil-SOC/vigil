"""Score analytics: one bin rule for the histogram and the alert budget."""

from datetime import datetime, timedelta

import pytest
from findings_synthetic import NOW, finding, insert_findings, needs_pg, probe

from core.reporting import score_analytics as sa


def _counts(scores):
    counts = {}
    for score in scores:
        k = sa.score_bin(score)
        counts[k] = counts.get(k, 0) + 1
    return counts


def test_twenty_bins_and_nineteen_thresholds():
    assert len(sa.THRESHOLDS) == 19
    assert sa.THRESHOLDS[0] == 0.05 and sa.THRESHOLDS[-1] == 0.95
    assert sa.THRESHOLDS[2] == 0.15  # the same double as the literal
    bins = sa.histogram({})
    assert len(bins) == 20
    assert (bins[0]["lower"], bins[0]["upper"]) == (0.0, 0.05)
    assert (bins[-1]["lower"], bins[-1]["upper"]) == (0.95, 1.0)


@pytest.mark.parametrize(
    "score, expected",
    [(0.0, 0), (0.0499, 0), (0.05, 1), (0.15, 3), (0.9499, 18), (0.95, 19), (1.0, 19)],
)
def test_a_score_on_a_threshold_belongs_to_the_bin_above(score, expected):
    assert sa.score_bin(score) == expected


def test_out_of_range_scores_land_in_the_end_bins():
    assert sa.score_bin(-0.2) == 0
    assert sa.score_bin(1.7) == 19


def test_budget_is_exact_against_threshold_comparisons():
    scores = [i / 1000 for i in range(1001)] + [0.15, 0.3, 0.45, 0.6, 0.75, 0.9]
    budget = sa.alert_budget(_counts(scores))
    for row in budget:
        expected = sum(1 for s in scores if s >= row["threshold"])
        assert row["count"] == expected, row["threshold"]
        assert row["share"] == expected / len(scores)


def test_budget_share_is_none_without_scores():
    assert all(row["share"] is None for row in sa.alert_budget({}))


def test_scored_share_per_source_has_no_product_names():
    shares = sa.source_shares(
        [
            {"data_source": "siem_a", "total": 4, "scored": 0},
            {"data_source": "scorer_x", "total": 10, "scored": 10},
            {"data_source": "edr_b", "total": 0, "scored": 0},
        ]
    )
    assert [s["data_source"] for s in shares] == ["scorer_x", "siem_a", "edr_b"]
    assert shares[0]["scored_share"] == 1.0
    assert shares[1]["unscored"] == 4 and shares[1]["scored_share"] == 0.0
    assert shares[2]["scored_share"] is None


def test_assemble_shape():
    start, end = NOW - timedelta(days=7), NOW
    body = sa.assemble(
        time_range="7d",
        start=start,
        end=end,
        unit="day",
        data_source=None,
        bin_counts={0: 2, 19: 1},
        drift=[
            {"bucket": NOW - timedelta(days=1), "count": 3, "median": 0.2, "p99": 0.97}
        ],
        sources=[
            {"data_source": "scorer_x", "total": 3, "scored": 3},
            {"data_source": "siem_a", "total": 5, "scored": 0},
        ],
    )
    assert body["scored"] == 3 and body["unscored"] == 5 and body["total"] == 8
    assert body["window_start"].endswith("Z")
    assert body["drift"]["unit"] == "day"
    assert body["drift"]["points"][0]["p99"] == 0.97
    assert body["alert_budget"][-1] == {"threshold": 0.95, "count": 1, "share": 1 / 3}
    assert set(body) >= {"histogram", "alert_budget", "sources", "thresholds"}


def test_analytics_window_accepts_ninety_days_and_custom_bounds():
    from core.reporting.analytics_service import analytics_window, time_series_key

    start, end, unit = analytics_window("90d")
    assert timedelta(days=89) < end - start <= timedelta(days=90)
    assert unit == "day"
    to = datetime(2026, 1, 2)
    start, end, unit = analytics_window("24h", None, to)
    assert (start, end, unit) == (datetime(2026, 1, 1), to, "hour")
    assert time_series_key("7d", "day", custom=False) == "7d"
    assert time_series_key("7d", "hour", custom=True) == "24h"


def test_scores_route_needs_findings_read_on_top_of_platform_read():
    from services.api.routers import analytics

    route = next(r for r in analytics.router.routes if r.path == "/analytics/scores")
    gates = {d.dependency.permission for d in route.dependencies}
    assert gates == {"platform.read", "findings.read"}
    router_gate = analytics.router.dependencies[0].dependency.permission
    assert router_gate == "platform.read"


# --- Against Postgres --------------------------------------------------------


@needs_pg
def test_sql_bins_match_python_bins(pg):
    from sqlalchemy.orm import Session

    edges = [0.0, 0.05, 0.1, 0.15, 0.2, 0.3, 0.45, 0.5, 0.55, 0.7, 0.95, 1.0]
    nudged = [e + d for e in edges for d in (-1e-12, 0.0, 1e-12) if 0 <= e + d <= 1]
    rows = [
        finding(f"s-{i}", "scorer_x", score=s, minutes_ago=5 + i)
        for i, s in enumerate(nudged)
    ]
    rows += [finding("u-1", "siem_a"), *probe()]
    insert_findings(pg, rows)
    with pg() as session:
        assert isinstance(session, Session)
        body = sa.score_analytics(
            session,
            time_range="30d",
            start=NOW - timedelta(days=30),
            end=NOW,
            unit="day",
        )
    assert {b["bin"]: b["count"] for b in body["histogram"] if b["count"]} == _counts(
        nudged
    )
    assert body["scored"] == len(nudged)
    assert body["unscored"] == 1
    assert "probe" not in {s["data_source"] for s in body["sources"]}
    for row in body["alert_budget"]:
        assert row["count"] == sum(1 for s in nudged if s >= row["threshold"])
    [point] = body["drift"]["points"]
    assert point["count"] == len(nudged)
    assert 0 <= point["median"] <= point["p99"] <= 1


@needs_pg
def test_sql_filters_one_source(pg):
    insert_findings(
        pg,
        [
            finding("a", "scorer_x", score=0.9),
            finding("b", "scorer_y", score=0.1),
            finding("c", "siem_a"),
        ],
    )
    with pg() as session:
        body = sa.score_analytics(
            session,
            time_range="7d",
            start=NOW - timedelta(days=7),
            end=NOW,
            unit="hour",
            data_source="scorer_y",
        )
    assert body["scored"] == 1
    assert [s["data_source"] for s in body["sources"]] == ["scorer_y"]
    assert body["histogram"][2]["count"] == 1
