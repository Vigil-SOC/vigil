"""Unit tests for the threat-level scoring port.

Expected values are the reference engine's own test vectors
(RITA v5 analysis/analysis_test.go), so a passing suite means the port
agrees with the engine it mirrors, not merely with itself.
"""

import pytest

from core.ingestion.threat_scoring import (
    BEACON_THRESHOLDS,
    C2_OVER_DNS_THRESHOLDS,
    LONG_CONNECTION_THRESHOLDS,
    ScoreThresholds,
    beacon_threat_score,
    calculate_bucketed_score,
    long_connection_threat_score,
    score_pair_threat,
)


class TestBucketedScore:
    def test_positive_value_above_zero_base_scores_positive(self):
        # reference vector: value 1 against base 0 scores above zero
        score = calculate_bucketed_score(1, ScoreThresholds(0, 5, 10, 15))
        assert score > 0

    def test_zero_value_at_zero_base_scores_none(self):
        # reference vector: base 0 and value 0 lands exactly on the NONE category
        score = calculate_bucketed_score(0, ScoreThresholds(0, 5, 10, 15))
        assert score == pytest.approx(0.2, abs=0.0001)

    def test_below_base_scores_zero(self):
        assert calculate_bucketed_score(49, BEACON_THRESHOLDS) == 0.0

    def test_base_scores_low_boundary(self):
        # reference vector: the base threshold scores the NONE category, 0.20
        assert beacon_threat_score(0.50) == pytest.approx(0.20, abs=0.001)

    def test_just_below_low_is_just_below_low_category(self):
        # reference vector: low - 1 is very close to the LOW category score
        score = calculate_bucketed_score(74, BEACON_THRESHOLDS)
        assert score == pytest.approx(0.3995, abs=0.1)

    def test_low_threshold_scores_low_category(self):
        assert beacon_threat_score(0.75) == pytest.approx(0.40, abs=0.001)

    def test_midpoint_interpolates(self):
        # reference vector: halfway between low and medium scores 0.50
        midpoint = 75 + (90 - 75) / 2
        score = calculate_bucketed_score(midpoint, BEACON_THRESHOLDS)
        assert score == pytest.approx(0.50, abs=0.1)

    def test_medium_threshold_scores_medium_category(self):
        assert beacon_threat_score(0.90) == pytest.approx(0.60, abs=0.001)

    def test_high_threshold_scores_high_category(self):
        assert beacon_threat_score(1.00) == pytest.approx(0.80, abs=0.001)

    def test_above_high_is_capped(self):
        # values past the high threshold never exceed the HIGH category
        assert calculate_bucketed_score(1000, C2_OVER_DNS_THRESHOLDS) == pytest.approx(
            0.80, abs=0.001
        )
        assert calculate_bucketed_score(5000, C2_OVER_DNS_THRESHOLDS) == pytest.approx(
            0.80, abs=0.001
        )


class TestLongConnectionScore:
    def test_under_one_hour_is_not_a_threat(self):
        assert long_connection_threat_score(1800) == 0.0

    def test_one_hour_scores_none_category(self):
        assert long_connection_threat_score(3600) == pytest.approx(0.20, abs=0.001)

    def test_four_hours_scores_low_category(self):
        assert long_connection_threat_score(4 * 3600) == pytest.approx(0.40, abs=0.001)

    def test_eight_hours_scores_medium_category(self):
        assert long_connection_threat_score(8 * 3600) == pytest.approx(0.60, abs=0.001)

    def test_twelve_hours_or_more_scores_high_category(self):
        assert long_connection_threat_score(12 * 3600) == pytest.approx(
            0.80, abs=0.001
        )
        assert long_connection_threat_score(48 * 3600) == pytest.approx(
            0.80, abs=0.001
        )


class TestThresholds:
    def test_defaults_match_reference_configuration(self):
        assert (
            BEACON_THRESHOLDS.base,
            BEACON_THRESHOLDS.low,
            BEACON_THRESHOLDS.medium,
            BEACON_THRESHOLDS.high,
        ) == (50, 75, 90, 100)
        assert (
            LONG_CONNECTION_THRESHOLDS.base,
            LONG_CONNECTION_THRESHOLDS.low,
            LONG_CONNECTION_THRESHOLDS.medium,
            LONG_CONNECTION_THRESHOLDS.high,
        ) == (3600, 14400, 28800, 43200)
        assert (
            C2_OVER_DNS_THRESHOLDS.base,
            C2_OVER_DNS_THRESHOLDS.low,
            C2_OVER_DNS_THRESHOLDS.medium,
            C2_OVER_DNS_THRESHOLDS.high,
        ) == (100, 500, 800, 1000)

    def test_thresholds_must_ascend(self):
        with pytest.raises(ValueError):
            ScoreThresholds(base=50, low=50, medium=90, high=100)
        with pytest.raises(ValueError):
            ScoreThresholds(base=90, low=75, medium=50, high=100)


class TestPairThreat:
    def test_beacon_drives_the_base_score(self):
        threat = score_pair_threat(beacon_score=1.0, total_duration_seconds=60)
        assert threat.beacon_threat == pytest.approx(0.80, abs=0.001)
        assert threat.long_connection_threat == 0.0
        assert threat.strobe_threat == 0.0
        assert threat.base_score == pytest.approx(0.80, abs=0.001)

    def test_long_connection_drives_the_base_score(self):
        threat = score_pair_threat(beacon_score=0.5, total_duration_seconds=8 * 3600)
        assert threat.beacon_threat == pytest.approx(0.20, abs=0.001)
        assert threat.long_connection_threat == pytest.approx(0.60, abs=0.001)
        assert threat.base_score == pytest.approx(0.60, abs=0.001)

    def test_strobe_carries_fixed_score_and_skips_beacon(self):
        # the reference engine skips beacon scoring for a strobe pair
        threat = score_pair_threat(
            beacon_score=1.0, total_duration_seconds=60, is_strobe=True
        )
        assert threat.beacon_threat == 0.0
        assert threat.strobe_threat == pytest.approx(0.80, abs=0.001)
        assert threat.base_score == pytest.approx(0.80, abs=0.001)

    def test_strobe_pair_still_scores_long_connection(self):
        threat = score_pair_threat(
            beacon_score=0.0, total_duration_seconds=12 * 3600, is_strobe=True
        )
        assert threat.long_connection_threat == pytest.approx(0.80, abs=0.001)
        assert threat.base_score == pytest.approx(0.80, abs=0.001)

    def test_nothing_over_base_is_zero(self):
        threat = score_pair_threat(beacon_score=0.4, total_duration_seconds=300)
        assert threat.base_score == 0.0
