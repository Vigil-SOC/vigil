"""Unit tests for the beacon scoring port.

Expected values are the reference engine's own test vectors (RITA v5
analysis/beacons_test.go), so a passing suite means the port agrees with the
engine it mirrors, not merely with itself.
"""

import math

import pytest

from core.ingestion.beacon_scoring import (
    DEFAULT_CONFIG,
    BeaconScoringConfig,
    ConnectionRecord,
    _bimodal_fit_score,
    _coefficient_of_variation_score,
    _duration_score,
    _frequency_counts,
    _round3,
    parse_conn_log_tsv,
    score_beacon,
    score_conn_log,
)

BASE = 1517338924


def _series(interval: int, count: int, start: int = BASE) -> list[int]:
    return [start + interval * i for i in range(count)]


class TestRound3:
    def test_rounds_half_away_from_zero(self):
        assert _round3(0.0835) == 0.084
        assert _round3(-0.0835) == -0.084

    def test_truncates_below_half(self):
        assert _round3(0.0834) == 0.083


class TestScoreBeacon:
    def test_perfect_beacon_scores_one(self):
        timestamps = _series(3600, 24)
        sizes = [1000] * 24
        result = score_beacon(timestamps, sizes, BASE, BASE + 24 * 3600)
        assert result.score == 1.0
        assert result.timestamp_score == 1.0
        assert result.datasize_score == 1.0
        assert result.histogram_score == 1.0
        assert result.duration_score == 1.0

    def test_perfect_intervals_timestamp_score(self):
        result = score_beacon(_series(60, 10), [500] * 10, BASE, BASE + 3600)
        assert result.timestamp_score == 1.0
        assert result.timestamp_mode == 60
        assert result.timestamp_mode_count == 9

    def test_closely_valued_intervals(self):
        # intervals 98,99,99,100,100,100,101,101,102 -> reference score 0.995
        timestamps = [
            BASE,
            BASE + 98,
            BASE + 197,
            BASE + 296,
            BASE + 396,
            BASE + 496,
            BASE + 596,
            BASE + 697,
            BASE + 798,
            BASE + 900,
        ]
        result = score_beacon(timestamps, [500] * 10, BASE, BASE + 3600)
        assert result.timestamp_score == pytest.approx(0.995, abs=0.001)
        assert result.timestamp_mode == 100
        assert result.timestamp_mode_count == 3

    def test_bimodal_intervals(self):
        # alternating 98/300 intervals -> reference score 0.746
        timestamps = [
            BASE,
            BASE + 98,
            BASE + 398,
            BASE + 496,
            BASE + 796,
            BASE + 894,
            BASE + 1194,
            BASE + 1292,
            BASE + 1592,
            BASE + 1690,
            BASE + 1990,
        ]
        result = score_beacon(timestamps, [500] * 11, BASE, BASE + 7200)
        assert result.timestamp_score == pytest.approx(0.746, abs=0.001)

    def test_random_intervals_score_low(self):
        timestamps = [
            BASE,
            BASE + 1,
            BASE + 300,
            BASE + 325,
            BASE + 5300,
            BASE + 5390,
            BASE + 5392,
            BASE + 5434,
            BASE + 5934,
            BASE + 7434,
        ]
        result = score_beacon(timestamps, [500] * 10, BASE, BASE + 7200)
        assert result.timestamp_score == pytest.approx(0.083, abs=0.001)

    def test_too_few_timestamps_raises(self):
        with pytest.raises(ValueError):
            score_beacon([BASE, BASE + 1, BASE + 2], [100, 200, 300], BASE, BASE + 3600)

    def test_invalid_window_raises(self):
        with pytest.raises(ValueError):
            score_beacon(_series(60, 10), [500] * 10, BASE, BASE)


class TestCoefficientOfVariation:
    def test_uniform_distribution_scores_one(self):
        assert _coefficient_of_variation_score([1] * 10) == 1.0

    def test_normal_distribution(self):
        freqs = [950, 970, 990, 1010, 1030, 1050, 1070]
        assert _coefficient_of_variation_score(freqs) == pytest.approx(0.96, abs=0.001)

    def test_high_cv_scores_zero(self):
        freqs = [1, 5, 10, 50, 100, 500, 1000, 5000, 10000]
        assert _coefficient_of_variation_score(freqs) == 0.0

    def test_zero_total_raises(self):
        with pytest.raises(ValueError):
            _coefficient_of_variation_score([0, 0, 0])


class TestFrequencyCounts:
    def test_flat_histogram(self):
        freq_count, total_bars, longest_run = _frequency_counts([2] * 10, 0.05)
        assert freq_count == {2: 10}
        assert total_bars == 10
        assert longest_run == 10

    def test_gaps_break_the_run(self):
        freq_count, total_bars, longest_run = _frequency_counts(
            [2, 0, 2, 0, 2, 0, 2, 0, 2, 0], 0.05
        )
        assert freq_count == {2: 5}
        assert total_bars == 5
        assert longest_run == 1

    def test_closely_valued_bars_share_a_mode(self):
        histogram = [900, 901, 899, 900, 899, 902, 900, 901]
        freq_count, total_bars, longest_run = _frequency_counts(histogram, 0.05)
        assert freq_count == {874: 8}
        assert total_bars == 8
        assert longest_run == 8

    def test_wraparound_run(self):
        histogram = [
            2002,
            2000,
            1999,
            2005,
            1990,
            0,
            0,
            0,
            0,
            0,
            0,
            2000,
            2001,
            2002,
            2003,
            2004,
        ]
        freq_count, total_bars, longest_run = _frequency_counts(histogram, 0.05)
        assert freq_count == {1919: 10}
        assert total_bars == 10
        assert longest_run == 10


class TestBimodalFit:
    def test_flat_histogram_caps_at_one(self):
        freq_count = {1: 24}
        assert _bimodal_fit_score(freq_count, 24, 1, 11) == 1.0

    def test_two_modes_fit(self):
        freq_count = {2: 10, 4: 10}
        assert _bimodal_fit_score(freq_count, 20, 1, 11) == 1.0

    def test_below_min_hours_scores_zero(self):
        assert _bimodal_fit_score({2: 5}, 5, 1, 11) == 0.0

    def test_low_min_hours_floor(self):
        # a min_hours below 6 is overridden back to 11 by the reference rule
        assert _bimodal_fit_score({2: 8}, 8, 1, 3) == 0.0


class TestDurationScore:
    def test_full_coverage_and_consistency(self):
        config = BeaconScoringConfig()
        coverage, consistency, score = _duration_score(
            BASE, BASE + 24 * 3600, BASE, BASE + 24 * 3600, 24, 24, config
        )
        assert (coverage, consistency, score) == (1.0, 1.0, 1.0)

    def test_half_coverage(self):
        config = BeaconScoringConfig()
        coverage, consistency, score = _duration_score(
            BASE, BASE + 24 * 3600, BASE + 12 * 3600, BASE + 24 * 3600, 6, 0, config
        )
        assert coverage == pytest.approx(0.5)
        assert consistency == 0.0
        assert score == pytest.approx(0.5)

    def test_consistency_can_win(self):
        config = BeaconScoringConfig()
        coverage, consistency, score = _duration_score(
            BASE, BASE + 24 * 3600, BASE + 12 * 3600, BASE + 24 * 3600, 12, 12, config
        )
        assert coverage == pytest.approx(0.5)
        assert consistency == 1.0
        assert score == 1.0

    def test_below_min_hours_scores_zero(self):
        config = BeaconScoringConfig()
        coverage, consistency, score = _duration_score(
            BASE, BASE + 24 * 3600, BASE, BASE + 3600, 5, 5, config
        )
        assert score == 0.0


class TestWeightedScore:
    def test_custom_weights(self):
        config = BeaconScoringConfig(
            timestamp_weight=0.2,
            datasize_weight=0.2,
            duration_weight=0.3,
            histogram_weight=0.3,
        )
        assert math.isclose(
            config.timestamp_weight
            + config.datasize_weight
            + config.duration_weight
            + config.histogram_weight,
            1.0,
        )

    def test_weights_must_sum_to_one(self):
        with pytest.raises(ValueError):
            BeaconScoringConfig(timestamp_weight=0.5)


class TestConnLogParsing:
    TSV = "\n".join(
        [
            "#separator \\x09",
            "#set_separator\t,",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\torig_bytes\tresp_bytes\tduration",
            "#types\ttime\tstring\taddr\tport\taddr\tport\tcount\tcount\tinterval",
            f"{BASE}.0\tC1\t10.0.0.1\t1000\t93.1.1.1\t443\t100\t200\t1.5",
            f"{BASE + 60}.0\tC2\t10.0.0.1\t1001\t93.1.1.1\t443\t100\t-\t-",
            f"{BASE + 120}.0\tC3\t10.0.0.2\t1002\t93.1.1.1\t443\t-\t-\t0.5",
            f"{BASE + 180}.0\tC4\t10.0.0.1\t1003\t93.1.1.1\t443\t100\t200\t2.25",
        ]
    )

    def test_skips_unset_orig_bytes(self, tmp_path):
        path = tmp_path / "conn.log"
        path.write_text(self.TSV)
        records = parse_conn_log_tsv(path)
        assert len(records) == 3
        assert all(record.source == "10.0.0.1" for record in records)

    def test_dash_resp_bytes_counts_zero(self, tmp_path):
        path = tmp_path / "conn.log"
        path.write_text(self.TSV)
        records = parse_conn_log_tsv(path)
        assert records[0].total_bytes == 300
        assert records[1].total_bytes == 100

    def test_duration_column_parsed(self, tmp_path):
        path = tmp_path / "conn.log"
        path.write_text(self.TSV)
        records = parse_conn_log_tsv(path)
        assert records[0].duration == 1.5
        assert records[1].duration == 0.0  # '-' is unset
        assert records[2].duration == 2.25

    def test_missing_duration_column_defaults_to_zero(self, tmp_path):
        tsv = "\n".join(
            [
                "#fields\tts\tid.orig_h\tid.resp_h\torig_bytes\tresp_bytes",
                "#types\ttime\taddr\taddr\tcount\tcount",
                f"{BASE}.0\t10.0.0.1\t93.1.1.1\t100\t200",
            ]
        )
        path = tmp_path / "conn.log"
        path.write_text(tsv)
        records = parse_conn_log_tsv(path)
        assert records[0].duration == 0.0


class TestScoreConnLog:
    def test_ranks_beacons_above_noise(self):
        records = []
        for i in range(24):
            records.append(
                ConnectionRecord(BASE + i * 3600, "10.0.0.1", "93.1.1.1", 1000)
            )
        jitter = [0, 41, 130, 7, 220, 65, 3, 90, 15, 300, 2, 77]
        for i in range(24):
            records.append(
                ConnectionRecord(
                    BASE + i * 900 + jitter[i % len(jitter)],
                    "10.0.0.2",
                    "93.2.2.2",
                    1000,
                )
            )
        scored = score_conn_log(records)
        assert len(scored) == 2
        assert scored[0].source == "10.0.0.1"
        assert scored[0].score.score > scored[1].score.score

    def test_drops_pairs_below_min_connections(self):
        records = [
            ConnectionRecord(BASE, "10.0.0.1", "93.1.1.1", 100),
            ConnectionRecord(BASE + 60, "10.0.0.1", "93.1.1.1", 100),
            ConnectionRecord(BASE + 120, "10.0.0.2", "93.2.2.2", 100),
            ConnectionRecord(BASE + 180, "10.0.0.2", "93.2.2.2", 100),
            ConnectionRecord(BASE + 240, "10.0.0.2", "93.2.2.2", 100),
            ConnectionRecord(BASE + 300, "10.0.0.2", "93.2.2.2", 100),
        ]
        scored = score_conn_log(records)
        assert [beacon.source for beacon in scored] == ["10.0.0.2"]

    def test_empty_input(self):
        assert score_conn_log([]) == []

    def test_pair_total_duration_is_summed(self):
        records = [
            ConnectionRecord(
                BASE + i * 3600, "10.0.0.1", "93.1.1.1", 1000, duration=60.0
            )
            for i in range(24)
        ]
        scored = score_conn_log(records)
        assert scored[0].total_duration == pytest.approx(24 * 60.0)


class TestStrobes:
    def test_pair_at_threshold_is_a_strobe(self):
        config = BeaconScoringConfig(strobe_threshold=5)
        records = [
            ConnectionRecord(BASE + i * 10, "10.0.0.1", "93.1.1.1", 100)
            for i in range(5)
        ]
        scored = score_conn_log(records, config)
        assert len(scored) == 1
        assert scored[0].is_strobe
        assert scored[0].score.score == 0.8
        assert scored[0].score.timestamp_score == 0.0

    def test_pair_below_threshold_is_scored_as_beacon(self):
        config = BeaconScoringConfig(strobe_threshold=5)
        records = [
            ConnectionRecord(BASE + i * 3600, "10.0.0.1", "93.1.1.1", 1000)
            for i in range(4)
        ]
        scored = score_conn_log(records, config)
        assert len(scored) == 1
        assert not scored[0].is_strobe
        assert scored[0].score.timestamp_score == 1.0

    def test_strobe_beats_beacon_in_ranking(self):
        config = BeaconScoringConfig(strobe_threshold=6)
        records = [
            ConnectionRecord(BASE + i * 10, "10.0.0.1", "93.1.1.1", 100)
            for i in range(6)
        ]
        jitter = [0, 41, 130, 7, 220]
        records += [
            ConnectionRecord(
                BASE + i * 900 + jitter[i], "10.0.0.2", "93.2.2.2", 1000
            )
            for i in range(5)
        ]
        scored = score_conn_log(records, config)
        assert scored[0].source == "10.0.0.1"
        assert scored[0].is_strobe
        assert not scored[1].is_strobe
        assert scored[0].score.score > scored[1].score.score

    def test_default_threshold_is_one_connection_per_second(self):
        assert DEFAULT_CONFIG.strobe_threshold == 86400
        assert DEFAULT_CONFIG.strobe_score == 0.8

    def test_strobe_pair_reports_total_duration(self):
        config = BeaconScoringConfig(strobe_threshold=5)
        records = [
            ConnectionRecord(
                BASE + i * 10, "10.0.0.1", "93.1.1.1", 100, duration=2.0
            )
            for i in range(5)
        ]
        scored = score_conn_log(records, config)
        assert scored[0].total_duration == pytest.approx(10.0)
