"""Beacon scoring over Zeek connection data.

A beacon is a source/destination pair that repeats connections on a regular
rhythm. The score (0 to 1) measures how regular that rhythm is, from four
subscores: timestamp intervals, connection sizes, hourly histogram shape,
and duration of activity. The arithmetic mirrors the open-source RITA v5
scoring engine so scores stay comparable across tools; only Zeek conn.log
data is required.

A pair that connects at or above the strobe threshold (default 86400, one
connection per second over a day) is a strobe, not a beacon: it is reported
with a fixed impact score instead of the four subscores.
"""

from __future__ import annotations

import argparse
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


@dataclass(frozen=True)
class BeaconScoringConfig:
    """Scoring knobs; the defaults match the RITA v5 reference configuration."""

    timestamp_weight: float = 0.25
    datasize_weight: float = 0.25
    duration_weight: float = 0.25
    histogram_weight: float = 0.25
    min_connections: int = 4
    duration_min_hours: int = 6
    duration_ideal_hours: int = 12
    histogram_mode_sensitivity: float = 0.05
    bimodal_outlier_removal: int = 1
    bimodal_min_hours: int = 11
    beacon_time_span_hours: int = 24
    strobe_threshold: int = 86400
    strobe_score: float = 0.8

    def __post_init__(self) -> None:
        weights = (
            self.timestamp_weight,
            self.datasize_weight,
            self.duration_weight,
            self.histogram_weight,
        )
        if any(w < 0 or w > 1 for w in weights):
            raise ValueError("beacon subscore weights must be between 0 and 1")
        if not math.isclose(sum(weights), 1.0):
            raise ValueError("beacon subscore weights must sum to 1")


DEFAULT_CONFIG = BeaconScoringConfig()


@dataclass(frozen=True)
class BeaconScore:
    """The overall beacon score and the four subscores it is built from."""

    score: float
    timestamp_score: float
    datasize_score: float
    histogram_score: float
    duration_score: float
    total_hours_seen: int
    longest_run_hours: int
    timestamp_mode: int
    timestamp_mode_count: int
    datasize_mode: int
    datasize_mode_count: int


@dataclass(frozen=True)
class ConnectionRecord:
    """One Zeek conn.log row, narrowed to what connection scoring reads.

    ``duration`` is the Zeek ``duration`` column in seconds, 0 when unset;
    pairing it with the timestamp lets long-connection scoring run over the
    same parsed rows as beacon scoring.
    """

    timestamp: float
    source: str
    destination: str
    total_bytes: int
    duration: float = 0.0


@dataclass(frozen=True)
class ScoredBeacon:
    """A scored source/destination pair, ready to rank or persist.

    When ``is_strobe`` is set the pair connected at or above the strobe
    threshold; ``score.score`` holds the fixed impact score and the
    subscores are zero. ``total_duration`` is the summed Zeek duration of
    the pair's connections in seconds, the input long-connection scoring
    needs.
    """

    source: str
    destination: str
    connections: int
    score: BeaconScore
    is_strobe: bool = False
    total_duration: float = 0.0


def _round3(value: float) -> float:
    """Round to three decimals, halves away from zero (the reference's rule)."""
    rounded = math.floor(abs(value) * 1000.0 + 0.5)
    return math.copysign(rounded, value) / 1000.0


def _median(values: Sequence[float]) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("median of an empty slice")
    mid = len(ordered) // 2
    if len(ordered) % 2 == 0:
        return (ordered[mid - 1] + ordered[mid]) / 2.0
    return float(ordered[mid])


def _quartiles(values: Sequence[float]) -> tuple[float, float, float]:
    """Tukey hinges: the median is excluded from both halves on odd counts."""
    ordered = sorted(values)
    length = len(ordered)
    if length % 2 == 0:
        cut_low = cut_high = length // 2
    else:
        cut_low = (length - 1) // 2
        cut_high = cut_low + 1
    return _median(ordered[:cut_low]), _median(ordered), _median(ordered[cut_high:])


def _bowley_skewness(values: Sequence[float]) -> tuple[float, float]:
    """Return (skewness, score). A symmetric distribution scores 1."""
    if len(values) < 3:
        raise ValueError("skewness needs at least 3 values")
    q1, q2, q3 = _quartiles(values)
    denominator = q3 - q1
    skewness = 0.0
    if denominator >= 10 and q2 != q1 and q2 != q3:
        skewness = (q1 + q3 - 2 * q2) / denominator
    return skewness, 1.0 - abs(skewness)


def _mad_score(values: Sequence[float], default_score: float) -> tuple[float, float]:
    """Return (mad, score). Score is 1 - mad/median, gated on median >= 1."""
    ordered = sorted(values)
    median = _median(ordered)
    mad = _median([abs(value - median) for value in ordered])
    score = default_score
    if median >= 1:
        score = (median - mad) / median
    if score < 0 or math.isnan(score):
        score = 0.0
    return mad, score


def _statistical_score(
    values: Sequence[float], default_mad_score: float
) -> tuple[float, float, float]:
    """Average the Bowley-skewness and MAD scores, the RITA v5 subscore form."""
    skewness, skew_score = _bowley_skewness(values)
    mad, mad_score = _mad_score(values, default_mad_score)
    return _round3((skew_score + mad_score) / 2.0), skewness, mad


def _distinct_counts(
    values: Sequence[float],
) -> tuple[list[int], list[int], int, int]:
    """Return (distinct values, their counts, mode, mode count) of the input."""
    if len(values) < 2:
        raise ValueError("distinct counts need at least 2 values")
    ordered = [int(value) for value in sorted(values)]
    distinct: list[int] = []
    counts: dict[int, int] = {}
    for value in ordered:
        if not distinct or distinct[-1] != value:
            distinct.append(value)
        counts[value] = counts.get(value, 0) + 1
    count_list = [counts[value] for value in distinct]
    mode = distinct[0]
    mode_count = counts[mode]
    for value, count in zip(distinct, count_list):
        if count > mode_count:
            mode, mode_count = value, count
    return distinct, count_list, mode, mode_count


def _timestamp_score(
    timestamps: Sequence[int],
) -> tuple[float, list[int], list[int], int, int]:
    """Return (score, distinct intervals, interval counts, mode, mode count)."""
    if len(timestamps) < 4:
        raise ValueError("timestamp list needs at least 4 elements")
    deltas = sorted(
        timestamps[index + 1] - timestamps[index]
        for index in range(len(timestamps) - 1)
    )
    if sum(1 for delta in deltas if delta > 0) < 3:
        raise ValueError("timestamp list needs at least 3 non-zero intervals")
    intervals, interval_counts, mode, mode_count = _distinct_counts(deltas)
    positive = [delta for delta in deltas if delta > 0]
    score, _, _ = _statistical_score(positive, 1.0)
    return score, intervals, interval_counts, mode, mode_count


def _data_size_score(
    sizes: Sequence[int],
) -> tuple[float, list[int], list[int], int, int]:
    """Return (score, distinct sizes, size counts, mode, mode count)."""
    if len(sizes) < 3:
        raise ValueError("size list needs at least 3 elements")
    ordered = sorted(sizes)
    sizes_out, size_counts, mode, mode_count = _distinct_counts(ordered)
    score, _, _ = _statistical_score(ordered, 0.0)
    return score, sizes_out, size_counts, mode, mode_count


def _histogram_bins(start: int, end: int, num_bins: int) -> list[float]:
    if num_bins <= 0:
        raise ValueError("histogram bin count must be greater than 0")
    if end <= start:
        raise ValueError("invalid histogram time range")
    step = (end - start) / num_bins
    edges = [float(start)]
    edges.extend(float(start) + index * step for index in range(1, num_bins))
    edges.append(float(end))
    return edges


def _connection_histogram(
    edges: Sequence[float], timestamps: Sequence[int]
) -> list[int]:
    """Count timestamps per bin; the final bin includes the right edge."""
    if len(edges) < 2:
        raise ValueError("bin edges must contain at least 2 elements")
    if not timestamps:
        raise ValueError("timestamp list must not be empty")
    histogram = [0] * (len(edges) - 1)
    current = 0
    next_edge = edges[1]
    for timestamp in timestamps:
        if timestamp < next_edge:
            histogram[current] += 1
            continue
        for index in range(current + 1, len(edges) - 1):
            current = index
            next_edge = edges[index + 1]
            if timestamp < edges[index + 1]:
                break
        histogram[current] += 1
    return histogram


def _frequency_counts(
    histogram: Sequence[int], mode_sensitivity: float
) -> tuple[dict[int, int], int, int]:
    """Return (bar-height frequency map, populated bars, longest run).

    Bars within one sensitivity bin of each other count as the same mode, and
    the run of populated hours wraps from the end of the window to its start.
    """
    if not histogram:
        raise ValueError("histogram must not be empty")
    total_bars = sum(1 for entry in histogram if entry > 0)
    largest = max(histogram)
    bin_size = math.ceil(largest * mode_sensitivity)
    longest_run = 0
    current_run = 0
    freq_count: dict[int, int] = {}
    length = len(histogram)
    for index in range(length * 2):
        frequency = histogram[index % length]
        if frequency > 0:
            current_run += 1
        else:
            longest_run = max(longest_run, current_run)
            current_run = 0
        if index < length and frequency > 0:
            bucket = int(math.floor(frequency / bin_size) * bin_size)
            freq_count[bucket] = freq_count.get(bucket, 0) + 1
    longest_run = max(longest_run, current_run)
    return freq_count, total_bars, min(longest_run, length)


def _coefficient_of_variation_score(frequencies: Sequence[int]) -> float:
    """Score 1 - CV over all bars, clamped to [0, 1]; flat histograms score 1."""
    total = sum(frequencies)
    if total <= 0:
        raise ValueError("frequency total must be greater than zero")
    mean = total / len(frequencies)
    variance = sum((entry - mean) ** 2 for entry in frequencies) / len(frequencies)
    coefficient = math.sqrt(variance) / abs(mean)
    if coefficient > 1.0:
        return 0.0
    return min(_round3(1.0 - coefficient), 1.0)


def _bimodal_fit_score(
    freq_count: dict[int, int],
    total_bars: int,
    outlier_removal: int,
    min_hours: int,
) -> float:
    """Share of bars landing in the two tallest mode bins; 0 below min_hours."""
    if not freq_count:
        raise ValueError("frequency count map must not be empty")
    if total_bars <= 0:
        raise ValueError("total bars must be greater than zero")
    if min_hours < 6:
        min_hours = 11
    modal_fit = 0.0
    if total_bars >= min_hours:
        largest = second_largest = 0
        for count in freq_count.values():
            if count > largest:
                second_largest, largest = largest, count
            elif count > second_largest:
                second_largest = count
        adjusted_bars = max(total_bars - outlier_removal, 1)
        modal_fit = (largest + second_largest) / adjusted_bars
    return min(_round3(modal_fit), 1.0)


def _duration_score(
    dataset_min: int,
    dataset_max: int,
    first_seen: int,
    last_seen: int,
    total_bars: int,
    longest_run: int,
    config: BeaconScoringConfig,
) -> tuple[float, float, float]:
    """Return (coverage, consistency, score); 0 unless enough hours were seen."""
    if dataset_max <= dataset_min or last_seen <= first_seen:
        raise ValueError("invalid input for duration score")
    coverage = consistency = score = 0.0
    if total_bars >= config.duration_min_hours:
        coverage = min(
            math.ceil((last_seen - first_seen) / (dataset_max - dataset_min) * 1000)
            / 1000.0,
            1.0,
        )
        consistency = min(
            math.ceil(longest_run / config.duration_ideal_hours * 1000) / 1000.0,
            1.0,
        )
        score = max(coverage, consistency)
    return coverage, consistency, score


def score_beacon(
    timestamps: Sequence[float],
    sizes: Sequence[int],
    dataset_min: float,
    dataset_max: float,
    config: BeaconScoringConfig = DEFAULT_CONFIG,
) -> BeaconScore:
    """Score one connection series; raises ValueError when it is too short."""
    ordered_ts = sorted(int(value) for value in timestamps)
    window_min = int(dataset_min)
    window_max = int(dataset_max)
    if window_max <= window_min:
        raise ValueError("invalid dataset time range")

    ts_score, _, _, ts_mode, ts_mode_count = _timestamp_score(ordered_ts)
    ds_score, _, _, ds_mode, ds_mode_count = _data_size_score(list(sizes))

    edges = _histogram_bins(window_min, window_max, config.beacon_time_span_hours)
    frequencies = _connection_histogram(edges, ordered_ts)
    freq_count, total_bars, longest_run = _frequency_counts(
        frequencies, config.histogram_mode_sensitivity
    )
    cv_score = _coefficient_of_variation_score(frequencies)
    bimodal_score = _bimodal_fit_score(
        freq_count,
        total_bars,
        config.bimodal_outlier_removal,
        config.bimodal_min_hours,
    )
    hist_score = max(cv_score, bimodal_score)

    _, _, dur_score = _duration_score(
        window_min,
        window_max,
        ordered_ts[0],
        ordered_ts[-1],
        total_bars,
        longest_run,
        config,
    )

    score = _round3(
        ts_score * config.timestamp_weight
        + ds_score * config.datasize_weight
        + dur_score * config.duration_weight
        + hist_score * config.histogram_weight
    )
    return BeaconScore(
        score=score,
        timestamp_score=ts_score,
        datasize_score=ds_score,
        histogram_score=hist_score,
        duration_score=dur_score,
        total_hours_seen=total_bars,
        longest_run_hours=longest_run,
        timestamp_mode=ts_mode,
        timestamp_mode_count=ts_mode_count,
        datasize_mode=ds_mode,
        datasize_mode_count=ds_mode_count,
    )


def _bytes_field(columns: dict[str, str], key: str) -> int:
    """Read a byte-count column; Zeek writes '-' for an unset value."""
    value = columns.get(key, "0")
    return 0 if value == "-" else int(value)


def parse_conn_log_tsv(path: Path | str) -> list[ConnectionRecord]:
    """Read a Zeek conn.log TSV into ConnectionRecords, skipping wide rows."""
    fields: list[str] | None = None
    records: list[ConnectionRecord] = []
    for line in Path(path).read_text().splitlines():
        if line.startswith("#separator"):
            # Zeek writes the tab as the literal text "\x09" or "\t" here.
            if "\\x09" not in line and "\\t" not in line and not line.endswith("\t"):
                raise ValueError("only tab-separated conn.log files are supported")
            continue
        if line.startswith("#"):
            if line.startswith("#fields"):
                fields = line.removeprefix("#fields").lstrip("\t").split("\t")
            continue
        if fields is None:
            raise ValueError("conn.log TSV is missing its #fields header")
        columns = dict(zip(fields, line.split("\t")))
        if columns.get("orig_bytes", "-") == "-":
            continue
        total = _bytes_field(columns, "orig_bytes") + _bytes_field(
            columns, "resp_bytes"
        )
        duration = columns.get("duration", "-")
        records.append(
            ConnectionRecord(
                timestamp=float(columns["ts"]),
                source=columns["id.orig_h"],
                destination=columns["id.resp_h"],
                total_bytes=total,
                duration=0.0 if duration == "-" else float(duration),
            )
        )
    return records


def _strobe_score(config: BeaconScoringConfig) -> BeaconScore:
    """The fixed BeaconScore a strobe pair carries: impact score, no subscores."""
    return BeaconScore(
        score=config.strobe_score,
        timestamp_score=0.0,
        datasize_score=0.0,
        histogram_score=0.0,
        duration_score=0.0,
        total_hours_seen=0,
        longest_run_hours=0,
        timestamp_mode=0,
        timestamp_mode_count=0,
        datasize_mode=0,
        datasize_mode_count=0,
    )


def score_conn_log(
    records: Sequence[ConnectionRecord],
    config: BeaconScoringConfig = DEFAULT_CONFIG,
) -> list[ScoredBeacon]:
    """Group conn.log rows by source/destination pair and score each beacon."""
    if not records:
        return []
    dataset_min = min(record.timestamp for record in records)
    dataset_max = max(record.timestamp for record in records)
    grouped: dict[tuple[str, str], list[ConnectionRecord]] = {}
    for record in records:
        grouped.setdefault((record.source, record.destination), []).append(record)

    scored: list[ScoredBeacon] = []
    for (source, destination), group in grouped.items():
        pair_duration = sum(record.duration for record in group)
        if len(group) >= config.strobe_threshold:
            scored.append(
                ScoredBeacon(
                    source,
                    destination,
                    len(group),
                    _strobe_score(config),
                    is_strobe=True,
                    total_duration=pair_duration,
                )
            )
            continue
        if len(group) < config.min_connections:
            continue
        try:
            score = score_beacon(
                [record.timestamp for record in group],
                [record.total_bytes for record in group],
                dataset_min,
                dataset_max,
                config,
            )
        except ValueError:
            continue
        scored.append(
            ScoredBeacon(
                source, destination, len(group), score, total_duration=pair_duration
            )
        )
    scored.sort(key=lambda beacon: (-beacon.score.score, beacon.destination))
    return scored


def main(argv: Sequence[str] | None = None) -> int:
    """CLI: rank the beacons in a Zeek conn.log TSV, best score first."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("conn_log", help="path to a Zeek conn.log TSV file")
    parser.add_argument(
        "--top", type=int, default=20, help="how many pairs to show (default 20)"
    )
    args = parser.parse_args(argv)

    records = parse_conn_log_tsv(args.conn_log)
    scored = score_conn_log(records)
    if not scored:
        print("no scorable connection pairs (need 4+ connections per pair)")
        return 0
    print(f"{'source':<16} {'destination':<16} {'conns':>5} {'score':>5}  subscores")
    for beacon in scored[: args.top]:
        if beacon.is_strobe:
            subs = "strobe"
        else:
            subs = (
                f"ts={beacon.score.timestamp_score:.2f} "
                f"ds={beacon.score.datasize_score:.2f} "
                f"dur={beacon.score.duration_score:.2f} "
                f"hist={beacon.score.histogram_score:.2f}"
            )
        print(
            f"{beacon.source:<16} {beacon.destination:<16} "
            f"{beacon.connections:>5} {beacon.score.score:>5.3f}  {subs}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
