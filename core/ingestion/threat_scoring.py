"""Threat-level scoring shared across detection types.

A raw detection score (0 to 1, or a raw metric such as a duration in
seconds) is mapped to a threat level by interpolating between four
thresholds (base, low, medium, high) and the four category scores they
stand for. The arithmetic mirrors the open-source RITA v5 bucketed
scoring so threat levels stay comparable across tools.

The same mapping serves every detection type; only the thresholds and
the unit of the input value differ. Beacon scores arrive as 0 to 1 and
are scaled to 0 to 100 before mapping; duration-based detections arrive
in seconds; count-based detections arrive as counts.
"""

from __future__ import annotations

from dataclasses import dataclass

# Category scores a threshold bucket resolves to. A value at the base
# threshold scores NONE; at high or above it scores HIGH.
NONE_CATEGORY = 0.2
LOW_CATEGORY = 0.4
MEDIUM_CATEGORY = 0.6
HIGH_CATEGORY = 0.8


@dataclass(frozen=True)
class ScoreThresholds:
    """Four ascending breakpoints (base < low < medium < high) for one detection type."""

    base: float
    low: float
    medium: float
    high: float

    def __post_init__(self) -> None:
        if not self.base < self.low < self.medium < self.high:
            raise ValueError("thresholds must ascend: base < low < medium < high")


# Default thresholds, matching the reference engine's shipped configuration.
# Beacon thresholds operate on a beacon score scaled to 0-100.
BEACON_THRESHOLDS = ScoreThresholds(base=50, low=75, medium=90, high=100)
# Long-connection thresholds operate on a connection's total duration in seconds.
LONG_CONNECTION_THRESHOLDS = ScoreThresholds(
    base=3600, low=4 * 3600, medium=8 * 3600, high=12 * 3600
)
# C2-over-DNS thresholds operate on a domain's distinct-subdomain count.
C2_OVER_DNS_THRESHOLDS = ScoreThresholds(base=100, low=500, medium=800, high=1000)


def calculate_bucketed_score(value: float, thresholds: ScoreThresholds) -> float:
    """Map a raw value to a 0-1 threat level by piecewise-linear interpolation.

    Below ``base`` the value is not a threat and scores 0. From ``base`` to
    ``high`` the score rises linearly through the NONE, LOW and MEDIUM
    category scores to HIGH. At or above ``high`` the value is capped, so the
    score never exceeds the HIGH category.
    """
    none_score = NONE_CATEGORY * 100.0
    low_score = LOW_CATEGORY * 100.0
    medium_score = MEDIUM_CATEGORY * 100.0
    high_score = HIGH_CATEGORY * 100.0

    base = float(thresholds.base)
    low = float(thresholds.low)
    medium = float(thresholds.medium)
    high = float(thresholds.high)

    if value < base:
        return 0.0
    if value < low:
        score = none_score + (value - base) / (low - base) * (low_score - none_score)
    elif value < medium:
        score = low_score + (value - low) / (medium - low) * (medium_score - low_score)
    else:
        capped = min(value, high)
        score = medium_score + (capped - medium) / (high - medium) * (
            high_score - medium_score
        )
    return score / 100.0


def beacon_threat_score(
    beacon_score: float, thresholds: ScoreThresholds = BEACON_THRESHOLDS
) -> float:
    """Threat level for a beacon score (0-1), scaled to the 0-100 threshold range."""
    return calculate_bucketed_score(beacon_score * 100.0, thresholds)


def long_connection_threat_score(
    total_duration_seconds: float,
    thresholds: ScoreThresholds = LONG_CONNECTION_THRESHOLDS,
) -> float:
    """Threat level for a connection's total duration in seconds."""
    return calculate_bucketed_score(total_duration_seconds, thresholds)


@dataclass(frozen=True)
class PairThreat:
    """One connection pair's threat level and the detections behind it.

    ``base_score`` is the reference engine's base score: the greatest of the
    pair's detection threat levels. The reference adds database-backed
    modifiers (prevalence, first-seen, threat intel) on top of the base
    score for its final ranking; those terms need data beyond conn.log and
    are left out here.
    """

    beacon_threat: float
    long_connection_threat: float
    strobe_threat: float
    base_score: float


def score_pair_threat(
    beacon_score: float,
    total_duration_seconds: float,
    is_strobe: bool = False,
    strobe_score: float = HIGH_CATEGORY,
) -> PairThreat:
    """Threat level for one connection pair from its conn.log-derived scores.

    A strobe pair carries the fixed strobe impact score instead of a beacon
    threat level; the reference engine skips beacon scoring for strobes the
    same way. Long-connection threat applies to every pair, strobe or not.
    """
    beacon = 0.0 if is_strobe else beacon_threat_score(beacon_score)
    strobe = strobe_score if is_strobe else 0.0
    long_connection = long_connection_threat_score(total_duration_seconds)
    return PairThreat(
        beacon_threat=beacon,
        long_connection_threat=long_connection,
        strobe_threat=strobe,
        base_score=max(beacon, strobe, long_connection),
    )
