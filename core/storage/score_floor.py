"""The one score floor every findings read applies.

A score floor hides findings a scorer rated below it. A finding its source
never scored (``anomaly_score IS NULL``: most SIEM and EDR alerts) was not
rated low, so by default the floor keeps it. ``include_unscored=False`` asks
for scored findings only, which is what ``anomaly_score >= floor`` alone used
to mean.
"""

from __future__ import annotations

from typing import Optional

from sqlalchemy import or_
from sqlalchemy.sql.elements import ColumnElement

from core.storage.models import Finding

# Query parameter descriptions, one wording for every route that takes a floor.
SCORE_FLOOR_TEXT = (
    "Keep findings whose anomaly score is at or above this. Findings their "
    "source never scored are kept too unless include_unscored is false."
)
INCLUDE_UNSCORED_TEXT = (
    "With min_anomaly_score: also keep findings with no anomaly score "
    "(default true), so a floor never hides alerts a source did not score."
)


def anomaly_score_floor(
    min_anomaly_score: Optional[float] = None, include_unscored: bool = True
) -> Optional[ColumnElement]:
    """The WHERE clause for a floor, or None when there is no floor."""
    if min_anomaly_score is None:
        return None
    at_or_above = Finding.anomaly_score >= min_anomaly_score
    if include_unscored:
        return or_(Finding.anomaly_score.is_(None), at_or_above)
    return at_or_above


def passes_score_floor(
    score: Optional[float],
    min_anomaly_score: Optional[float],
    include_unscored: bool = True,
) -> bool:
    """``anomaly_score_floor`` for one row already read, as the demo reads need."""
    if min_anomaly_score is None:
        return True
    if score is None:
        return include_unscored
    return float(score) >= min_anomaly_score
