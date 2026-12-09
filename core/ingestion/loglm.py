"""Interpret the predicted class and its confidence in binary LogLM exports."""

import math
from typing import Literal, TypedDict

from core.storage.score import optional_float


class ModelVerdict(TypedDict):
    label: Literal["Anomalous", "Benign"]
    confidence: float | None


_UNKNOWN_PREDICTIONS = frozenset({"", "unknown", "none", "null", "n/a", "na"})


def is_unknown_prediction(prediction: object) -> bool:
    if prediction is None:
        return True
    if isinstance(prediction, str):
        return prediction.strip().lower() in _UNKNOWN_PREDICTIONS
    if isinstance(prediction, float):
        return not math.isfinite(prediction)
    return False


def has_other_incident_classes(parquet_file) -> bool:
    """Class 0 in a multiclass file is not necessarily benign.

    Inspect just the label column before storing the first batch. The row groups
    may contain disjoint sets of classes.
    """
    import pyarrow as pa

    schema = parquet_file.schema_arrow
    if "incident_pred" not in schema.names:
        return False
    field = schema.field("incident_pred")
    if not (
        pa.types.is_integer(field.type)
        or pa.types.is_floating(field.type)
        or pa.types.is_string(field.type)
        or pa.types.is_large_string(field.type)
        or pa.types.is_dictionary(field.type)
    ):
        return False
    for batch in parquet_file.iter_batches(columns=["incident_pred"]):
        for prediction in batch.column(0).unique().to_pylist():
            if is_unknown_prediction(prediction):
                continue
            if binary_verdict(prediction, None) is None:
                return True
    return False


def binary_verdict(prediction: object, confidence: object) -> ModelVerdict | None:
    if isinstance(prediction, str):
        prediction = prediction.strip().lower()
    if isinstance(prediction, bool):
        return None
    label: Literal["Anomalous", "Benign"]
    if prediction in (0, "0", "benign"):
        label = "Benign"
    elif prediction in (1, "1", "malicious", "anomalous"):
        label = "Anomalous"
    else:
        return None
    probability = optional_float(confidence)
    if isinstance(confidence, bool) or probability is None or not 0 <= probability <= 1:
        probability = None
    return ModelVerdict(label=label, confidence=probability)
