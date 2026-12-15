"""integration_health (#5072, #5656): facts the backend collects, from `/api/integration-health`.

Read through the gateway (`gateway.get`). The backend collects the facts
(`services/api/opencti_facts.py`, #5071) onto the `opencti` source's record;
Medic never calls OpenCTI. Emits only the keys a rule reads (epic decision 1):

| Gateway answered                            | Reading                                  |
|---------------------------------------------|------------------------------------------|
| 200 `{sources: [...], ...}`                 | the three `opencti.*` values below       |
| a relayed backend 5xx (store read failed)   | the three values absent (a result)       |
| 200 with any other body                     | error `parse`                            |
| anything `classify` calls an error          | that error                               |

`opencti.newest_intel_at` is the `created_at` of OpenCTI's newest object,
`opencti.queue_messages_total` the messages waiting across its connectors, and
`opencti.collected_at` when the backend last read them. Each is absent while
OpenCTI isn't a source, its record has no facts (never read, or reset by
Settings), or the token couldn't read that fact: absent, never zero.
`connectors`, `missing` and `version` are never read; connector names are
operator text from a remote system.

Every metrics-endpoint row (#5653: the base `metrics-endpoint` or an instance
`metrics-endpoint-<label>`) is one more reading, with `instance` its source id:
each kept sample as `metric.<name>` with its Prometheus labels plus `endpoint`
(the source id), and `metrics_endpoint.collected_at` and
`metrics_endpoint.consecutive_failures` labelled `endpoint`. A name ending
`_timestamp_seconds` is a timestamp, any other a gauge; a null (NaN) value, or a
timestamp that won't convert, is absent. A sample that can't be carried as is
is skipped, never rewritten: a name outside the key pattern, a label name
outside Medic's, more than 7 labels of its own, or its own `endpoint` label.
Samples are emitted as stored, stale or not; a rule guards on `collected_at`.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from services.medic.sensors.base import ReadError, Reading, SensorContext, Value
from services.medic.sensors.federation import _int, _timestamp
from services.medic.sensors.gateway import GatewayCall, get

SIGNAL = "integration_health"
CALLS = (GatewayCall("/api/integration-health"),)
SOURCE = "opencti"
METRICS = "metrics-endpoint"
# core.integrations.integration_bridge_service's instance label (base_of): Medic
# imports nothing from core, so the id's form is checked here.
INSTANCE = re.compile(rf"{METRICS}(-(?!tmp$)[a-z][a-z0-9]{{0,11}})?")
KEY = re.compile(r"[a-z_][a-z0-9_]{0,63}(\.[a-z_][a-z0-9_]{0,63}){0,5}")
LABEL = re.compile(r"[a-z][a-z0-9_]{0,31}")
MAX_OWN_LABELS = 7  # a value carries 8; `endpoint` is one


def _values(facts: Mapping[str, Any]) -> list[Value]:
    return [
        Value.timestamp(
            "opencti.newest_intel_at", _timestamp(facts.get("newest_intel_at"))
        ),
        Value.gauge(
            "opencti.queue_messages_total", _int(facts.get("queue_messages_total"))
        ),
        Value.timestamp("opencti.collected_at", _timestamp(facts.get("collected_at"))),
    ]


def _number(raw: object) -> float | None:
    return raw if isinstance(raw, int | float) and not isinstance(raw, bool) else None


def _unix(raw: object) -> str | None:
    """A Unix time in seconds, in the observation timestamp pattern."""
    seconds = _number(raw)
    if seconds is None or seconds < 0:
        return None
    try:
        return _timestamp(datetime.fromtimestamp(seconds, UTC).isoformat())
    except (OverflowError, OSError, ValueError):
        return None


def _sample(sample: object, endpoint: str) -> Value | None:
    """One kept sample as a value, or None when it can't be carried as is."""
    if not isinstance(sample, dict) or not isinstance(sample.get("name"), str):
        return None
    name, labels = sample["name"], sample.get("labels") or {}
    key = f"metric.{name}"
    if not isinstance(labels, dict) or not KEY.fullmatch(key):
        return None
    if len(labels) > MAX_OWN_LABELS or "endpoint" in labels:
        return None
    if not all(isinstance(k, str) and LABEL.fullmatch(k) for k in labels):
        return None
    if not all(isinstance(v, str) for v in labels.values()):
        return None
    # Raw: the choke point applies label_safe once (SENSOR_AUTHORING.md rule 5).
    labels = {**labels, "endpoint": endpoint}
    if name.endswith("_timestamp_seconds"):
        return Value.timestamp(key, _unix(sample.get("value")), labels)
    return Value.gauge(key, _number(sample.get("value")), labels)


def _metrics(row: Mapping[str, Any]) -> Reading:
    source_id = row["source_id"]
    record = row.get("record") if isinstance(row.get("record"), dict) else {}
    facts = record.get("facts") if isinstance(record.get("facts"), dict) else {}
    samples = facts.get("samples") if isinstance(facts.get("samples"), list) else []
    at = {"endpoint": source_id}
    values = [
        Value.timestamp(
            "metrics_endpoint.collected_at", _timestamp(facts.get("collected_at")), at
        ),
        Value.gauge(
            "metrics_endpoint.consecutive_failures",
            # Switched off, its failures are stale, as Integration Health judges them.
            _int(record.get("consecutive_failures"))
            if row.get("switched_on") is not False
            else None,
            at,
        ),
    ]
    values += [v for s in samples if (v := _sample(s, source_id)) is not None]
    return Reading(SIGNAL, "backend", values=values, instance=source_id)


def _parse(body: Any) -> list[Reading] | None:
    """None when the body isn't `{sources: [{source_id, ...}], ...}`."""
    if not isinstance(body, dict) or not isinstance(body.get("sources"), list):
        return None
    facts: Mapping[str, Any] = {}
    metrics = []
    for row in body["sources"]:
        if not isinstance(row, dict) or not isinstance(row.get("source_id"), str):
            return None
        if row["source_id"] == SOURCE:
            record = row.get("record")
            got = record.get("facts") if isinstance(record, dict) else None
            facts = got if isinstance(got, dict) else {}
        elif INSTANCE.fullmatch(row["source_id"]):
            metrics.append(_metrics(row))
    return [Reading(SIGNAL, "backend", values=_values(facts)), *metrics]


@dataclass
class IntegrationHealth:
    host: str
    port: int
    id: str = SIGNAL
    service: str = "backend"
    interval_s: int = 60  # epic decision 7
    timeout_s: float = 10.0
    covers: tuple[str, ...] = (SIGNAL,)
    uses_vigil_api: bool = True
    transport: httpx.AsyncBaseTransport | None = field(default=None, repr=False)

    async def collect(self, ctx: SensorContext) -> Sequence[Reading]:
        got = await get(
            self.host,
            self.port,
            CALLS[0].path,
            timeout=self.timeout_s * 0.8,
            transport=self.transport,
        )
        if isinstance(got, ReadError):
            return [Reading(SIGNAL, "backend", error=got)]
        if got.status >= 500:
            # The backend answered that it couldn't read its store: absent, not zero.
            return [Reading(SIGNAL, "backend", values=_values({}))]
        if (parsed := _parse(got.body)) is None:
            return [Reading(SIGNAL, "backend", error=ReadError("parse"))]
        return parsed


def integration_health(host: str, port: int) -> IntegrationHealth:
    return IntegrationHealth(host, port)
