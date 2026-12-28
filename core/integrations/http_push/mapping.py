"""A pushed post, through its source's field map, to a finding.

The map builds a contract-1 feed record and the HTTP feed's own
``feed_finding`` turns it into the finding, so both kinds share one shape.
Nothing the map does not name is kept, and the raw body is not stored.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

from core.federation.adapters._base import parse_alert_time
from core.integrations.http_feed.adapter import feed_finding
from core.integrations.http_push.fields import (
    PATH_FIELDS,
    RULE_KEY,
    TICKET_KEY,
    SEVERITIES,
    parse_bands,
    resolve_path,
)

LIST_KEYS = (
    "agents",
    "users",
    "src_ips",
    "hostnames",
    "arns",
    "gcp_resources",
    "azure_resources",
    "processes",
    "pods",
    "containers",
)
# An ATT&CK technique id, as a sensor's tags carry it among plain words.
TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
LIST_MAX = 100
VALUE_MAX = 512


class Unmapped(ValueError):
    """The post cannot become a finding through this map."""


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    raise Unmapped("not text or a number")


def _severity(value: Any, bands: Any) -> Optional[str]:
    """One of the four words; a number maps through ``bands`` when they are set."""
    if isinstance(value, str) and value.lower() in SEVERITIES:
        return value.lower()
    starts = parse_bands(bands) if bands else None
    if starts is None or isinstance(value, bool):
        return None
    try:
        n = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(n):
        return None
    return SEVERITIES[sum(n >= s for s in starts)]


def _items(raw: Any) -> list:
    """A mapped value's non-empty texts, cut to size; a single value is one item."""
    values = raw if isinstance(raw, list) else [raw]
    kept = [_text(v).strip()[:VALUE_MAX] for v in values if v is not None]
    return [v for v in kept if v][:LIST_MAX]


def _canonical_id(post: Any) -> str:
    raw = json.dumps(post, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def to_finding(
    post: Any,
    config: Mapping[str, Any],
    instance: Optional[str],
    data_source: str,
    received_at: datetime,
    *,
    record_id: Optional[str] = None,
    prefix: str = "push-",
) -> Dict[str, Any]:
    """The finding for one post, or :class:`Unmapped`.

    ``record_id`` (the SQS relay's delivery id) is the finding's external id in
    place of the mapped ``id_path``; ``prefix`` leads its finding id.
    """
    if not isinstance(post, dict):
        raise Unmapped("not a JSON object")
    paths = {to: config.get(f) for f, to in PATH_FIELDS.items() if config.get(f)}

    def at(key: str) -> Any:
        try:
            return resolve_path(post, paths[key])
        except KeyError as e:
            raise Unmapped(f"{key} path does not resolve") from e

    # No id mapped: the canonical body's digest, so a retried post dedupes.
    if record_id is not None:
        rec: Dict[str, Any] = {"id": record_id}
    else:
        rec = {"id": _text(at("id")) if "id" in paths else _canonical_id(post)}
    if "timestamp" in paths:
        ts = parse_alert_time(at("timestamp"))
        if ts is None:
            raise Unmapped("time does not parse")
    else:
        ts = received_at
    rec["timestamp"] = ts.replace(tzinfo=timezone.utc).isoformat()
    for key in ("title", "description"):
        if key in paths:
            rec[key] = _text(at(key))
    if "severity" in paths:
        # A vendor's own word (HoneyMCP's "warning") is stored as none, not dropped.
        rec["severity"] = _severity(at("severity"), config.get("severity_bands"))
    if "techniques" in paths:
        # Plain words among the ids are dropped, not the post; none left, no labels.
        raw = at("techniques")
        found = [
            str(v).strip().upper() for v in (raw if isinstance(raw, list) else [raw])
        ]
        if ids := list(dict.fromkeys(t for t in found if TECHNIQUE.fullmatch(t)))[
            :LIST_MAX
        ]:
            rec["mitre_predictions"] = ids
    context: Dict[str, Any] = {}
    for key in LIST_KEYS:
        if key in paths and (kept := _items(at(key))):
            context[key] = kept
    # "<namespace>/<workload or pod>", only when both halves are named; never guessed.
    namespace, workload = (
        _items(at(key))[:1] if key in paths else [] for key in ("namespace", "workload")
    )
    if namespace and (name := workload or context.get("pods", [])[:1]):
        context["workloads"] = [f"{namespace[0]}/{name[0]}"]
    # The sensor rule that fired, with the namespace a Tetragon namespaced policy is keyed by.
    if "rule" in paths and (rule := _items(at("rule"))[:1]):
        context[RULE_KEY] = {
            "name": rule[0],
            **({"namespace": namespace[0]} if namespace else {}),
        }
    # The ticket this alert is about, as one trimmed string.
    if "ticket" in paths and (ticket := _items(at("ticket"))[:1]):
        context[TICKET_KEY] = ticket[0]
    rec["entity_context"] = context
    finding = feed_finding(rec, prefix, instance, data_source)
    if finding is None:
        raise Unmapped("breaks the feed contract")
    return finding
