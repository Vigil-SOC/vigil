"""One relay envelope (version 1, docs/sqs-relay.md), through the source's field map, to a finding.

``{"version": 1, "delivery_id": str, "received_at": ISO-8601, "payload": object}``.
The delivery id, not the SQS message id or anything in the payload, is the
finding's external id, so a redelivered or replayed envelope dedupes on
``(data_source, external_id)``. The payload itself is not stored.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Mapping, Optional

from core.federation.adapters._base import parse_alert_time
from core.integrations.http_feed.adapter import MAX_ID as DELIVERY_ID_MAX
from core.integrations.http_push.mapping import Unmapped, to_finding

VERSION = 1


def parse(body: str) -> Dict[str, Any]:
    """The envelope's fields, or :class:`Unmapped` naming what is wrong (never its content)."""
    try:
        env = json.loads(body)
    except (TypeError, ValueError) as e:
        raise Unmapped("envelope is not JSON") from e
    if not isinstance(env, dict):
        raise Unmapped("envelope is not a JSON object")
    if env.get("version") != VERSION or isinstance(env.get("version"), bool):
        raise Unmapped(f"envelope version is not {VERSION}")
    delivery_id = env.get("delivery_id")
    if (
        not isinstance(delivery_id, str)
        or not delivery_id.strip()
        or len(delivery_id) > DELIVERY_ID_MAX
    ):
        raise Unmapped(f"delivery_id is not text of 1 to {DELIVERY_ID_MAX} characters")
    received_at = parse_alert_time(env.get("received_at"))
    if received_at is None:
        raise Unmapped("received_at is not an ISO-8601 time")
    if not isinstance(env.get("payload"), dict):
        raise Unmapped("payload is not a JSON object")
    return {
        "delivery_id": delivery_id.strip(),
        "received_at": received_at,
        "payload": env["payload"],
    }


def to_relay_finding(
    body: str, config: Mapping[str, Any], instance: Optional[str], data_source: str
) -> Dict[str, Any]:
    """The finding for one SQS message body, or :class:`Unmapped`."""
    env = parse(body)
    return to_finding(
        env["payload"],
        config,
        instance,
        data_source,
        env["received_at"],
        record_id=env["delivery_id"],
        prefix="sqs-",
    )
