"""The SQS relay's settings rules: one check for the declared parse, the Settings save and the consumer."""

from __future__ import annotations

import re
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from core.integrations.http_push.fields import PATH_FIELDS
from core.integrations.http_push.fields import field_refusal as push_refusal

# The delivery id is the finding's id, so there is no id_path.
MAP_FIELDS = tuple(f for f in PATH_FIELDS if f != "id_path")

_REGION = r"[a-z]{2}(?:-[a-z]+)+-\d"
_QUEUE_URL = re.compile(
    rf"https://(?:sqs\.(?P<r1>{_REGION})\.amazonaws\.com(?:\.cn)?"
    rf"|(?P<r2>{_REGION})\.queue\.amazonaws\.com"
    rf"|vpce-[a-z0-9-]+\.sqs\.(?P<r3>{_REGION})\.vpce\.amazonaws\.com)"
    r"/\d{12}/[A-Za-z0-9_-]{1,80}"
)
# An IAM role in any partition; a path may sit before the role's name.
_ROLE_ARN = re.compile(
    r"arn:aws(?:-cn|-us-gov)?:iam::\d{12}:role/(?:[\w+=,.@-]+/)*[\w+=,.@-]{1,64}",
    re.ASCII,
)
# STS's ExternalId rule.
_EXTERNAL_ID = re.compile(r"[\w+=,.@:/-]{2,1224}", re.ASCII)
QUEUE_RULE = "an SQS Standard queue URL, https://sqs.<region>.amazonaws.com/<account id>/<queue name>"


def queue_region(queue_url: str) -> Optional[str]:
    """The region a queue URL names; None when it is not SQS-shaped."""
    m = _QUEUE_URL.fullmatch(queue_url.strip())
    return m and (m["r1"] or m["r2"] or m["r3"])


def field_refusal(field: str, value: Any) -> Optional[str]:
    """Why ``value`` cannot be saved in ``field``; None when it can (or is unset)."""
    if value is None or value == "":
        return None
    if field == "queue_url":
        if not isinstance(value, str) or not queue_region(value):
            if isinstance(value, str) and value.strip().endswith(".fifo"):
                return "names a FIFO queue; only SQS Standard queues are supported"
            return f"must be {QUEUE_RULE}"
    elif field == "region":
        if not isinstance(value, str) or not re.fullmatch(_REGION, value.strip()):
            return "must be an AWS region such as us-east-1"
    elif field == "endpoint_url":
        from core.platform.url_safety import destination_refusal

        parts = urlsplit(str(value).strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return "must be an http(s) URL with a host"
        if why := destination_refusal(str(value)):
            return f"is refused ({why})"
    elif field == "role_arn":
        if not isinstance(value, str) or not _ROLE_ARN.fullmatch(value.strip()):
            return "must be an IAM role ARN, arn:aws:iam::<account id>:role/<name>"
    elif field == "external_id":
        if not isinstance(value, str) or not _EXTERNAL_ID.fullmatch(value):
            return "must be 2 to 1224 letters, digits or +=,.@:/-_"
    elif field == "id_path":
        return "is not used: the envelope's delivery_id is the finding's id"
    else:
        return push_refusal(field, value)
    return None


def role_refusal(config: Mapping[str, Any]) -> Optional[str]:
    """An External ID is only sent when a role is assumed."""
    if config.get("external_id") and not config.get("role_arn"):
        return "external_id is set without role_arn"
    return None


def config_refusal(config: Mapping[str, Any]) -> Optional[str]:
    """Why a resolved config cannot be polled; None when it can."""
    if not config.get("queue_url"):
        return "queue_url is not set"
    if why := role_refusal(config):
        return why
    for field, value in config.items():
        if why := field_refusal(field, value):
            return f"{field} {why}"
    return None
