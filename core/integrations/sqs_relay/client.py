"""The one way a relay queue is reached: by the daemon's consumer and by Test.

The session is the process's default AWS chain, assuming the queue's
``role_arn`` when one is set. The only call made here is ``GetQueueAttributes``
(the visibility timeout): it neither receives, deletes nor hides a message.
"""

from __future__ import annotations

from typing import Any, Mapping, Tuple

from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
    NoCredentialsError,
    ReadTimeoutError,
)

from core.integrations._base.aws import build_session
from core.integrations.sqs_relay.fields import queue_region


def connect(
    source: str, config: Mapping[str, Any], botocore_config: Config
) -> Tuple[Any, int]:
    """A new SQS client for ``source``'s queue and the queue's visibility timeout (blocking).

    Each call builds its own session: boto3's default session is not thread-safe.
    """
    from core.platform.url_safety import refuse_destination

    endpoint = (config.get("endpoint_url") or "").strip() or None
    if endpoint:
        refuse_destination(endpoint)  # checked again at connect, as on save
    region = (config.get("region") or "").strip() or queue_region(config["queue_url"])
    session = build_session(
        (config.get("role_arn") or "").strip() or None,
        config.get("external_id") or None,
        f"vigil-{source}",
        region,  # STS in the queue's region
    )
    client = session.client(
        "sqs", region_name=region, endpoint_url=endpoint, config=botocore_config
    )
    attrs = client.get_queue_attributes(
        QueueUrl=config["queue_url"], AttributeNames=["VisibilityTimeout"]
    )["Attributes"]
    return client, int(attrs.get("VisibilityTimeout") or 30)


def describe_exc(exc: BaseException) -> str:
    """Something safe to show: the AWS error code or the exception's type, never its text."""
    if isinstance(exc, ClientError):
        return (exc.response.get("Error") or {}).get("Code") or "ClientError"
    if isinstance(exc, NoCredentialsError):
        return "no AWS credentials found"
    if isinstance(exc, (ConnectTimeoutError, ReadTimeoutError)):
        return "the endpoint did not answer in time"
    if isinstance(exc, EndpointConnectionError):
        return "could not connect to the endpoint"
    return type(exc).__name__
