"""SQS webhook relay descriptor: a queue a customer's relay writes webhooks to.

No MCP server and no inbound path: the daemon long-polls the queue over an
outbound connection (``services/daemon/sqs_relay.py``). Each instance
(``sqs-relay-<label>``) is one queue and one source, with its own field map and
Integration Health record. AWS credentials come from boto3's default chain,
never from the form; a queue's ``role_arn`` (and ``external_id``) is assumed
from it. A queue in ``auth_mode`` ``roles_anywhere`` instead exchanges its saved
certificate and key for ``role_arn``'s credentials. The envelope a relay writes is in ``docs/sqs-relay.md``.
"""

from core.integrations._base.aws import roles_anywhere_fields
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)
from core.integrations.sqs_relay.fields import MAP_FIELDS

SQS_RELAY = register_descriptor(
    IntegrationDescriptor(
        id="sqs-relay",
        category="SIEM",  # findings, as HTTP Push's
        fields=(
            IntegrationField("queue_url"),
            IntegrationField("auth_mode"),
            IntegrationField("role_arn"),
            IntegrationField("external_id"),
            # Read in-process by the daemon and the backend: no file_env.
            *roles_anywhere_fields(),
            IntegrationField("region"),
            IntegrationField("endpoint_url"),
            *(IntegrationField(f) for f in MAP_FIELDS),
            IntegrationField("min_severity"),
            IntegrationField("severity_bands"),
        ),
        instances=True,
    )
)


def is_relay_source(integration_id: str) -> bool:
    """``sqs-relay`` or one of its instances, by form alone (no database read)."""
    from core.integrations.integration_bridge_service import base_of

    return integration_id == SQS_RELAY.id or base_of(integration_id) == SQS_RELAY.id
