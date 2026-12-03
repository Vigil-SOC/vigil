"""HTTP feed descriptor: one HTTPS endpoint speaking the feed contract.

No MCP server: the daemon's federation runner polls it. Each instance
(``http-feed-<label>``) is another feed, with its own settings, cursor and
Integration Health record.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

HTTP_FEED = register_descriptor(
    IntegrationDescriptor(
        id="http-feed",
        category="SIEM",  # findings from telemetry, like a SIEM's alerts
        fields=(
            IntegrationField("url"),
            IntegrationField("token", secret=True),
            IntegrationField("page_size", value_type="int", default=100),
        ),
        serverless_instances=True,
    )
)
