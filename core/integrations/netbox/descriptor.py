"""NetBox integration descriptor — source of truth for its registry entries.

Read-only: netbox-mcp-server (pinned in mcp-config.json) reads NETBOX_URL and
NETBOX_TOKEN, the names these fields resolve to.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

# The saved URL is not a secret, so the dormancy gate reads it off the integration.
NETBOX_REQUIRED = ("url", "token")

NETBOX = register_descriptor(
    IntegrationDescriptor(
        id="netbox",
        category="Asset & CMDB",
        mcp_server_names=("netbox",),
        fields=(
            IntegrationField("url"),
            IntegrationField("token", secret=True),
        ),
    )
)
