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
            IntegrationField(
                "url",
                kind="url",
                label="NetBox URL",
                required=True,
                placeholder="https://netbox.example.com",
            ),
            IntegrationField(
                "token",
                secret=True,
                label="API Token",
                required=True,
                help=(
                    "A read-only token: in NetBox, uncheck Write enabled when you "
                    "create it. Vigil never writes."
                ),
            ),
        ),
        name="NetBox",
        description=(
            "Read-only NetBox lookups. Entity facts read a host's role, tenant, "
            "site, status and primary addresses, and an address's device, tenant "
            "and innermost prefix with its VLAN, role and site. Give it a "
            "read-only API token."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://github.com/netboxlabs/netbox-mcp-server",
    )
)
