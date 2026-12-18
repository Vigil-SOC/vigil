"""Azure Sentinel descriptor — source of truth for its registry entries.

No MCP server: the federation runner collects its incidents and the detection
inventory lists its analytics rules, both with the saved service principal.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

AZURE_SENTINEL = register_descriptor(
    IntegrationDescriptor(
        id="azure-sentinel",
        category="SIEM",
        fields=(
            IntegrationField("tenant_id"),
            IntegrationField("client_id"),
            IntegrationField("client_secret", secret=True),
            IntegrationField("subscription_id"),
            IntegrationField("resource_group"),
            IntegrationField("workspace_name"),
        ),
    )
)
