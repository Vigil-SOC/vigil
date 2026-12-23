"""Azure Sentinel descriptor — source of truth for its registry entries.

No MCP server: the federation runner collects its incidents and the detection
inventory lists its analytics rules, both with the saved service principal.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)

AZURE_SENTINEL = register_descriptor(
    IntegrationDescriptor(
        id="azure-sentinel",
        category="SIEM / Data Lake",
        fields=(
            IntegrationField("tenant_id", label="Tenant ID", required=True),
            IntegrationField("client_id", label="Client ID", required=True),
            IntegrationField(
                "client_secret", secret=True, label="Client Secret", required=True
            ),
            IntegrationField("subscription_id", label="Subscription ID", required=True),
            IntegrationField("resource_group", label="Resource Group", required=True),
            IntegrationField(
                "workspace_name",
                label="Workspace Name",
                required=True,
                help=(
                    "Sentinel workspace resource name. The Log Analytics workspace "
                    "GUID is a different value."
                ),
            ),
        ),
        name="Microsoft Sentinel",
        description=(
            "Collect Microsoft Sentinel incidents as findings and list its analytics "
            "rules, with a service principal that can read the workspace."
        ),
        functionality_type="Log Analysis & SIEM",
        docs_url="https://docs.microsoft.com/en-us/azure/sentinel/",
        data_source="azure_sentinel",
        badge=SourceBadge("Sentinel", "#2a7de1", "shield"),
    )
)
