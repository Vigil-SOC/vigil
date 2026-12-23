"""Azure Ad integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

AZURE_AD = register_descriptor(
    IntegrationDescriptor(
        id="azure-ad",
        category="Identity & Access",
        mcp_servers={
            # Kept as custom tool: Microsoft Entra (Azure AD rebrand) users, groups and
            # sign-ins through Microsoft Graph.
            "azure-ad": {
                "command": "python3",
                "args": ["core/integrations/azure_ad/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField("tenant_id", label="Tenant ID", required=True),
            IntegrationField("client_id", label="Client ID", required=True),
            IntegrationField(
                "client_secret", secret=True, label="Client Secret", required=True
            ),
        ),
        name="Azure Active Directory",
        description=(
            "Look up Microsoft Entra ID (Azure AD) users and apps, read sign-in "
            "logs, and disable or enable a user. Sign-in logs and Test need "
            "AuditLog.Read.All and Entra ID P1 or P2."
        ),
        functionality_type="Identity & Access Management",
        docs_url="https://docs.microsoft.com/en-us/azure/active-directory/",
        logo="microsoft-entra-id.svg",
    )
)
