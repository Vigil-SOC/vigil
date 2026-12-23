"""Microsoft Teams descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

MICROSOFT_TEAMS = register_descriptor(
    IntegrationDescriptor(
        id="microsoft-teams",
        # Communications grades as a feed (core/memory/source_tier.py).
        category="Communications",
        mcp_servers={
            "microsoft-teams": {
                "command": "python3",
                "args": ["core/integrations/microsoft_teams/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "webhook_url",
                secret=True,
                label="Webhook URL",
                required=True,
                placeholder="https://your-org.webhook.office.com/webhookb2/...",
                help="Create incoming webhook in Teams channel settings",
            ),
            IntegrationField(
                "tenant_id",
                label="Tenant ID",
                placeholder="Azure AD tenant ID (optional)",
                help="Optional: For advanced Graph API integration",
            ),
        ),
        name="Microsoft Teams",
        description=(
            "Post alerts and case updates to Microsoft Teams channels for SOC "
            "team communication."
        ),
        functionality_type="Alerting & Collaboration",
        docs_url=(
            "https://docs.microsoft.com/en-us/microsoftteams/platform/"
            "webhooks-and-connectors/how-to/add-incoming-webhook"
        ),
        logo="microsoft-teams.svg",
    )
)
