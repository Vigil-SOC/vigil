"""Microsoft Teams descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

MICROSOFT_TEAMS = register_descriptor(
    IntegrationDescriptor(
        id="microsoft-teams",
        category="Communications",
        mcp_servers={
            "microsoft-teams": {
                "command": "python3",
                "args": ["core/integrations/microsoft_teams/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField("webhook_url", secret=True),
            IntegrationField("tenant_id"),
        ),
    )
)
