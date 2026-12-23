"""Slack integration descriptor — source of truth for Slack's registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

SLACK = register_descriptor(
    IntegrationDescriptor(
        id="slack",
        category="Communications",
        mcp_servers={
            # Kept as custom tool. Slack Platform MCP Server (official, in development)
            # focuses on app development, not SOC alerting. Monitor for slack_send_alert
            # support.
            "slack": {
                "command": "python3",
                "args": ["core/integrations/slack/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField("bot_token", secret=True),
            IntegrationField("default_channel"),
        ),
    )
)
