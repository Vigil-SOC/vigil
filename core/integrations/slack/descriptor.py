"""Slack integration descriptor — source of truth for Slack's registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

SLACK = register_descriptor(
    IntegrationDescriptor(
        id="slack",
        # Not the card's old "Incident Management": Communications grades as a
        # feed in core/memory/source_tier.py, and has its own card group.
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
            IntegrationField(
                "bot_token",
                secret=True,
                label="Bot Token",
                required=True,
                placeholder="xoxb-your-bot-token",
                help=(
                    "Create a Slack app at https://api.slack.com/apps. Bot scopes: "
                    "chat:write, channels:history, groups:history (private "
                    "channels), users:read, users:read.email."
                ),
            ),
            IntegrationField(
                "default_channel",
                label="Default Channel",
                placeholder="#security-alerts",
                help=(
                    "Optional: Default channel for notifications. Each case gets a "
                    "thread there, and a linked person can ask Vigil about the case "
                    "by mentioning the bot in it (answered within about two "
                    "minutes). Everyone in the channel sees the answers, so use a "
                    "private channel."
                ),
            ),
        ),
        name="Slack",
        description=(
            "Send alerts and investigation summaries to Slack channels. Enables "
            "team collaboration during incidents."
        ),
        functionality_type="Alerting & Collaboration",
        docs_url="https://api.slack.com/tutorials",
        logo="slack.svg",
    )
)
