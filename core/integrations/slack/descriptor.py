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
                    "Create a Slack app at https://api.slack.com/apps with the bot "
                    "scopes chat:write, channels:history, groups:history (private "
                    "channels), users:read and users:read.email, install it, and "
                    "invite the bot to the channel."
                ),
            ),
            IntegrationField(
                "default_channel",
                label="Default Channel",
                placeholder="#security-alerts",
                help=(
                    "Optional: the channel each case's thread opens in. Someone whose "
                    "Slack user ID is linked to their Vigil account can mention the "
                    "bot in a case's thread to ask about the case, and the answer "
                    "goes to everyone in this channel: a private channel is "
                    "recommended. Vigil reads the threads every 2 minutes, so a "
                    "question waits up to 2 minutes before Vigil starts on it."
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
