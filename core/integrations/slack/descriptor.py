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
        mcp_server_names=("slack",),
        fields=(
            IntegrationField(
                "bot_token",
                secret=True,
                label="Bot Token",
                required=True,
                placeholder="xoxb-your-bot-token",
                help="Create a Slack app at https://api.slack.com/apps",
            ),
            IntegrationField(
                "default_channel",
                label="Default Channel",
                placeholder="#security-alerts",
                help="Optional: Default channel for notifications",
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
