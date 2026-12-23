"""Pagerduty integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

PAGERDUTY = register_descriptor(
    IntegrationDescriptor(
        id="pagerduty",
        category="Communications",
        mcp_servers={
            "pagerduty": {
                "command": "uvx",
                "args": ["pagerduty-mcp==1.1.0", "--enable-write-tools"],
                "env": {
                    "PAGERDUTY_USER_API_KEY": "${PAGERDUTY_API_KEY}",
                    "PAGERDUTY_API_HOST": "https://api.pagerduty.com",
                },
            },
        },
        fields=(
            IntegrationField("api_token", secret=True),
            IntegrationField("integration_key", secret=True),
            IntegrationField("default_urgency"),
        ),
    )
)
