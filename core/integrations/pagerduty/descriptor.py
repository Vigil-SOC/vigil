"""Pagerduty integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

PAGERDUTY = register_descriptor(
    IntegrationDescriptor(
        id="pagerduty",
        # Communications grades as a feed (core/memory/source_tier.py).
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
            IntegrationField(
                "api_token",
                secret=True,
                label="API Token",
                required=True,
                placeholder="Your PagerDuty API token",
                help="Create API key at https://support.pagerduty.com/docs/api-access-keys",
            ),
            IntegrationField(
                "integration_key",
                secret=True,
                label="Integration Key",
                required=True,
                placeholder="Service integration key",
                help="Events API v2 integration key for your service",
            ),
            IntegrationField(
                "default_urgency",
                default="high",
                kind="select",
                label="Default Urgency",
                options=(("high", "High"), ("low", "Low")),
            ),
        ),
        name="PagerDuty",
        description=(
            "Trigger and manage PagerDuty incidents for on-call alerting and "
            "escalation during security events."
        ),
        functionality_type="Alerting & Collaboration",
        docs_url=(
            "https://developer.pagerduty.com/docs/"
            "ZG9jOjExMDI5NTgw-events-api-v2-overview"
        ),
        logo="pagerduty.svg",
    )
)
