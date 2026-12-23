"""Sentinelone integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

# The saved URL is not a secret, so the dormancy gate reads it off the integration.
SENTINELONE_REQUIRED = ("api_url", "api_token")

SENTINELONE = register_descriptor(
    IntegrationDescriptor(
        id="sentinelone",
        category="EDR / XDR",
        mcp_server_names=("sentinelone",),
        fields=(
            IntegrationField(
                "api_url",
                kind="url",
                label="API URL",
                required=True,
                placeholder="https://your-instance.sentinelone.net",
            ),
            IntegrationField(
                "api_token",
                secret=True,
                label="API Token",
                required=True,
                placeholder="Your SentinelOne API token",
            ),
        ),
        name="SentinelOne",
        description=(
            "Integrate with SentinelOne for autonomous endpoint protection with"
            " AI-powered threat detection."
        ),
        summary=(
            "Query SentinelOne for alerts, asset inventory, and vulnerabilities "
            "via the read-only Purple AI MCP."
        ),
        functionality_type="Detection & Response",
        docs_url="https://usea1-partners.sentinelone.net/docs/en/using-api-tokens.html",
        logo="sentinelone.svg",
    )
)
