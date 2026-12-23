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
        mcp_servers={
            "sentinelone": {
                "command": "uvx",
                "args": [
                    "--from",
                    "git+https://github.com/Sentinel-One/purple-mcp.git@v0.7.0",
                    "purple-mcp",
                    "--mode",
                    "stdio",
                ],
                "env": {
                    "PURPLEMCP_CONSOLE_TOKEN": "${SENTINELONE_API_TOKEN}",
                    "PURPLEMCP_CONSOLE_BASE_URL": "${SENTINELONE_API_URL}",
                },
            },
        },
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
