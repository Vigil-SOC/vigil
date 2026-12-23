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
        category="EDR/XDR",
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
            IntegrationField("api_url"),
            IntegrationField("api_token", secret=True),
        ),
    )
)
