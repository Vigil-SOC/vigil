"""CrowdStrike integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

CROWDSTRIKE = register_descriptor(
    IntegrationDescriptor(
        id="crowdstrike",
        category="EDR",
        mcp_servers={
            "crowdstrike": {
                "command": "uvx",
                "args": ["falcon-mcp==0.19.0"],
                "env": {
                    "FALCON_CLIENT_ID": "${FALCON_CLIENT_ID}",
                    "FALCON_CLIENT_SECRET": "${FALCON_CLIENT_SECRET}",
                    "FALCON_BASE_URL": "https://api.crowdstrike.com",
                },
            },
        },
        fields=(
            IntegrationField("client_id"),
            IntegrationField("client_secret", secret=True),
            IntegrationField("base_url"),
        ),
    )
)
