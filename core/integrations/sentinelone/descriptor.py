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
        mcp_server_names=("sentinelone",),
        fields=(
            IntegrationField("api_url"),
            IntegrationField("api_token", secret=True),
        ),
    )
)
