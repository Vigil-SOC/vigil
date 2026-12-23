"""Wiz descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    register_descriptor,
)

# Wiz's hosted MCP server at a fixed URL; the credential is the OAuth grant made
# with Connect (its entry's "oauth"), so there is nothing to configure.
WIZ = register_descriptor(
    IntegrationDescriptor(
        id="wiz",
        category="Cloud Security",
        mcp_servers={
            # Wiz's hosted MCP server, read-only. An admin connects it from the Wiz card
            # in Settings (Connect in its details drawer); the sign-in uses Wiz's
            # dynamic registration. A tenant that refuses unregistered clients takes a
            # client ID (and an optional secret) saved for the server with Connect.
            # Vigil connects to Wiz's hosted server, so a site with no outbound
            # connection leaves it not connected. The URL is the resource in Wiz's
            # protected-resource metadata, trailing slash included. See
            # docs/mcp-oauth.md
            "wiz": {
                "url": "https://mcp.app.wiz.io/",
                "oauth": {
                    "scope": "read:all offline_access",
                },
            },
        },
        fields=(),
        name="Wiz",
        description=(
            "Read Wiz cloud issues, findings and resources, read-only. "
            "Connect signs in to Wiz once."
        ),
    )
)
