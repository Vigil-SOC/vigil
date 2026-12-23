"""Wiz descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    register_descriptor,
)

# Wiz's hosted MCP server at a fixed URL; the credential is the OAuth grant made
# with Connect (mcp-config.json "oauth"), so there is nothing to configure.
WIZ = register_descriptor(
    IntegrationDescriptor(
        id="wiz",
        category="Cloud Security",
        mcp_server_names=("wiz",),
        fields=(),
        name="Wiz",
        description=(
            "Read Wiz cloud issues, findings and resources, read-only. "
            "Connect signs in to Wiz once."
        ),
    )
)
