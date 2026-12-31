"""Linear descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    register_descriptor,
)

# Linear's hosted MCP server at a fixed URL; the credential is the OAuth grant made
# with Connect (its entry's "oauth"), so there is nothing to configure. Its tools
# read and write issues within that grant, under Vigil's tool classes and
# approvals. A site with no outbound connection leaves it not connected. See
# docs/mcp-oauth.md
LINEAR = register_descriptor(
    IntegrationDescriptor(
        id="linear",
        category="Incident Management",
        mcp_servers={"linear": {"url": "https://mcp.linear.app/mcp", "oauth": True}},
        fields=(),
        name="Linear",
        description=(
            "Read, create and update Linear issues from agent runs. "
            "Connect signs in to Linear once."
        ),
        docs_url="https://linear.app/docs/mcp",
    )
)
