"""Jira integration descriptor — source of truth for Jira's registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

JIRA = register_descriptor(
    IntegrationDescriptor(
        id="jira",
        category="Incident Management",
        mcp_servers={
            # Atlassian Rovo MCP Server (official). Covers Jira + Confluence + Compass.
            # Uses OAuth 2.1 via browser flow. See:
            # https://github.com/atlassian/atlassian-mcp-server
            # mcp-remote pinned to exactly 0.19.0. CVE-2025-6514 (GHSA-6xpm-ggf7-wc3p,
            # affects >=0.0.5 <0.1.16) is fixed in 0.1.16; keep an exact pin at or above
            # it.
            "jira": {
                "command": "npx",
                "args": ["-y", "mcp-remote@0.19.0", "https://mcp.atlassian.com/v1/mcp"],
            },
        },
        fields=(
            IntegrationField("url"),
            IntegrationField("username"),
            IntegrationField("api_token", secret=True),
            IntegrationField("project_key"),
            # "Name=category; ..." (resolution_map.py); refused at save if wrong.
            IntegrationField("resolution_map"),
        ),
    )
)
