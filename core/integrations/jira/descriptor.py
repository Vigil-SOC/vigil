"""Jira integration descriptor — source of truth for Jira's registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)
from core.integrations.jira.resolution_map import CATEGORIES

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
            IntegrationField(
                "url",
                kind="url",
                label="Jira URL",
                required=True,
                placeholder="https://your-domain.atlassian.net",
            ),
            IntegrationField("username", label="Email/Username", required=True),
            IntegrationField(
                "api_token",
                secret=True,
                label="API Token",
                required=True,
                help=(
                    "Create API token at "
                    "https://id.atlassian.com/manage-profile/security/api-tokens"
                ),
            ),
            IntegrationField(
                "project_key",
                label="Default Project Key",
                placeholder="SEC",
                help="Optional: Default project for creating issues",
            ),
            # "Name=category; ..." (resolution_map.py); refused at save if wrong.
            IntegrationField(
                "resolution_map",
                label="Resolution Map",
                placeholder="Won't Do=false_alarm; Done=attack_confirmed",
                help=(
                    "Which resolutions of an exported issue prepare a close of its "
                    "case: Name=category pairs separated by "
                    f'";". Categories: {", ".join(CATEGORIES)}. A mapped resolution '
                    "puts the case in Needs you with that category filled in, for a "
                    "person to confirm; Jira never closes the case. An unmapped "
                    "resolution, or one mapped to resolved, false_positive or "
                    "unable_to_resolve (the words before the six outcomes), "
                    "prepares no category, and the person picks one. "
                    "Empty: no category is prepared."
                ),
                server_checked=True,
            ),
        ),
        name="Jira",
        description=(
            "Create and manage Jira issues for incident tracking, remediation "
            "tasks, and SOC workflow integration."
        ),
        functionality_type="Incident Tracking & SOAR",
        docs_url="https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/",
        logo="jira.svg",
    )
)
