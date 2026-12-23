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
        mcp_server_names=("jira",),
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
                placeholder="Won't Do=false_positive; Done=resolved",
                help=(
                    "Which resolutions of an exported issue close its case as a "
                    "person's determination: Name=category pairs separated by "
                    f'";". Categories: {", ".join(CATEGORIES)}. An unmapped '
                    "resolution goes on the case trail only. Empty: nothing "
                    "closes a case."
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
