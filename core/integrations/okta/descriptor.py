"""Okta integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

OKTA = register_descriptor(
    IntegrationDescriptor(
        id="okta",
        category="Identity & Access",
        mcp_servers={
            # Upstream's console script points at a module that does not exist, so this
            # runs okta_mcp.server under the tool's python. The server reads
            # OKTA_CLIENT_ORGURL, a full URL; Settings stores the bare domain.
            "okta": {
                "command": "uvx",
                "args": [
                    "--from",
                    "git+https://github.com/fctr-id/okta-mcp-server.git@02.0-beta",
                    "python",
                    "-m",
                    "okta_mcp.server",
                ],
                "env": {
                    "OKTA_CLIENT_ORGURL": "https://${OKTA_DOMAIN}",
                    "OKTA_API_TOKEN": "${OKTA_API_TOKEN}",
                },
            },
        },
        fields=(
            IntegrationField(
                "domain",
                label="Okta Domain",
                required=True,
                placeholder="dev-123456.okta.com",
            ),
            IntegrationField(
                "api_token", secret=True, label="API Token", required=True
            ),
        ),
        name="Okta",
        description=(
            "Query Okta for user authentication events, suspicious sign-ins, "
            "and identity-based threat investigation."
        ),
        functionality_type="Identity & Access Management",
        docs_url="https://developer.okta.com/docs/reference/",
        logo="okta.svg",
    )
)
