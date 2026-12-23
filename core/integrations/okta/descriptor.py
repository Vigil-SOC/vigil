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
        mcp_server_names=("okta",),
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
