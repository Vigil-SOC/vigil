"""agentgateway integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

AGENTGATEWAY = register_descriptor(
    IntegrationDescriptor(
        id="agentgateway",
        category="Network Security",
        mcp_server_names=("agentgateway",),
        fields=(
            IntegrationField("server_url"),
            # Only from Settings (or its env var); never an in-cluster account.
            IntegrationField("token", secret=True),
            IntegrationField("namespace"),
            IntegrationField("policy_name"),
            IntegrationField("claim", default="sub"),
            IntegrationField("verify_ssl", value_type="bool"),
            IntegrationField("ca_cert_path"),
        ),
    )
)
