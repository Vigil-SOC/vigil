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
        mcp_servers={
            # In-repo: adds and removes one identity's Deny in the one
            # AgentgatewayPolicy the operator created for Vigil (agentgateway v1.8.1).
            # See docs/agentgateway.md.
            "agentgateway": {
                "command": "python3",
                "args": ["core/integrations/agentgateway/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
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
