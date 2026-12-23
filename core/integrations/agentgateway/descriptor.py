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
            IntegrationField(
                "server_url",
                label="API Server URL",
                required=True,
                placeholder="https://k8s.example.com:6443",
                help=(
                    "The Kubernetes API server the MCP runner reaches. Admit it "
                    "through MCP_RUNNER_EGRESS_ALLOW (Compose) or "
                    "mcpRunner.networkPolicy.extraEgress (Helm)."
                ),
            ),
            # Only from Settings (or its env var); never an in-cluster account.
            IntegrationField(
                "token",
                secret=True,
                label="Bearer Token",
                required=True,
                help=(
                    "The ServiceAccount token minted for Vigil (kubectl create "
                    "token). Vigil never reads an in-cluster account."
                ),
            ),
            IntegrationField(
                "namespace",
                label="Namespace",
                required=True,
                placeholder="agentgateway-system",
            ),
            IntegrationField(
                "policy_name",
                label="Policy Name",
                required=True,
                placeholder="vigil-deny",
                help=(
                    "The AgentgatewayPolicy Vigil owns. Vigil never creates, deletes "
                    "or touches another."
                ),
            ),
            IntegrationField(
                "claim",
                default="sub",
                label="Identity Claim",
                help=(
                    "The JWT claim the Deny compares, lower-cased. Use azp where sub "
                    "is the person an agent acts for."
                ),
            ),
            # Unset verifies: the tool reads None as True.
            IntegrationField(
                "verify_ssl",
                value_type="bool",
                default=True,
                label="Verify SSL Certificate",
            ),
            IntegrationField(
                "ca_cert_path",
                label="CA Certificate Path",
                placeholder="/etc/vigil/certs/cluster-ca.pem",
                help=(
                    "PEM trusted for this integration only: the cluster's CA. A path "
                    "on the Vigil backend host; mount it into the container. Leave "
                    "blank for the default store. Ignored when SSL verification is off."
                ),
            ),
        ),
        name="agentgateway",
        description=(
            "Denies one AI agent's JWT identity at an agentgateway (v1.8.1, "
            "Kubernetes) by adding an expression to the one AgentgatewayPolicy "
            "you create for Vigil, and removes it again. One-time setup in the "
            "cluster: that policy, targeting the Gateway with the Gateway's "
            'jwtAuthentication and a Deny of ["false"], and a ServiceAccount '
            "allowed only get, patch and update on it by name. Test fails until"
            " the policy is in that shape."
        ),
        summary=(
            "Deny one AI agent's JWT identity at agentgateway by an expression in "
            "the one policy you created for Vigil, and remove it again."
        ),
        functionality_type="Network Protection",
        docs_url="https://github.com/Vigil-SOC/vigil/blob/main/docs/agentgateway.md",
    )
)
