"""Tetragon integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

TETRAGON = register_descriptor(
    IntegrationDescriptor(
        id="tetragon",
        category="EDR / XDR",
        mcp_servers={
            # In-repo: writes one Vigil-labelled TracingPolicyNamespaced, an
            # enforce-mode copy of a listed policy selecting one workload, and
            # deletes it again (Tetragon v1.8.0). See docs/tetragon.md.
            "tetragon": {
                "command": "python3",
                "args": ["core/integrations/tetragon/tool.py"],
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
                "policies",
                label="Policies Vigil May Enforce",
                required=True,
                placeholder="block-shell, block-curl",
                help=(
                    "Names of TracingPolicies you created in monitor mode, comma "
                    "separated. Vigil enforces a copy of one of these on one "
                    "workload, and refuses any other name."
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
        name="Tetragon",
        description=(
            "Contains one Kubernetes workload under a Tetragon (v1.8.0) policy: "
            "writes an enforce-mode copy of a policy you listed, selecting only "
            "that workload's pods, and deletes the copy on Release, so your "
            "policy keeps observing. One-time setup in the cluster: each listed "
            "policy in monitor mode, and a ServiceAccount allowed to read them "
            "and workloads, and to write TracingPolicyNamespaced objects."
        ),
        summary=(
            "Contain one Kubernetes workload with an enforce-mode copy of a Tetragon "
            "policy you listed, and release it again."
        ),
        functionality_type="Detection & Response",
        docs_url="https://github.com/Vigil-SOC/vigil/blob/main/docs/tetragon.md",
    )
)
