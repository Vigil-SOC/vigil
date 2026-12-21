"""Google Security Command Center descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

# scc-mcp builds its client once, from Application Default Credentials only, and
# takes the project or organization per call: no project field. An empty key
# leaves ADC as it is (metadata server, workload identity, a backend pointer).
# organization_id scopes the failing-controls read (bindings.yaml), passed per
# call: a gcp_resource name names no project.
GCP_SCC = register_descriptor(
    IntegrationDescriptor(
        id="gcp-scc",
        category="Cloud Security",
        mcp_server_names=("gcp-scc",),
        fields=(
            IntegrationField(
                "service_account_key",
                secret=True,
                file_env="GOOGLE_APPLICATION_CREDENTIALS",
            ),
            IntegrationField("organization_id"),
        ),
    )
)
