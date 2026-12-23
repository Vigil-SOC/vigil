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
        mcp_servers={
            # Git pin: PyPI stops at scc-mcp 0.1.1, which has no search_findings;
            # upstream at this commit adds it, still versioned 0.1.1. Pin mcp 1.x: this
            # server still uses the v1 mcp.server.fastmcp API, which mcp 2.x removed.
            "gcp-scc": {
                "command": "uvx",
                "args": [
                    "--with",
                    "mcp==1.29.1",
                    "--from",
                    "git+https://github.com/google/mcp-security.git@7bc425808ec1ddcbe4e4863500aaceb2743519ca#subdirectory=server/scc",
                    "scc_mcp",
                ],
                "env": {},
            },
        },
        fields=(
            IntegrationField(
                "service_account_key",
                secret=True,
                file_env="GOOGLE_APPLICATION_CREDENTIALS",
                label="Service account key (JSON)",
                multiline=True,
                json=True,
                placeholder='{\n  "type": "service_account",\n  ...\n}',
                help=(
                    "Optional. Paste the key file of a service account with read "
                    "access to Security Command Center and Cloud Asset Inventory. "
                    "The server reads it as a file only it can read. Leave blank to "
                    "use the Application Default Credentials where the server runs "
                    "(metadata server, workload identity)."
                ),
            ),
            IntegrationField(
                "organization_id",
                label="Organization ID",
                placeholder="e.g., 123456789",
                help=(
                    "Optional. The Google Cloud organization whose Security Command "
                    "Center findings Vigil reads for failing controls on a Google "
                    "Cloud resource; those reads are scoped by it. Left blank, those "
                    "controls read as not checked."
                ),
            ),
        ),
        name="Google Security Command Center",
        description=(
            "Read Security Command Center findings and Cloud Asset Inventory "
            "for a Google Cloud project or organization, named on each call."
        ),
        summary=(
            "Search Google Cloud Security Command Center findings by resource, "
            "class, category and state, read their details and remediation, and "
            "mute or unmute a finding."
        ),
        functionality_type="Cloud Security Posture",
        docs_url=(
            "https://cloud.google.com/security-command-center/docs/"
            "how-to-programmatic-access"
        ),
    )
)
