"""Google SecOps (Chronicle) descriptor — source of truth for its registry entries.

google-secops-mcp reads CHRONICLE_PROJECT_ID, CHRONICLE_CUSTOMER_ID and
CHRONICLE_REGION, the names these fields resolve to (``_ENV_VAR_OVERRIDES``).
An optional service-account key from the card is written to a 0600 file and
pointed at by GOOGLE_APPLICATION_CREDENTIALS (``file_env``); left empty, the
server uses Application Default Credentials where it runs.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

# Saved on the integration row, not the secret store, so the dormancy gate reads
# them off the row. Region is not gated: it has a default; the key is optional.
GCP_SECOPS_REQUIRED = ("project_id", "customer_id")

GCP_SECOPS = register_descriptor(
    IntegrationDescriptor(
        id="gcp-secops",
        category="SIEM",
        mcp_servers={
            # Pin mcp 1.x: this server uses the v1 mcp.server.fastmcp API, which mcp 2.x
            # removed.
            "gcp-secops": {
                "command": "uvx",
                "args": [
                    "--with",
                    "mcp==1.29.1",
                    "--from",
                    "google-secops-mcp==0.7.1",
                    "secops_mcp",
                ],
                "env": {
                    "CHRONICLE_PROJECT_ID": "${CHRONICLE_PROJECT_ID}",
                    "CHRONICLE_CUSTOMER_ID": "${CHRONICLE_CUSTOMER_ID}",
                    "CHRONICLE_REGION": "${CHRONICLE_REGION}",
                },
            },
        },
        fields=(
            IntegrationField("project_id"),
            IntegrationField("customer_id"),
            # The launch passes CHRONICLE_REGION even when empty; never send "".
            IntegrationField("region", default="us"),
            IntegrationField(
                "service_account_key",
                secret=True,
                file_env="GOOGLE_APPLICATION_CREDENTIALS",
            ),
        ),
    )
)
