"""Google SecOps (Chronicle) descriptor — source of truth for its registry entries.

google-secops-mcp reads CHRONICLE_PROJECT_ID, CHRONICLE_CUSTOMER_ID and
CHRONICLE_REGION, the names these fields resolve to (``_ENV_VAR_OVERRIDES``).
An optional service-account key from the card is written to a 0600 file and
pointed at by GOOGLE_APPLICATION_CREDENTIALS (``file_env``); left empty, the
server uses Application Default Credentials where it runs.
"""

from core.integrations._base.descriptor import (
    BLANK,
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
        category="SIEM / Data Lake",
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
            IntegrationField(
                "project_id",
                label="GCP Project ID",
                required=True,
                placeholder="my-gcp-project",
                help="The Google Cloud project ID linked to your Chronicle instance.",
            ),
            IntegrationField(
                "customer_id",
                label="Chronicle Customer ID",
                required=True,
                placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
                help="Your Chronicle customer ID (UUID format).",
            ),
            # The launch passes CHRONICLE_REGION even when empty; never send "".
            # The form shows "us" only as the placeholder.
            IntegrationField(
                "region",
                default="us",
                form_default=BLANK,
                label="Region",
                placeholder="us",
                help=(
                    "Chronicle region (e.g., us, europe, asia-southeast1). "
                    "Defaults to us."
                ),
            ),
            IntegrationField(
                "service_account_key",
                secret=True,
                file_env="GOOGLE_APPLICATION_CREDENTIALS",
                label="Service account key (JSON)",
                multiline=True,
                json=True,
                placeholder='{\n  "type": "service_account",\n  ...\n}',
                help=(
                    "Optional. Paste the key file of a service account with "
                    "Chronicle / SecOps read access (e.g. the Chronicle API Viewer "
                    "role). The server reads it as a file only it can read. Leave "
                    "blank to use the Application Default Credentials where the "
                    "server runs (metadata server, workload identity)."
                ),
            ),
        ),
        name="Google SecOps (Chronicle)",
        description=(
            "Google Security Operations (formerly Chronicle) for cloud-native "
            "threat detection, investigation, and response. Query security "
            "telemetry with UDM search and detection rules."
        ),
        summary=(
            "Query Google SecOps (Chronicle) for UDM security events, detection "
            "rules, and threat investigation."
        ),
        functionality_type="Log Analysis & SIEM",
        docs_url="https://cloud.google.com/chronicle/docs",
        logo="google-secops.svg",
    )
)
