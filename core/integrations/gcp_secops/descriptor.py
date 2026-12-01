"""Google SecOps (Chronicle) integration descriptor.

google-secops-mcp reads CHRONICLE_PROJECT_ID, CHRONICLE_CUSTOMER_ID and
CHRONICLE_REGION, the names these fields resolve to (``_ENV_VAR_OVERRIDES``).
Its Google credential file still comes from the process env (``child_env``).
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

# Region is not gated on: unset falls back to the server's own default.
GCP_SECOPS_REQUIRED = ("project_id", "customer_id")

GCP_SECOPS = register_descriptor(
    IntegrationDescriptor(
        id="gcp-secops",
        category="SIEM",
        mcp_server_names=("gcp-secops",),
        fields=(
            IntegrationField("project_id"),
            IntegrationField("customer_id"),
            # The launch passes CHRONICLE_REGION even when empty; never send "".
            IntegrationField("region", default="us"),
        ),
    )
)
