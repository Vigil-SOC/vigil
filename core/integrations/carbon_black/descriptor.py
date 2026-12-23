"""Carbon Black integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

CARBON_BLACK = register_descriptor(
    IntegrationDescriptor(
        id="carbon-black",
        category="EDR / XDR",
        mcp_servers={
            "carbon-black": {
                "command": "python3",
                "args": ["core/integrations/carbon_black/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "url",
                kind="url",
                label="Carbon Black URL",
                required=True,
                placeholder="https://defense.conferdeploy.net",
            ),
            IntegrationField("api_id", label="API ID", required=True),
            IntegrationField(
                "api_key", secret=True, label="API Secret Key", required=True
            ),
            IntegrationField("org_key", label="Organization Key", required=True),
        ),
        name="VMware Carbon Black",
        description=(
            "Connect to VMware Carbon Black Cloud for endpoint security and "
            "threat hunting."
        ),
        summary=(
            "Query VMware Carbon Black for endpoint events, process trees, "
            "and binary analysis."
        ),
        functionality_type="Detection & Response",
        docs_url="https://developer.carbonblack.com/",
    )
)
