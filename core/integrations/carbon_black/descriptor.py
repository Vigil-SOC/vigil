"""Carbon Black integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

CARBON_BLACK = register_descriptor(
    IntegrationDescriptor(
        id="carbon-black",
        category="EDR/XDR",
        mcp_servers={
            "carbon-black": {
                "command": "python3",
                "args": ["core/integrations/carbon_black/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField("url"),
            IntegrationField("api_id"),
            IntegrationField("api_key", secret=True),
            IntegrationField("org_key"),
        ),
    )
)
