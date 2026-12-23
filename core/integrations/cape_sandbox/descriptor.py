"""Cape Sandbox integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

CAPE_SANDBOX = register_descriptor(
    IntegrationDescriptor(
        id="cape-sandbox",
        category="Sandbox Analysis",
        mcp_servers={
            "cape-sandbox": {
                "command": "python3",
                "args": ["core/integrations/cape_sandbox/tool.py"],
                "cwd": "${workspaceFolder}",
                "env": {
                    "CAPE_SANDBOX_URL": "${CAPE_SANDBOX_URL}",
                    "CAPE_SANDBOX_API_KEY": "${CAPE_SANDBOX_API_KEY}",
                },
            },
        },
        fields=(
            IntegrationField("url"),
            IntegrationField("api_key", secret=True),
        ),
    )
)
