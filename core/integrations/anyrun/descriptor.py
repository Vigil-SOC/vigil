"""Anyrun integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

ANYRUN = register_descriptor(
    IntegrationDescriptor(
        id="anyrun",
        category="Sandbox / Analysis",
        mcp_servers={
            "anyrun": {
                "command": "python3",
                "args": ["core/integrations/anyrun/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                required=True,
                help="Get your API key from https://any.run/api-documentation/",
            ),
        ),
        name="ANY.RUN",
        description="Interactive malware analysis using ANY.RUN sandbox.",
        functionality_type="Malware Analysis",
        docs_url="https://any.run/api-documentation/",
    )
)
