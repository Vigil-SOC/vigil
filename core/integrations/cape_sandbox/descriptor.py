"""Cape Sandbox integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

CAPE_SANDBOX = register_descriptor(
    IntegrationDescriptor(
        id="cape-sandbox",
        category="Sandbox / Analysis",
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
            IntegrationField(
                "url",
                kind="url",
                label="CAPE URL",
                required=True,
                placeholder="https://cape.example.com",
            ),
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                required=True,
                help="CAPEv2 REST API token, from your CAPE deployment.",
            ),
        ),
        name="CAPE Sandbox",
        description=(
            "Detonate files and URLs in a self-hosted CAPEv2 sandbox for behavioral "
            "analysis, IOCs, and PCAPs."
        ),
        functionality_type="Malware Analysis",
        docs_url="https://capev2.readthedocs.io/en/latest/usage/api.html",
    )
)
