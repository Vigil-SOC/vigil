"""Misp integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

MISP = register_descriptor(
    IntegrationDescriptor(
        id="misp",
        category="Threat Intelligence",
        mcp_servers={
            # MISP via REST API. Set MISP_URL and MISP_API_KEY (generate an Auth Key in
            # the MISP UI) in .env; MISP_VERIFY_SSL=false for a local self-signed cert
            # (defaults to verify). The tool loads all three from .env directly; only
            # MISP_API_KEY gates dormancy, so the server stays dormant until it is set.
            "misp": {
                "command": "python3",
                "args": ["core/integrations/misp/tool.py"],
                "cwd": "${workspaceFolder}",
                "env": {
                    "MISP_API_KEY": "${MISP_API_KEY}",
                },
            },
        },
        fields=(
            IntegrationField("url"),
            IntegrationField("api_key", secret=True),
            IntegrationField("verify_ssl", value_type="bool"),
            IntegrationField("ca_cert_path"),
        ),
    )
)
