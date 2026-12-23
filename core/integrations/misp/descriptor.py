"""Misp integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    CA_CERT_HELP,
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
            IntegrationField(
                "url",
                kind="url",
                label="MISP Server URL",
                required=True,
                placeholder="https://misp.example.com",
            ),
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                required=True,
                placeholder="Your MISP API key",
            ),
            # Unset resolves to None, which the tool and Test read as verify.
            IntegrationField(
                "verify_ssl",
                value_type="bool",
                form_default=True,
                label="Verify SSL Certificate",
            ),
            IntegrationField(
                "ca_cert_path",
                label="CA Certificate Path",
                placeholder="/etc/vigil/certs/root-ca.pem",
                help=CA_CERT_HELP,
            ),
        ),
        name="MISP",
        description=(
            "Connect to MISP (Malware Information Sharing Platform) for threat sharing."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://www.misp-project.org/documentation/",
    )
)
