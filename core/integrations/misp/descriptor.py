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
        mcp_server_names=("misp",),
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
