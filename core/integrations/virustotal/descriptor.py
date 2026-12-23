"""Virustotal integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

VIRUSTOTAL = register_descriptor(
    IntegrationDescriptor(
        id="virustotal",
        category="Threat Intelligence",
        mcp_servers={
            "virustotal": {
                "command": "npx",
                "args": ["-y", "@burtthecoder/mcp-virustotal@1.0.42"],
                "env": {
                    "VIRUSTOTAL_API_KEY": "${VIRUSTOTAL_API_KEY}",
                },
            },
        },
        fields=(
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                required=True,
                placeholder="Your VirusTotal API key",
                help="Get your API key from https://www.virustotal.com/gui/my-apikey",
            ),
        ),
        name="VirusTotal",
        description=(
            "Check file hashes, URLs, domains, and IPs against VirusTotal's "
            "threat intelligence database."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://developers.virustotal.com/reference/overview",
        logo="virustotal.svg",
    )
)
