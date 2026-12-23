"""Google Threat Intelligence descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

GCP_THREAT_INTEL = register_descriptor(
    IntegrationDescriptor(
        id="gcp-threat-intel",
        category="Threat Intelligence",
        mcp_servers={
            "gcp-threat-intel": {
                "command": "uvx",
                # Pin mcp 1.x: this server uses the v1 mcp.server.fastmcp API, which mcp 2.x removed.
                "args": [
                    "--with",
                    "mcp==1.29.1",
                    "--from",
                    "gti-mcp==0.1.3",
                    "gti_mcp",
                ],
                "env": {
                    "VT_APIKEY": "${GCP_THREAT_INTEL_API_KEY:-${VIRUSTOTAL_API_KEY}}",
                },
            },
        },
        fields=(
            IntegrationField(
                "api_key",
                secret=True,
                label="VirusTotal API Key",
                required=True,
                placeholder="Your VirusTotal API key",
                help=(
                    "Uses your VirusTotal API key for Google Threat Intelligence "
                    "queries. Get one at virustotal.com."
                ),
            ),
        ),
        name="Google Threat Intelligence",
        description=(
            "Google Threat Intelligence (powered by VirusTotal/Mandiant) for file, "
            "URL, domain, and IP reputation lookups, threat actor profiles, and "
            "campaign tracking."
        ),
        summary=(
            "Google Threat Intelligence (Mandiant + VirusTotal) for threat actor "
            "profiles, campaigns, and IOC enrichment."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://cloud.google.com/threat-intelligence/docs",
        logo="google.svg",
    )
)
