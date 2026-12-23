"""InternetData descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

INTERNETDATA = register_descriptor(
    IntegrationDescriptor(
        id="internetdata",
        category="Sandbox / Analysis",
        mcp_servers={
            "internetdata": {
                "command": "python3",
                "args": ["core/integrations/internetdata/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                placeholder="Optional: your InternetData API key",
            ),
        ),
        name="InternetData",
        description=(
            "Each looked-up address is sent to internetdata.io. Get the country, AS, "
            "hostname and Tor or relay flags of IP addresses, with region, city and "
            "company on a paid key."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://docs.internetdata.io/api",
    )
)
