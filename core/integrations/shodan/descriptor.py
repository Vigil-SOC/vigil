"""Shodan integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

SHODAN = register_descriptor(
    IntegrationDescriptor(
        id="shodan",
        category="Threat Intelligence",
        mcp_servers={
            "shodan": {
                "command": "npx",
                "args": ["-y", "@burtthecoder/mcp-shodan@1.0.43"],
                "env": {
                    "SHODAN_API_KEY": "${SHODAN_API_KEY}",
                },
            },
        },
        fields=(
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                required=True,
                placeholder="Your Shodan API key",
                help="Get your API key from https://account.shodan.io/",
            ),
        ),
        name="Shodan",
        description=(
            "Search for internet-connected devices and gather intelligence on "
            "IP addresses."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://developer.shodan.io/",
    )
)
