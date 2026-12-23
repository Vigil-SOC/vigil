"""Firecrawl descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

FIRECRAWL = register_descriptor(
    IntegrationDescriptor(
        id="firecrawl",
        category="Threat Intelligence",
        mcp_servers={
            "firecrawl": {
                "command": "npx",
                "args": ["-y", "firecrawl-mcp@3.45.0"],
                "env": {
                    "FIRECRAWL_API_KEY": "${FIRECRAWL_API_KEY}",
                },
            },
        },
        fields=(
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                required=True,
                placeholder="fc-...",
                help="Get your API key from https://www.firecrawl.dev/app/api-keys",
            ),
        ),
        name="Firecrawl",
        description=(
            "Search and read web pages during an investigation — vendor advisories, "
            "CVE writeups, and reporting on an observable."
        ),
        summary=(
            "Web search and page retrieval for an investigation. Retrieved pages are "
            "scrubbed and delimited before a model sees them — a page is data, not "
            "direction."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://docs.firecrawl.dev/",
    )
)
