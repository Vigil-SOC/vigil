"""Ip Geolocation descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

IP_GEOLOCATION = register_descriptor(
    IntegrationDescriptor(
        id="ip-geolocation",
        category="Sandbox / Analysis",
        mcp_servers={
            "ip-geolocation": {
                "command": "python3",
                "args": ["core/integrations/ip_geolocation/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                required=True,
                placeholder="Your ip-api.com Pro API key",
            ),
        ),
        name="IP Geolocation",
        description=(
            "Each looked-up address is sent to ip-api.com. Get geolocation data "
            "for IP addresses."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://ip-api.com/docs/api:json",
    )
)
