"""Ip Geolocation descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

IP_GEOLOCATION = register_descriptor(
    IntegrationDescriptor(
        id="ip-geolocation",
        category="Threat Intelligence",
        mcp_servers={
            "ip-geolocation": {
                "command": "python3",
                "args": ["core/integrations/ip_geolocation/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(IntegrationField("api_key", secret=True),),
    )
)
