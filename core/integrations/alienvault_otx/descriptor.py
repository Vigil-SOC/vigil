"""Alienvault Otx descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

ALIENVAULT_OTX = register_descriptor(
    IntegrationDescriptor(
        id="alienvault-otx",
        category="Threat Intelligence",
        mcp_servers={
            # Kept as custom tool. Consider consolidating with FastMCP ThreatIntel
            # (multi-source: OTX + VT + AbuseIPDB + IPinfo) when available as a stable
            # package.
            "alienvault-otx": {
                "command": "python3",
                "args": ["core/integrations/alienvault_otx/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(IntegrationField("api_key", secret=True),),
    )
)
