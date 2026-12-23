"""Palo Alto integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

PALO_ALTO = register_descriptor(
    IntegrationDescriptor(
        id="palo-alto",
        category="Network Security",
        mcp_servers={
            # Kept as custom tool. Prisma AIRS MCP (official, Jan 2026) focuses on
            # securing AI agents, not PAN-OS firewall management. Evaluate if it covers
            # block_ip/get_threats use cases.
            "palo-alto": {
                "command": "python3",
                "args": ["core/integrations/palo_alto/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField("hostname"),
            IntegrationField("api_key", secret=True),
            IntegrationField("verify_ssl", value_type="bool"),
            IntegrationField("ca_cert_path"),
        ),
    )
)
