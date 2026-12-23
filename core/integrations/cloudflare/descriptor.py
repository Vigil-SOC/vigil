"""Cloudflare integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

CLOUDFLARE = register_descriptor(
    IntegrationDescriptor(
        id="cloudflare",
        category="Network Security",
        mcp_servers={
            # Cloudflare WAF, Zero Trust Gateway, and Access response actions plus
            # read-only IP/domain threat lookups. Configure api_token (and optional
            # account_id, zone_id) in Settings → Integrations. Tools are no-ops until an
            # api_token is configured.
            # Cloudforce One threat-intel feeds are ingested separately by
            # daemon/threat_feed_poller.py and enrich findings via daemon/processor.py —
            # no MCP tool surface required for v1.
            "cloudflare": {
                "command": "python3",
                "args": ["core/integrations/cloudflare/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField("api_token", secret=True),
            IntegrationField("account_id"),
            IntegrationField("zone_id"),
        ),
    )
)
