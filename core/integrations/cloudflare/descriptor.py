"""Cloudflare integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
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
            IntegrationField(
                "api_token",
                secret=True,
                label="API Token",
                required=True,
                help=(
                    "Create at Cloudflare → My Profile → API Tokens. Required scopes: "
                    "Zone:Firewall Services:Edit, Zone:WAF:Edit, "
                    "Account:Zero Trust:Edit, Account:Access:Edit, "
                    "Account:Account Analytics:Read."
                ),
            ),
            IntegrationField(
                "account_id",
                label="Account ID",
                help="Required for Zero Trust Gateway and Access actions.",
            ),
            IntegrationField(
                "zone_id",
                label="Default Zone ID",
                help=(
                    "Optional default zone for WAF rules. Individual actions may "
                    "override this."
                ),
            ),
        ),
        name="Cloudflare",
        description=(
            "Cloudflare WAF, Zero Trust Gateway, and Access response actions, plus "
            "read-only IP/domain threat lookups. Lets Vigil propose and (with "
            "approval) execute WAF blocks, Gateway DNS/HTTP block policies, and "
            "Zero Trust session revocations."
        ),
        functionality_type="Network Protection",
        docs_url="https://developers.cloudflare.com/api/",
        logo="cloudflare.svg",
        # Stored by its webhook router (ingestion.py), not polled: no adapter.
        data_source="cloudflare_cloudy",
        badge=SourceBadge("Cloudflare", icon="shield"),
    )
)
