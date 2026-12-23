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
        mcp_server_names=("cloudflare",),
        fields=(
            IntegrationField(
                "api_token",
                secret=True,
                label="API Token",
                required=True,
                help=(
                    "Create at Cloudflare → My Profile → API Tokens. Required scopes: "
                    "Zone:Firewall Services:Edit, Account:Zero Trust:Edit, "
                    "Account:Access:Edit, Account:Account Analytics:Read."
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
