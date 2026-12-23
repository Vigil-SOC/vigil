"""Cloudforce One integration descriptor — source of truth for its registry entries.

The poller and the credential check both resolve this descriptor. There is no
MCP server: Vigil pulls the TAXII collections itself.
"""

from typing import Any, Dict, Optional

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    TaxiiFeed,
    parse_collection_ids,
    register_descriptor,
)


def _taxii_feed(config: Dict[str, Any]) -> Optional[TaxiiFeed]:
    """Its existing fields are its feed; no TLS fields, so it always verifies."""
    collection_ids = parse_collection_ids(config.get("collection_ids"))
    if not collection_ids:
        return None
    from core.config import get_integration_config

    # Saved only: the resolver would read CLOUDFORCE_ONE_POLL_INTERVAL_SECONDS,
    # which is not a fallback, ahead of THREAT_FEED_POLL_INTERVAL.
    stored = get_integration_config("cloudforce_one").get("poll_interval_seconds")
    interval = None if stored in (None, "") else config.get("poll_interval_seconds")
    return TaxiiFeed(
        server_url=config.get("taxii_server_url"),
        api_token=config.get("api_token"),
        collection_ids=collection_ids,
        poll_interval_seconds=interval,
    )


CLOUDFORCE_ONE = register_descriptor(
    IntegrationDescriptor(
        id="cloudforce_one",
        category="Threat Intelligence",
        fields=(
            IntegrationField(
                "api_token",
                secret=True,
                label="API Token",
                required=True,
                help="Cloudflare API token with Account:Cloudforce One:Read scope.",
            ),
            # Form defaults only: Test names an unset URL as missing, and an
            # unset interval leaves the poller's own.
            IntegrationField(
                "taxii_server_url",
                kind="url",
                form_default=(
                    "https://api.cloudflare.com/client/v4/accounts/{account_id}"
                    "/cloudforce-one/threat-events/taxii2/"
                ),
                label="TAXII 2.1 Discovery URL",
                required=True,
                placeholder="https://api.cloudflare.com/.../taxii2/",
                help=(
                    "TAXII 2.1 discovery endpoint. Substitute {account_id} with your "
                    "Cloudflare account ID."
                ),
            ),
            IntegrationField(
                "collection_ids",
                label="Collection IDs",
                required=True,
                placeholder="collection-uuid-1,collection-uuid-2",
                help=(
                    "Comma-separated list of TAXII collection IDs to poll. Leave empty "
                    "to skip polling."
                ),
            ),
            IntegrationField(
                "poll_interval_seconds",
                value_type="int",
                form_default=900,
                label="Poll Interval (seconds)",
                help=(
                    "How often Vigil pulls the latest indicators. Default 900 (15 min); "
                    "minimum enforced server-side is 60."
                ),
            ),
        ),
        taxii_feed=_taxii_feed,
        name="Cloudflare Cloudforce One",
        description=(
            "Cloudforce One STIX/TAXII 2.1 threat-intel feeds. Vigil polls configured "
            "collections, normalizes indicators, and enriches findings whose IOCs "
            "match. Operates independently of the Cloudflare WAF/Zero Trust "
            "integration so customers can subscribe to either or both."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://developers.cloudflare.com/security-center/cloudforce-one/",
        logo="cloudflare.svg",
    )
)
