"""OpenCTI integration descriptor — source of truth for its registry entries.

Observable, indicator and entity lookups over the GraphQL API, and the TAXII 2.1
collections the threat feed poller pulls into threat_indicators. With ``write_as``
set, a person may send a closed case to OpenCTI as one report (#6959), and each
confirmed indicator's sighting is kept equal to Vigil's totals (#7247).
"""

from typing import Any, Dict, Optional

from core.integrations._base.descriptor import (
    CA_CERT_HELP,
    IntegrationDescriptor,
    IntegrationField,
    TaxiiFeed,
    parse_collection_ids,
    register_descriptor,
)

OPENCTI_REQUIRED = ("url", "api_token")


def _taxii_feed(config: Dict[str, Any]) -> Optional[TaxiiFeed]:
    """OpenCTI serves TAXII 2.1 discovery at ``{url}/taxii2/``."""
    collection_ids = parse_collection_ids(config.get("collection_ids"))
    if not collection_ids:
        return None
    url = config.get("url")
    return TaxiiFeed(
        server_url=f"{str(url).rstrip('/')}/taxii2/" if url else None,
        api_token=config.get("api_token"),
        collection_ids=collection_ids,
        verify_ssl=config.get("verify_ssl") is not False,
        ca_cert_path=config.get("ca_cert_path") or None,
    )


OPENCTI = register_descriptor(
    IntegrationDescriptor(
        id="opencti",
        category="Threat Intelligence",
        mcp_servers={
            # OpenCTI GraphQL API: observable, indicator and entity lookups.
            # Configure in Settings (platform URL, API token, optional CA path). The
            # tool reads via resolve(); there is no required env placeholder, so the
            # server stays dormant until the URL and token resolve.
            "opencti": {
                "command": "python3",
                "args": ["core/integrations/opencti/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "url",
                kind="url",
                label="OpenCTI Platform URL",
                required=True,
                placeholder="https://opencti.example.com",
                help="The platform's base URL. Vigil calls /graphql on it.",
            ),
            IntegrationField(
                "api_token",
                secret=True,
                label="API Token",
                required=True,
                placeholder="Your OpenCTI API token",
                help=(
                    "From your OpenCTI profile. The user's role needs Access knowledge "
                    "(KNOWLEDGE) and Allow token usage (APIACCESS_USETOKEN); add Access "
                    "connectors (MODULES) to show the ingest backlog. With Write As set, the "
                    "role also needs Create / Update knowledge (KNOWLEDGE_KNUPDATE), and Delete "
                    "knowledge (KNOWLEDGE_KNUPDATE_KNDELETE) to remove a sighting Vigil "
                    "wrote once its count falls to zero."
                ),
            ),
            # Unset verifies: skipping it sends the API token to whoever answers.
            IntegrationField(
                "verify_ssl",
                value_type="bool",
                default=True,
                label="Verify SSL Certificate",
            ),
            IntegrationField(
                "ca_cert_path",
                label="CA Certificate Path",
                placeholder="/etc/vigil/certs/root-ca.pem",
                help=CA_CERT_HELP,
            ),
            # Comma-separated TAXII collection ids the threat feed poller pulls
            # from {url}/taxii2/. Blank: lookups only, nothing is polled.
            IntegrationField(
                "collection_ids",
                label="TAXII Collection IDs",
                placeholder="collection-uuid-1,collection-uuid-2",
                help=(
                    "Comma-separated TAXII 2.1 collection IDs to pull from /taxii2/ on "
                    "the platform URL into Vigil's indicator table, with the token, SSL "
                    "and proxy settings above. Leave blank for lookups only."
                ),
            ),
            # The one switch for writes: blank, Vigil never writes to OpenCTI.
            IntegrationField(
                "write_as",
                label="Write As (Organization)",
                placeholder="Vigil SOC",
                help=(
                    "The OpenCTI organization Vigil writes as: the reports it sends and "
                    "the sightings of indicators confirmed on cases are created by it. "
                    "Vigil creates it if missing. Leave blank and Vigil never writes."
                ),
            ),
        ),
        taxii_feed=_taxii_feed,
        name="OpenCTI",
        description=(
            "Lookups in OpenCTI: observables and their indicators, threat actors, "
            "intrusion sets, malware, attack patterns and the relationships "
            "between them. Optionally pulls TAXII collections into Vigil's "
            "indicator feed. With Write As set, Vigil also writes: a closed case "
            "can be sent as one report, and each indicator confirmed as seen on a "
            "case gets a sighting with Vigil's count. Blank, Vigil never writes."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://docs.opencti.io/latest/reference/api/",
    )
)
