"""CrowdStrike integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)

CROWDSTRIKE = register_descriptor(
    IntegrationDescriptor(
        id="crowdstrike",
        category="EDR / XDR",
        mcp_servers={
            "crowdstrike": {
                "command": "uvx",
                "args": ["falcon-mcp==0.19.0"],
                "env": {
                    "FALCON_CLIENT_ID": "${FALCON_CLIENT_ID}",
                    "FALCON_CLIENT_SECRET": "${FALCON_CLIENT_SECRET}",
                    "FALCON_BASE_URL": "https://api.crowdstrike.com",
                },
            },
        },
        fields=(
            IntegrationField(
                "client_id",
                label="Client ID",
                required=True,
                placeholder="Your CrowdStrike client ID",
            ),
            IntegrationField(
                "client_secret",
                secret=True,
                label="Client Secret",
                required=True,
                placeholder="Your CrowdStrike client secret",
            ),
            # Every reader already falls back to this URL when it is unset.
            IntegrationField(
                "base_url",
                kind="url",
                default="https://api.crowdstrike.com",
                label="Base URL",
                required=True,
                help="Usually https://api.crowdstrike.com or region-specific endpoint",
            ),
        ),
        name="CrowdStrike Falcon",
        description=(
            "Query CrowdStrike Falcon for endpoint detections, host info, and IOC "
            "management. Requires Falcon API credentials. Optional for the Day 1 "
            "Report: Hosts: Read, which also feeds entity facts and lets agents "
            "search Falcon hosts; and, for its Known-exploited vulnerabilities "
            "module, Vulnerabilities: Read with a Spotlight subscription. Alert "
            "collection uses the read scope alert collection needs."
        ),
        functionality_type="Detection & Response",
        docs_url="https://www.crowdstrike.com/blog/tech-center/get-access-falcon-apis/",
        data_source="crowdstrike",
        badge=SourceBadge("CrowdStrike", "#e2705f", "shield"),
    )
)
