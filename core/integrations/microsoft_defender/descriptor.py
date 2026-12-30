"""Microsoft Defender descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)

MICROSOFT_DEFENDER = register_descriptor(
    IntegrationDescriptor(
        id="microsoft-defender",
        category="EDR / XDR",
        mcp_servers={
            # Kept as custom tool: Defender XDR alerts and machines through Microsoft
            # Graph and the Defender API, with the saved app registration.
            "microsoft-defender": {
                "command": "python3",
                "args": ["core/integrations/microsoft_defender/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "tenant_id",
                label="Tenant ID",
                required=True,
                placeholder="Your Azure AD tenant ID",
            ),
            IntegrationField(
                "client_id",
                label="Client ID",
                required=True,
                placeholder="Application (client) ID",
            ),
            IntegrationField(
                "client_secret", secret=True, label="Client Secret", required=True
            ),
        ),
        # Portal alert page: the ``alertWebUrl`` in the example response at
        # https://learn.microsoft.com/graph/api/security-alert-get
        # (https://security.microsoft.com/alerts/<id>?tid=<tenant>). The id is
        # the Defender alert id Vigil stores as ``external_id``. Public cloud
        # only; sovereign-cloud portal hosts are not supported.
        console_link_template=(
            "https://security.microsoft.com/alerts/{external_id}?tid={tenant_id}"
        ),
        name="Microsoft Defender",
        description=(
            "Query Microsoft Defender XDR alerts and device info. Alerts are read "
            "from Microsoft Graph and need SecurityAlert.Read.All; Sentinel alerts "
            "are left to the Sentinel integration. Optional for the Day 1 Report: "
            "Machine.Read.All, which also lets agents look up a Defender machine by "
            "id; and, for its Known-exploited vulnerabilities module, the Microsoft "
            "Graph permission ThreatHunting.Read.All (application, admin-consented) "
            "with MDE P2 or Defender Vulnerability Management; an install that "
            "granted AdvancedQuery.Read.All must add it. To carry an approved "
            "isolation: Machine.Isolate. Granting Machine.CollectForensics as well "
            "turns on capture: each isolation also collects the machine's "
            "investigation package onto the case. Public cloud only."
        ),
        functionality_type="Detection & Response",
        docs_url=(
            "https://docs.microsoft.com/en-us/microsoft-365/security/"
            "defender-endpoint/api-hello-world"
        ),
        logo="microsoft-defender.svg",
        data_source="microsoft_defender",
        badge=SourceBadge("Defender", "#2a7de1", "shield"),
    )
)
