"""Microsoft Defender descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

MICROSOFT_DEFENDER = register_descriptor(
    IntegrationDescriptor(
        id="microsoft-defender",
        category="EDR",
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
            IntegrationField("tenant_id"),
            IntegrationField("client_id"),
            IntegrationField("client_secret", secret=True),
        ),
        # Portal alert page: the ``alertWebUrl`` in the example response at
        # https://learn.microsoft.com/graph/api/security-alert-get
        # (https://security.microsoft.com/alerts/<id>?tid=<tenant>). The id is
        # the Defender alert id Vigil stores as ``external_id``. Public cloud
        # only; sovereign-cloud portal hosts are not supported.
        console_link_template=(
            "https://security.microsoft.com/alerts/{external_id}?tid={tenant_id}"
        ),
    )
)
