"""VStrike integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

VSTRIKE = register_descriptor(
    IntegrationDescriptor(
        id="vstrike",
        category="Network Security",
        mcp_servers={
            # CloudCurrent VStrike network topology fusion layer. Set VSTRIKE_BASE_URL,
            # VSTRIKE_USERNAME and VSTRIKE_PASSWORD in .env, or configure in Settings >
            # Integrations. Only the credentials gate dormancy: a URL saved in Settings
            # is in the integration config, not the secret store the gate reads.
            "vstrike": {
                "command": "python3",
                "args": ["core/integrations/vstrike/tool.py"],
                "cwd": "${workspaceFolder}",
                "env": {
                    "VSTRIKE_USERNAME": "${VSTRIKE_USERNAME}",
                    "VSTRIKE_PASSWORD": "${VSTRIKE_PASSWORD}",
                    "VSTRIKE_BASE_URL": "${VSTRIKE_BASE_URL:-}",
                    "VSTRIKE_VERIFY_SSL": "${VSTRIKE_VERIFY_SSL:-}",
                },
            },
        },
        fields=(
            IntegrationField("url"),
            # The catalog types username as text, but client.py reads it through
            # get_secret alongside the password for the /mcp-login exchange, so
            # it stays in the encrypted store.
            IntegrationField("username", secret=True),
            IntegrationField("password", secret=True),
            IntegrationField("verify_ssl", value_type="bool"),
            IntegrationField("ca_cert_path"),
        ),
    )
)
