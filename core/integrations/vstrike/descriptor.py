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
            IntegrationField(
                "url",
                kind="url",
                label="VStrike Base URL",
                required=True,
                placeholder="https://vstrike.net",
                help="Base URL of your VStrike deployment.",
            ),
            # client.py reads username through get_secret alongside the password
            # for the /mcp-login exchange, so it stays in the encrypted store and
            # the form masks it like any stored secret.
            IntegrationField(
                "username",
                secret=True,
                label="Username",
                required=True,
                placeholder="deeptempo_manager",
                help=(
                    "VStrike account username. Vigil exchanges username + password "
                    "for a JWT via /mcp-login and refreshes it automatically — no "
                    "API key paste needed."
                ),
            ),
            IntegrationField(
                "password",
                secret=True,
                label="Password",
                required=True,
                placeholder="Password for the VStrike account",
                help=(
                    "VStrike account password. Stored encrypted at "
                    "~/.vigil/secrets.enc — never written to disk in plaintext."
                ),
            ),
            # Unset verifies: the tool reads None as True.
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
                help=(
                    "PEM trusted for this integration only, in place of the default "
                    "store: the private CA that signed the server certificate. A path "
                    "on the Vigil backend host; mount it into the container. Leave "
                    "blank for the default store. Ignored when SSL verification is off."
                ),
            ),
        ),
        name="CloudCurrent VStrike",
        description=(
            "Embed VStrike's network topology UI inside Vigil case investigations. "
            "Vigil drives which network and what kill-chain to play; VStrike "
            "streams the visualization back via WebSocket. Provides segment, "
            "criticality, mission-system, blast-radius, and attack-path enrichment "
            "to every Vigil agent."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://cloudcurrent.biz/vstrike",
    )
)
