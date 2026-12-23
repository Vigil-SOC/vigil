"""Splunk integration descriptor — source of truth for Splunk's registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

# What the self-hosted tool needs to log in; the MCP credential gate reads it too.
SPLUNK_SELFHOSTED_REQUIRED = ("server_url", "username", "password")

SPLUNK = register_descriptor(
    IntegrationDescriptor(
        id="splunk",
        category="SIEM",
        # The self-hosted REST server Vigil ships; the official one is SPLUNK_MCP.
        mcp_servers={
            # Self-hosted Splunk via REST API. Configure in Settings (server URL such as
            # https://splunk.example.com:8089, username, password). The tool reads via
            # resolve(), which also accepts SPLUNK_URL, SPLUNK_USERNAME and
            # SPLUNK_PASSWORD from the environment; there is no required env
            # placeholder, so the server stays dormant until server_url, username and
            # password all resolve. Port 8089 uses HTTPS by default.
            "splunk-selfhosted": {
                "command": "python3",
                "args": ["core/integrations/splunk/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField("server_url"),
            IntegrationField("username"),
            IntegrationField("password", secret=True),
            # Unset verifies: skipping it sends the login password to whoever answers.
            IntegrationField("verify_ssl", value_type="bool", default=True),
            IntegrationField("ca_cert_path"),
            IntegrationField("lookback_hours", value_type="int"),
            # Every search the rule checks send (Runs, Quiet, Sees) spends one.
            IntegrationField("max_searches_per_hour", value_type="int", default=30),
            IntegrationField("quiet_max_alerts_per_day", value_type="int", default=50),
            # Noisy and Silent thresholds; defaults are quiet.DEFAULTS.
            IntegrationField("noisy_min_alerts", value_type="int", default=100),
            IntegrationField("noisy_multiple", value_type="int", default=10),
            IntegrationField("silent_days", value_type="int", default=7),
            IntegrationField("silent_min_active_days", value_type="int", default=5),
        ),
    )
)


# Splunk's official MCP server: a remote entry whose ${SPLUNK_MCP_URL} and
# ${SPLUNK_MCP_TOKEN} remote_target reads from these fields at each connect, so a
# save is used with no restart. The URL is an ordinary field; one saved earlier
# as the secret SPLUNK_MCP_URL, or set in the environment, still resolves.
SPLUNK_MCP = register_descriptor(
    IntegrationDescriptor(
        id="splunk-mcp",
        category="SIEM",
        mcp_servers={
            # Splunk Official MCP Server. Deploy via Azure Marketplace (Splunk-hosted)
            # or self-managed, then configure it in Settings on the Splunk (Official
            # MCP) card: its URL (https), saved with the card, and the bearer it
            # accepts, stored encrypted as SPLUNK_MCP_TOKEN; both are read at each
            # connect, so no restart. Those environment variables still work as a
            # fallback. Remote: the
            # backend and daemon connect over streamable HTTP themselves, no process and
            # no runner. See:
            # https://www.splunk.com/en_us/blog/artificial-intelligence/unlocking-ai-driven-operations-with-splunk-mcp-server-on-azure-marketplace.html
            "splunk": {
                "url": "${SPLUNK_MCP_URL}",
                "headers": {
                    "Authorization": "Bearer ${SPLUNK_MCP_TOKEN}",
                },
            },
        },
        fields=(
            IntegrationField("url"),
            IntegrationField("token", secret=True),
        ),
    )
)
