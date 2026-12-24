"""Splunk integration descriptor — source of truth for Splunk's registry entries."""

from typing import Any, Mapping, Tuple

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)
from core.integrations._base.tls import CA_CERT_HELP


def splunk_missing(config: Mapping[str, Any]) -> Tuple[str, ...]:
    """What the self-hosted client lacks to sign in: a URL plus a token, or both
    username and password. Every "is Splunk configured" gate reads this."""
    absent = () if config.get("server_url") else ("server_url",)
    if config.get("token"):
        return absent
    return absent + tuple(f for f in ("username", "password") if not config.get(f))


def splunk_unread_secrets(config: Mapping[str, Any]) -> Tuple[str, ...]:
    """Secrets a save never sends: a token wins, so the password goes unread."""
    return ("password",) if config.get("token") else ()


_DOCS = "https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTprolog"


def _number(name: str, label: str, default: int, help: str) -> IntegrationField:
    """A number the form shows its default for, as the placeholder too."""
    return IntegrationField(
        name,
        value_type="int",
        default=default,
        label=label,
        placeholder=str(default),
        help=help,
    )


SPLUNK = register_descriptor(
    IntegrationDescriptor(
        id="splunk",
        category="SIEM / Data Lake",
        # The self-hosted REST server Vigil ships; the official one is SPLUNK_MCP.
        mcp_servers={
            # Self-hosted Splunk via REST API. Configure in Settings (server URL such as
            # https://splunk.example.com:8089, then an authentication token, or a
            # username and password). The tool reads via resolve(), which also accepts
            # SPLUNK_URL, SPLUNK_USERNAME and SPLUNK_PASSWORD from the environment;
            # there is no required env placeholder, so the server stays dormant until
            # splunk_missing() finds nothing absent. Port 8089 uses HTTPS by default.
            "splunk-selfhosted": {
                "command": "python3",
                "args": ["core/integrations/splunk/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "server_url",
                kind="url",
                label="Splunk Server URL",
                required=True,
                placeholder="https://splunk.example.com:8089",
                help="Splunk management port (usually 8089)",
            ),
            # A token, or a username and password: either signs in (splunk_missing).
            IntegrationField(
                "token",
                secret=True,
                label="Authentication Token",
                help=(
                    "A Splunk authentication token, sent as Authorization: Bearer. "
                    "Needed unless a username and password are set; when both are "
                    "saved, the token is used."
                ),
            ),
            IntegrationField(
                "username",
                label="Username",
                placeholder="admin",
                help="With the password, signs in when no token is set.",
            ),
            IntegrationField(
                "password",
                secret=True,
                label="Password",
                help="With the username, signs in when no token is set.",
            ),
            # Unset verifies: skipping it sends the login password to whoever answers.
            IntegrationField(
                "verify_ssl",
                value_type="bool",
                default=True,
                label="Verify SSL Certificate",
                help=(
                    "Leave on. For a private CA, set the CA Certificate Path instead "
                    "of turning this off."
                ),
            ),
            IntegrationField(
                "ca_cert_path",
                label="CA Certificate Path",
                placeholder="/etc/vigil/certs/root-ca.pem",
                help=CA_CERT_HELP,
            ),
            # Read nowhere yet, so its default changes no behaviour.
            _number(
                "lookback_hours",
                "Lookback Hours",
                168,
                "Default time range for queries (in hours, default: 168 = 7 days)",
            ),
            # Every search the rule checks send (Runs, Quiet, Sees) spends one.
            _number(
                "max_searches_per_hour",
                "Max Rule-Check Searches per Hour",
                30,
                "How many searches Vigil's detection rule checks (Runs, Quiet, Sees) "
                "may send this Splunk per hour. 0 sends none. Work over the budget "
                "waits for the next sync.",
            ),
            _number(
                "quiet_max_alerts_per_day",
                "Quiet: Max Alerts per Day",
                50,
                "A saved search averaging more triggered alerts (or Enterprise "
                "Security notables) per day than this (over up to 30 days) fails its "
                "Quiet check.",
            ),
            # Noisy and Silent thresholds; defaults are quiet.DEFAULTS.
            _number(
                "noisy_min_alerts",
                "Noisy: Min Alerts Today",
                100,
                "A Splunk saved search fails its Noisy check when today (UTC, so far) "
                "has at least this many alerts and the multiple below of its daily "
                "mean over the 29 days before.",
            ),
            _number(
                "noisy_multiple",
                "Noisy: Multiple of Daily Mean",
                10,
                "How many times its own daily mean a Splunk saved search's alerts "
                "today must reach to fail Noisy.",
            ),
            _number(
                "silent_days",
                "Silent: Days Without Alerts",
                7,
                "A Splunk saved search with no alert in this many days fails its "
                "Silent check, if it fired on enough days of the rest of the 30.",
            ),
            _number(
                "silent_min_active_days",
                "Silent: Min Active Days Before",
                5,
                "How many distinct days with alerts, before the silent days, a Splunk "
                "saved search needs to fail Silent. A rule that rarely fires is never "
                "silent.",
            ),
        ),
        name="Splunk (Self-Hosted)",
        description=(
            "Run SPL searches against a self-hosted Splunk over its REST API (port "
            "8089) for log analysis, correlation searches, and alert triage. The "
            "server URL and an authentication token, or a username and password, "
            "are configured in Settings."
        ),
        functionality_type="Log Analysis & SIEM",
        docs_url=_DOCS,
        logo="splunk.svg",
        data_source="splunk",
        badge=SourceBadge("Splunk", "#65a637", "search"),
        proxy_note=(
            "Applies to the self-hosted REST client only, not the Splunk (Official "
            "MCP) card, which uses the deployment egress proxy."
        ),
    )
)


# Splunk's official MCP server: a remote entry whose ${SPLUNK_MCP_URL} and
# ${SPLUNK_MCP_TOKEN} remote_target reads from these fields at each connect, so a
# save is used with no restart. The URL is an ordinary field; one saved earlier
# as the secret SPLUNK_MCP_URL, or set in the environment, still resolves.
# No adapter polls it, so it names no data_source.
SPLUNK_MCP = register_descriptor(
    IntegrationDescriptor(
        id="splunk-mcp",
        category="SIEM / Data Lake",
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
            IntegrationField(
                "url",
                kind="url",
                label="MCP Server URL",
                required=True,
                placeholder="https://splunk-mcp.example.com/mcp",
                help="The server's streamable-HTTP endpoint; https only.",
            ),
            IntegrationField(
                "token",
                secret=True,
                label="Bearer Token",
                required=True,
                help=(
                    "Sent as Authorization: Bearer <token>. Stored encrypted "
                    "server-side; never sent to the browser."
                ),
            ),
        ),
        name="Splunk (Official MCP)",
        description=(
            "The official Splunk MCP server, deployed separately from Splunk "
            "Enterprise. Vigil connects to it over HTTPS with a bearer token, both "
            "configured in Settings. SPLUNK_MCP_URL and SPLUNK_MCP_TOKEN in the "
            "environment still work as a fallback."
        ),
        functionality_type="Log Analysis & SIEM",
        docs_url=(
            "https://www.splunk.com/en_us/blog/artificial-intelligence/"
            "unlocking-ai-driven-operations-with-splunk-mcp-server-on-azure-marketplace.html"
        ),
        logo="splunk.svg",
    )
)
