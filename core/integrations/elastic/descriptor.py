"""Elastic integration descriptor — source of truth for Elastic's registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)
from core.integrations._base.tls import CA_CERT_HELP

# Auth is either/or (API key or user/password), so only the URL is required.
ELASTIC_REQUIRED = ("elasticsearch_url",)


def _check(name: str, label: str, default: int, help: str) -> IntegrationField:
    """A rule-check threshold: the form shows its default as the placeholder."""
    return IntegrationField(
        name,
        value_type="int",
        default=default,
        label=label,
        placeholder=str(default),
        help=help,
    )


ELASTIC = register_descriptor(
    IntegrationDescriptor(
        id="elastic-siem",
        category="SIEM / Data Lake",
        mcp_servers={
            # Elastic Security via Elasticsearch REST API. Configure in Settings
            # (elasticsearch URL, API key or username/password, optional Kibana URL).
            # The tool reads via resolve(); there is no required env placeholder, so the
            # server stays dormant until the Elasticsearch URL resolves.
            "elastic": {
                "command": "python3",
                "args": ["core/integrations/elastic/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "elasticsearch_url",
                kind="url",
                label="Elasticsearch URL",
                required=True,
                placeholder="https://elasticsearch.example.com:9200",
                help=(
                    "For a Wazuh indexer use https://<indexer>:9200 with basic auth for "
                    "a user holding a read role on wazuh-alerts-* (Wazuh 4.x) or "
                    "wazuh-findings-v5-* (Wazuh 5)."
                ),
            ),
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                help="API key for authentication (recommended)",
            ),
            IntegrationField(
                "username", label="Username", help="Alternative to API key"
            ),
            IntegrationField(
                "password",
                secret=True,
                label="Password",
                help="Required if using username auth",
            ),
            IntegrationField(
                "kibana_url",
                kind="url",
                label="Kibana URL",
                placeholder="https://kibana.example.com:5601",
                help=(
                    "Required for Elastic Security detection alert ingestion and case "
                    "sync. Leave blank for a Wazuh indexer: alerts are then ingested "
                    "from the index pattern directly."
                ),
            ),
            IntegrationField(
                "index_pattern",
                # the clients' fallback (tool.py, ingestion.py, client.py)
                default=".alerts-security.alerts-default",
                label="Alert Index Pattern",
                help=(
                    "Dot-prefixed Elastic alert indices must start with .alerts-, "
                    ".internal.alerts-, or .siem-signals-. For a Wazuh indexer leave "
                    "Kibana URL blank and use wazuh-alerts-4.x-* (4.x), "
                    "wazuh-findings-v5-* (5.x), or both comma-separated."
                ),
            ),
            # The index of ECS network records the daily site traffic read
            # searches (#6516). No default: unset, no traffic is read.
            IntegrationField(
                "network_index",
                label="Network Index",
                placeholder="logs-network_traffic-*",
                help=(
                    "The index (or pattern) of ECS network records: source.ip, "
                    "destination.ip, destination.port and event.outcome. Vigil reads it "
                    "once a day for site traffic totals between declared zones and "
                    "crown jewels. Leave blank to read no traffic."
                ),
            ),
            # Unset (or 0) already reads as ingestion.DEFAULT_MIN_RULE_LEVEL.
            _check(
                "min_rule_level",
                "Minimum Rule Level (Wazuh)",
                7,
                "Wazuh indexer only, when Kibana URL is blank: ingest alerts at or "
                "above this rule level (1-16). Wazuh 5 rates findings low to critical "
                "instead: 1-6 ingests low and up, 7-11 medium and up, 12-14 high and "
                "up, 15-16 critical only.",
            ),
            # Unset verifies, as every client of it reads it.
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
            # Searches Vigil's rule checks may send Elasticsearch per hour.
            _check(
                "max_searches_per_hour",
                "Max Rule-Check Searches per Hour",
                30,
                "How many searches Vigil's detection rule checks (Quiet, Sees) may "
                "send this cluster per hour. Work over the budget waits for the next "
                "sync.",
            ),
            # Quiet fails a rule averaging more alerts per day than this.
            _check(
                "quiet_max_alerts_per_day",
                "Quiet: Max Alerts per Day",
                50,
                "A Kibana or Wazuh rule averaging more alerts per day than this (over "
                "up to 30 days) fails its Quiet check.",
            ),
            # Noisy fails a rule with this many alerts today and this multiple of
            # its daily mean over the 29 days before.
            _check(
                "noisy_min_alerts",
                "Noisy: Min Alerts Today",
                100,
                "A Kibana or Wazuh rule fails its Noisy check when today (UTC, so far) "
                "has at least this many alerts and the multiple below of its daily "
                "mean over the 29 days before.",
            ),
            _check(
                "noisy_multiple",
                "Noisy: Multiple of Daily Mean",
                10,
                "How many times its own daily mean a Kibana or Wazuh rule's alerts "
                "today must reach to fail Noisy.",
            ),
            # Silent fails a rule with no alert in this many days that had alerts
            # on this many distinct days of the rest of the 30.
            _check(
                "silent_days",
                "Silent: Days Without Alerts",
                7,
                "A Kibana or Wazuh rule with no alert in this many days fails its "
                "Silent check, if it fired on enough days of the rest of the 30.",
            ),
            _check(
                "silent_min_active_days",
                "Silent: Min Active Days Before",
                5,
                "How many distinct days with alerts, before the silent days, a Kibana "
                "or Wazuh rule needs to fail Silent. A rule that rarely fires is never "
                "silent.",
            ),
        ),
        name="Elastic Security",
        description=(
            "Query Elasticsearch and Elastic Security for logs, IOC hits, and "
            "detection alerts. Requires an Elasticsearch URL and API key or "
            "username/password."
        ),
        functionality_type="Log Analysis & SIEM",
        docs_url="https://www.elastic.co/guide/en/security/current/index.html",
        logo="elastic.svg",
        data_source="elastic",
        badge=SourceBadge("Elastic", "#f0bf1a", "bolt"),
    )
)
