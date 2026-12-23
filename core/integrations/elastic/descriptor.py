"""Elastic integration descriptor — source of truth for Elastic's registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

# Auth is either/or (API key or user/password), so only the URL is required.
ELASTIC_REQUIRED = ("elasticsearch_url",)

ELASTIC = register_descriptor(
    IntegrationDescriptor(
        id="elastic-siem",
        category="SIEM",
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
            IntegrationField("elasticsearch_url"),
            IntegrationField("api_key", secret=True),
            IntegrationField("username"),
            IntegrationField("password", secret=True),
            IntegrationField("kibana_url"),
            IntegrationField("index_pattern"),
            # The index of ECS network records the daily site traffic read
            # searches (#6516). No default: unset, no traffic is read.
            IntegrationField("network_index"),
            IntegrationField("min_rule_level", value_type="int"),
            IntegrationField("verify_ssl", value_type="bool"),
            IntegrationField("ca_cert_path"),
            # Searches Vigil's rule checks may send Elasticsearch per hour.
            IntegrationField("max_searches_per_hour", value_type="int", default=30),
            # Quiet fails a rule averaging more alerts per day than this.
            IntegrationField("quiet_max_alerts_per_day", value_type="int", default=50),
            # Noisy fails a rule with this many alerts today and this multiple of
            # its daily mean over the 29 days before.
            IntegrationField("noisy_min_alerts", value_type="int", default=100),
            IntegrationField("noisy_multiple", value_type="int", default=10),
            # Silent fails a rule with no alert in this many days that had alerts
            # on this many distinct days of the rest of the 30.
            IntegrationField("silent_days", value_type="int", default=7),
            IntegrationField("silent_min_active_days", value_type="int", default=5),
        ),
    )
)
