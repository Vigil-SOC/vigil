"""Metrics endpoint integration descriptor — source of truth for its registry entries.

Vigil reads Prometheus text from any URL it is pointed at and keeps the listed
metrics on the instance's Integration Health record. There is no MCP server: the
collector in ``services/api/metrics_facts.py`` pulls. Each instance is one URL.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

METRICS_ENDPOINT = register_descriptor(
    IntegrationDescriptor(
        id="metrics-endpoint",
        category="Observability",
        # server_checked: the save's rules (client.refusal) run before saving.
        fields=(
            IntegrationField(
                "url",
                kind="url",
                label="Metrics URL",
                required=True,
                placeholder="https://host:9100/metrics",
                help=(
                    "Where the endpoint serves Prometheus text. http is allowed, but a "
                    "token is never sent over it: a saved token with an http URL is "
                    "refused. Addresses on the cloud-metadata range are refused."
                ),
                server_checked=True,
            ),
            IntegrationField(
                "token",
                secret=True,
                label="Bearer Token",
                help="Sent as a bearer token on https only. Leave blank if the endpoint needs none.",
                server_checked=True,
            ),
            IntegrationField(
                "interval_seconds",
                value_type="int",
                default=60,
                label="Read Interval (seconds)",
                help="How often Vigil reads the endpoint. Default 60; minimum 15.",
                server_checked=True,
            ),
            # Comma-separated exact metric names; only these are kept.
            IntegrationField(
                "metric_names",
                label="Metric Names",
                required=True,
                placeholder="node_load1,node_memory_MemAvailable_bytes",
                help=(
                    "Comma-separated exact metric names, at most 50. Only these are "
                    "kept, up to 200 series; a name that is not listed is never stored."
                ),
                server_checked=True,
            ),
        ),
        instances=True,
        name="Metrics endpoint",
        description=(
            "Reads Prometheus text from any URL and shows the metrics you list beside "
            "its health. Add another instance for each system."
        ),
        functionality_type="Metrics",
        docs_url="https://github.com/Vigil-SOC/vigil/blob/main/docs/metrics-endpoint.md",
    )
)
