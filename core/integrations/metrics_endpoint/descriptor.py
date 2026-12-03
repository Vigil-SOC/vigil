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
        fields=(
            IntegrationField("url"),
            IntegrationField("token", secret=True),
            IntegrationField("interval_seconds", value_type="int", default=60),
            # Comma-separated exact metric names; only these are kept.
            IntegrationField("metric_names"),
        ),
        instances=True,
    )
)
