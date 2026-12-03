"""Metrics endpoint descriptor (#5653): any HTTP endpoint serving Prometheus text.

No MCP server: Vigil reads each instance itself (``services/api/
metrics_endpoint_facts.py``) and keeps the listed samples as facts on that
instance's Integration Health record.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

DEFAULT_INTERVAL = 60
MIN_INTERVAL = 15

METRICS_ENDPOINT = register_descriptor(
    IntegrationDescriptor(
        id="metrics-endpoint",
        category="Observability",
        fields=(
            IntegrationField("url"),
            IntegrationField("token", secret=True),
            IntegrationField(
                "interval_seconds", value_type="int", default=DEFAULT_INTERVAL
            ),
            IntegrationField("metric_names"),
        ),
        serverless_instances=True,
    )
)
