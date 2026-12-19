"""HTTP push descriptor: a tool that posts its own JSON webhook to the daemon.

No MCP server and no outbound call: the daemon's webhook server takes
``POST /ingest/<id>`` (``services/daemon/push.py``). Each instance
(``http-push-<label>``) is another source, with its own secret, field map, cap
and Integration Health record. The ``*_path`` fields are the map
(``core.integrations.http_push.fields``).
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)
from core.integrations.http_push.fields import PATH_FIELDS

HTTP_PUSH = register_descriptor(
    IntegrationDescriptor(
        id="http-push",
        category="SIEM",  # findings, as the HTTP feed's
        fields=(
            IntegrationField("token", secret=True),
            *(IntegrationField(f) for f in PATH_FIELDS),
            IntegrationField("max_per_hour", value_type="int", default=60),
            IntegrationField("min_severity"),
            IntegrationField("severity_bands"),
            # On: over the cap answers 429 and an unmapped item 400, for a sender
            # that retries and dead-letters (EventBridge). Off: 202 and 200.
            IntegrationField("sender_retries", value_type="bool", default=False),
        ),
        instances=True,
    )
)


def is_push_source(integration_id: str) -> bool:
    """``http-push`` or one of its instances, by form alone (no database read)."""
    from core.integrations.integration_bridge_service import base_of

    return integration_id == HTTP_PUSH.id or base_of(integration_id) == HTTP_PUSH.id
