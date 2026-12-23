"""HTTP feed descriptor: one HTTPS endpoint speaking the feed contract.

No MCP server: the daemon's federation runner polls it. Each instance
(``http-feed-<label>``) is another feed, with its own settings, cursor and
Integration Health record.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)

HTTP_FEED = register_descriptor(
    IntegrationDescriptor(
        id="http-feed",
        category="SIEM / Data Lake",  # findings from telemetry, like a SIEM's alerts
        fields=(
            IntegrationField(
                "url",
                kind="url",
                label="Feed URL",
                required=True,
                placeholder="https://detector.internal:8443/vigil/findings",
                help="HTTPS only; redirects are not followed. A private address is allowed.",
            ),
            IntegrationField(
                "token",
                secret=True,
                label="Bearer Token",
                required=True,
                help="Sent as Authorization: Bearer <token> on every request.",
            ),
            IntegrationField(
                "page_size",
                value_type="int",
                default=100,
                label="Page Size",
                help=(
                    "Findings asked for per request (limit), at most 500. Interval, "
                    "severity floor and cap are set on the Federation page."
                ),
            ),
        ),
        instances=True,
        name="HTTP Feed",
        description=(
            "Any detection service that speaks Vigil’s published feed contract "
            "(docs/http-feed.md). Vigil polls the HTTPS endpoint for findings with "
            "a stored cursor. Add another instance for each further feed."
        ),
        functionality_type="Detection Feed",
        docs_url="https://github.com/Vigil-SOC/vigil/blob/main/docs/http-feed.md",
        data_source="http-feed",
        badge=SourceBadge("HTTP Feed"),
    )
)
