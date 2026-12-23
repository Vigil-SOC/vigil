"""Cribl Stream integration descriptor — source of truth for its registry entries.

The pinned ``@pebbletek/cribl-mcp`` reads ``CRIBL_*`` (see ``_ENV_VAR_OVERRIDES``)
and takes ``CRIBL_AUTH_TYPE`` of ``local`` (username/password) or ``cloud``
(client id/secret). ``auth_type`` has no default here: unset leaves the
launch's own ``${CRIBL_AUTH_TYPE:-cloud}``, so an env-only deployment is unchanged.
"""

from typing import Any, List, Mapping

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

CRIBL_STREAM = register_descriptor(
    IntegrationDescriptor(
        id="cribl-stream",
        # Graded as telemetry (source_tier): a pipeline carries the estate's own logs.
        category="SIEM / Data Lake",
        mcp_servers={
            # Cribl Stream MCP (community, MIT). See:
            # https://docs.cribl.io/copilot/cribl-mcp-server/
            "cribl-stream": {
                "command": "npx",
                "args": ["-y", "@pebbletek/cribl-mcp@0.1.12"],
                "env": {
                    "CRIBL_BASE_URL": "${CRIBL_BASE_URL}",
                    "CRIBL_AUTH_TYPE": "${CRIBL_AUTH_TYPE:-cloud}",
                    "CRIBL_CLIENT_ID": "${CRIBL_CLIENT_ID:-}",
                    "CRIBL_CLIENT_SECRET": "${CRIBL_CLIENT_SECRET:-}",
                    "CRIBL_USERNAME": "${CRIBL_USERNAME:-}",
                    "CRIBL_PASSWORD": "${CRIBL_PASSWORD:-}",
                },
            },
        },
        fields=(
            IntegrationField(
                "server_url",
                kind="url",
                label="Cribl Stream Server URL",
                required=True,
                placeholder="https://cribl.example.com:9000",
                help="Cribl Stream API endpoint (usually port 9000)",
            ),
            IntegrationField(
                "auth_type",
                kind="select",
                label="Authentication",
                required=True,
                options=(
                    ("local", "Self-hosted (username and password)"),
                    ("cloud", "Cribl.Cloud (API client ID and secret)"),
                ),
            ),
            IntegrationField(
                "username",
                label="Username",
                placeholder="admin",
                help="Self-hosted only.",
            ),
            IntegrationField(
                "password", secret=True, label="Password", help="Self-hosted only."
            ),
            IntegrationField(
                "client_id",
                label="Client ID",
                help=(
                    "Cribl.Cloud only: an API credential from Organization > "
                    "API Credentials."
                ),
            ),
            IntegrationField(
                "client_secret",
                secret=True,
                label="Client Secret",
                help="Cribl.Cloud only.",
            ),
        ),
        name="Cribl Stream",
        description=(
            "Observability pipeline for collecting, processing, enriching, and "
            "routing security data. Normalize logs, reduce volume, and optimize"
            " data flow before AI analysis."
        ),
        summary=(
            "Manage Cribl Stream data pipelines — inspect routes, check data flow, "
            "and troubleshoot ingestion."
        ),
        functionality_type="Data Pipeline & Enrichment",
        docs_url="https://docs.cribl.io/stream/",
    )
)


def cribl_missing(fields: Mapping[str, Any]) -> List[str]:
    """Fields the launch's auth mode needs that resolved to nothing."""
    # Exact, as upstream compares it: anything but "local" launches as cloud or fails.
    local = fields.get("auth_type") == "local"
    pair = ("username", "password") if local else ("client_id", "client_secret")
    return [f for f in ("server_url", *pair) if not fields.get(f)]
