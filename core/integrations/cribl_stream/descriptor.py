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
        category="Data Pipeline",
        mcp_server_names=("cribl-stream",),
        fields=(
            IntegrationField("server_url"),
            IntegrationField("auth_type"),
            IntegrationField("username"),
            IntegrationField("password", secret=True),
            IntegrationField("client_id"),
            IntegrationField("client_secret", secret=True),
        ),
    )
)


def cribl_missing(fields: Mapping[str, Any]) -> List[str]:
    """Fields the launch's auth mode needs that resolved to nothing."""
    # Exact, as upstream compares it: anything but "local" launches as cloud or fails.
    local = fields.get("auth_type") == "local"
    pair = ("username", "password") if local else ("client_id", "client_secret")
    return [f for f in ("server_url", *pair) if not fields.get(f)]
