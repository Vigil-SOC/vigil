"""OpenSearch integration descriptor — source of truth for its registry entries.

``auth_mode`` ``basic`` (or unset, every card saved before the choice) is HTTP
Basic with ``username``/``password``, or no auth. ``iam_role`` and
``roles_anywhere`` sign each request with SigV4 for an Amazon OpenSearch Service
domain in ``region``, from ``core/integrations/_base/aws.session_for``.
"""

from typing import Any, Mapping, Optional, Tuple

from core.integrations._base import aws
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

OPENSEARCH_REQUIRED = ("opensearch_url",)

# basic is this card's own mode: the shared aws.auth_mode() reads unset as iam_role.
BASIC = "basic"
OPENSEARCH_MODES = (BASIC, *aws.ROLE_MODES)

OPENSEARCH = register_descriptor(
    IntegrationDescriptor(
        id="opensearch",
        category="SIEM",
        mcp_servers={
            # OpenSearch SIEM via the OpenSearch REST API. Configure in Settings
            # (OpenSearch URL, username/password, optional OpenSearch Dashboards URL).
            # The tool reads via resolve(); there is no required env placeholder, so the
            # server stays dormant until the OpenSearch URL resolves.
            "opensearch": {
                "command": "python3",
                "args": ["core/integrations/opensearch/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField("opensearch_url"),
            IntegrationField("auth_mode"),
            IntegrationField("username"),
            IntegrationField("password", secret=True),
            IntegrationField("region"),
            IntegrationField("role_arn"),
            IntegrationField("external_id"),
            *aws.roles_anywhere_fields(),
            IntegrationField("dashboards_url"),
            IntegrationField("index_pattern"),
            IntegrationField("verify_ssl", value_type="bool"),
            IntegrationField("ca_cert_path"),
        ),
    )
)


def auth_mode(config: Mapping[str, Any]) -> str:
    """The saved mode; unset is ``basic``, so a card saved before it is unchanged."""
    return str(config.get("auth_mode") or BASIC)


def signs(config: Mapping[str, Any]) -> bool:
    """Whether the card signs with AWS (``iam_role`` or ``roles_anywhere``)."""
    return auth_mode(config) in aws.ROLE_MODES


def unread_secrets(config: Mapping[str, Any]) -> Tuple[str, ...]:
    """The secret fields the card's mode never reads (the console hides them)."""
    pems = ("certificate", "private_key", "certificate_chain")
    return {BASIC: pems, aws.ROLES_ANYWHERE: ("password",)}.get(
        auth_mode(config), ("password", *pems)
    )


def field_refusal(field: str, value: Any) -> Optional[str]:
    """Why ``value`` cannot be saved in ``field``; None when it can."""
    return aws.field_refusal(field, value, OPENSEARCH_MODES)
