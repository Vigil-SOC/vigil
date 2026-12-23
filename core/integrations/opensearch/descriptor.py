"""OpenSearch integration descriptor — source of truth for its registry entries.

``auth_mode`` ``basic`` (or unset, every card saved before the choice) is HTTP
Basic with ``username``/``password``, or no auth. ``iam_role`` and
``roles_anywhere`` sign each request with SigV4 for an Amazon OpenSearch Service
domain in ``region``, from ``core/integrations/_base/aws.session_for``.
"""

import re
from typing import Any, Mapping, Optional, Tuple

from core.integrations._base import aws
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)
from core.integrations._base.tls import CA_CERT_HELP

OPENSEARCH_REQUIRED = ("opensearch_url",)

# basic is this card's own mode: the shared aws.auth_mode() reads unset as iam_role.
BASIC = "basic"
OPENSEARCH_MODES = (BASIC, *aws.ROLE_MODES)

_BASIC_ONLY = ("auth_mode", (BASIC,))

OPENSEARCH = register_descriptor(
    IntegrationDescriptor(
        id="opensearch",
        category="SIEM / Data Lake",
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
        # Field order is the form's.
        fields=(
            IntegrationField(
                "opensearch_url",
                kind="url",
                label="OpenSearch URL",
                required=True,
                placeholder="https://opensearch.example.com:9200",
                help=(
                    "The OpenSearch REST endpoint. Security Analytics findings are "
                    "read from the findings indices on this cluster."
                ),
            ),
            *aws.auth_fields(
                # every card saved before this choice is Basic (or no auth)
                default=BASIC,
                options=(
                    (BASIC, "Basic / no auth (self-hosted)"),
                    (aws.IAM_ROLE, "IAM Role"),
                ),
                help=(
                    "Basic / no auth: a user of the security plugin, or none. IAM "
                    "Role and IAM Roles Anywhere sign each request with SigV4 for an "
                    "Amazon OpenSearch Service domain: the default AWS credentials of "
                    "the hosts Vigil runs on, optionally assuming a role, or a "
                    "certificate and key saved here. See docs/aws-credentials.md."
                ),
                role_placeholder="arn:aws:iam::123456789012:role/vigil-opensearch-read",
                role_help=(
                    "IAM Role: optional, a role to assume from the host's credentials. "
                    "The domain's access policy and its fine-grained access control "
                    "role mapping must allow it."
                ),
            ),
            IntegrationField(
                "region",
                label="Region",
                required=True,
                placeholder="us-east-1",
                help="The domain's AWS Region, which requests are signed for.",
                show_when=("auth_mode", aws.ROLE_MODES),
                server_checked=True,
            ),
            IntegrationField(
                "username",
                label="Username",
                help=(
                    "Basic auth user holding a read role on the findings indices, or "
                    "on a Wazuh indexer's wazuh-alerts-* or wazuh-findings-v5-*"
                ),
                show_when=_BASIC_ONLY,
            ),
            IntegrationField(
                "password",
                secret=True,
                label="Password",
                help="Required if using username auth",
                show_when=_BASIC_ONLY,
            ),
            IntegrationField(
                "dashboards_url",
                kind="url",
                label="OpenSearch Dashboards URL",
                placeholder="https://dashboards.example.com:5601",
                help=(
                    "Optional. Used only to include the Dashboards version in the "
                    "connection test, with Basic / no auth only: a domain's AWS "
                    "credentials are never sent to Dashboards."
                ),
            ),
            IntegrationField(
                "index_pattern",
                # client.service_for's fallback
                default=".opensearch-sap-*-findings-*",
                label="Findings Index Pattern",
                help=(
                    "For hidden Security Analytics findings indices, use "
                    ".opensearch-sap-<log-type>-findings-<suffix>. Use * for all log "
                    "types or all suffixes. For a Wazuh indexer use "
                    "wazuh-alerts-4.x-* (4.x), wazuh-findings-v5-* (5.x), or both "
                    "comma-separated; Wazuh alerts at rule level 7 or above, or Wazuh "
                    "5 findings rated medium or above, are ingested."
                ),
            ),
            IntegrationField(
                "verify_ssl",
                value_type="bool",
                # unset verifies (client.service_for)
                default=True,
                label="Verify SSL Certificate",
                # always verified when signing with AWS credentials
                show_when=_BASIC_ONLY,
            ),
            IntegrationField(
                "ca_cert_path",
                label="CA Certificate Path",
                placeholder="/etc/vigil/certs/root-ca.pem",
                help=CA_CERT_HELP,
            ),
        ),
        name="OpenSearch",
        description=(
            "Query OpenSearch for logs and IOC hits, and ingest Security Analytics "
            "findings. Requires an OpenSearch URL and username/password."
        ),
        functionality_type="Log Analysis & SIEM",
        docs_url="https://opensearch.org/docs/latest/security-analytics/",
        logo="opensearch.svg",
        data_source="opensearch",
        badge=SourceBadge("OpenSearch", "#005eb8", "search"),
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


# An AWS Region code, as the form checked it before the draft check.
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d", re.ASCII)


def field_refusal(field: str, value: Any) -> Optional[str]:
    """Why ``value`` cannot be saved in ``field``; None when it can."""
    if field == "region" and value not in (None, ""):
        if not isinstance(value, str) or not _REGION.fullmatch(value.strip()):
            return "must be an AWS Region code, such as us-east-1"
        return None
    return aws.field_refusal(field, value, OPENSEARCH_MODES)
