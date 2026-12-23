"""Wazuh integration descriptor — source of truth for its registry entries.

The manager's server API, plus an optional indexer credential (#5915) used for
one read only: the vulnerability state index (``wazuh-states-vulnerabilities-*``)
the Known-exploited vulnerabilities report module reads, since Wazuh 4.8 moved
vulnerability state off the manager API. Read on 4.8+ and 5.x; the manager's
version, parsed once by ``client.major_version``, picks the index's agent
fields. ``verify_ssl`` and ``ca_cert_path`` apply to both. Alerts still come
off the indexer through the Elastic or OpenSearch integration, not this one.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

WAZUH_REQUIRED = ("api_url", "username", "password")
WAZUH_INDEXER = ("indexer_url", "indexer_username", "indexer_password")

WAZUH = register_descriptor(
    IntegrationDescriptor(
        id="wazuh",
        category="SIEM / Data Lake",
        mcp_servers={
            # Wazuh manager server API (port 55000), read-only: rules, agents' log
            # collection, logtest. Configure in Settings (API URL, username/password,
            # optional CA path). The tool reads via resolve(); there is no required env
            # placeholder, so the server stays dormant until the API URL, username and
            # password resolve. Alerts come from the Wazuh indexer through the Elastic
            # or OpenSearch integration.
            "wazuh": {
                "command": "python3",
                "args": ["core/integrations/wazuh/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "api_url",
                kind="url",
                label="Manager API URL",
                required=True,
                placeholder="https://wazuh-manager.example.com:55000",
                help=(
                    "The Wazuh manager's server API, port 55000 by default. "
                    "Not the indexer or the dashboard."
                ),
            ),
            IntegrationField(
                "username",
                label="Username",
                required=True,
                placeholder="vigil-reader",
                help=(
                    "A dedicated Wazuh server API user for Vigil, with a custom role "
                    "holding only agent:read on agent:id:*, rules:read on "
                    "rule:file:*, and logtest:run on *:*:*. Do not use wazuh or "
                    "wazuh-wui. Wazuh's built-in readonly role has no logtest "
                    "permission. Steps: docs/wazuh-api-user.md."
                ),
            ),
            IntegrationField("password", secret=True, label="Password", required=True),
            # Unset verifies: skipping it sends the API password to whoever answers.
            IntegrationField(
                "verify_ssl",
                value_type="bool",
                default=True,
                label="Verify SSL Certificate",
            ),
            IntegrationField(
                "ca_cert_path",
                label="CA Certificate Path",
                placeholder="/etc/vigil/certs/wazuh-root-ca.pem",
                help=(
                    "PEM trusted for this integration only, in place of the default "
                    "store: the private CA that signed the server certificate. "
                    "Applies to the manager and the indexer. A path on the Vigil "
                    "backend host; mount it into the container. Leave blank for the "
                    "default store. Ignored when SSL verification is off."
                ),
            ),
            IntegrationField(
                "indexer_url",
                kind="url",
                label="Indexer URL",
                placeholder="https://wazuh-indexer.example.com:9200",
                help=(
                    "Optional. The Wazuh indexer, port 9200 by default, read only for "
                    "the Day 1 Report's Known-exploited vulnerabilities module on "
                    "Wazuh 4.8 or a later 4.x, or Wazuh 5.x. Leave blank and that "
                    "module reads not checked."
                ),
            ),
            IntegrationField(
                "indexer_username",
                label="Indexer username",
                placeholder="vigil-vulnerabilities",
                help=(
                    "An indexer user whose role allows read on "
                    "wazuh-states-vulnerabilities-* and nothing else. Not admin."
                ),
            ),
            IntegrationField("indexer_password", secret=True, label="Indexer password"),
        ),
        name="Wazuh",
        description=(
            "Read-only access to the Wazuh manager API: loaded rules, each "
            "agent's log collection, and testing a rule against a sample event."
            " With the optional indexer credential, the vulnerability state the"
            " Day 1 Report matches against Vigil's KEV copy. Alerts are "
            "ingested by pointing the Elastic Security or OpenSearch "
            "integration at the Wazuh indexer (wazuh-alerts-4.x-* on 4.x, "
            "wazuh-findings-v5-* on 5.x)."
        ),
        summary=(
            "Read the Wazuh manager's rules and agents' log collection, and test a "
            "rule against a sample event. Read-only. Requires the manager API URL "
            "and username/password. Optional for the Day 1 Report: read access to "
            "all Wazuh agents, and, for its Known-exploited vulnerabilities module "
            "on Wazuh 4.8 or a later 4.x, or 5.x, an indexer user that can read "
            "wazuh-states-vulnerabilities-*. Alerts reach Vigil through the "
            "Elastic or OpenSearch integration."
        ),
        functionality_type="Log Analysis & SIEM",
        docs_url="https://documentation.wazuh.com/current/user-manual/api/reference.html",
    )
)
