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
        category="SIEM",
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
            IntegrationField("api_url"),
            IntegrationField("username"),
            IntegrationField("password", secret=True),
            # Unset verifies: skipping it sends the API password to whoever answers.
            IntegrationField("verify_ssl", value_type="bool", default=True),
            IntegrationField("ca_cert_path"),
            IntegrationField("indexer_url"),
            IntegrationField("indexer_username"),
            IntegrationField("indexer_password", secret=True),
        ),
    )
)
