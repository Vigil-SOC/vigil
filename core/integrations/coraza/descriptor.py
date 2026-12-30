"""Coraza integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

CORAZA = register_descriptor(
    IntegrationDescriptor(
        id="coraza",
        category="Network Security",
        mcp_servers={
            # In-repo: appends and removes one Vigil-marked
            # SecRuleUpdateActionById in one host's own waf handler, and one
            # address in the vigil_mark matcher's ranges, through
            # Caddy's admin API (Caddy v2.11.9, coraza-caddy v2.7.1, Coraza
            # v3.9.0). See docs/coraza.md.
            "coraza": {
                "command": "python3",
                "args": ["core/integrations/coraza/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "admin_url",
                label="Caddy Admin URL",
                required=True,
                placeholder="http://edge.internal:2019",
                help=(
                    "Caddy's admin API, which has no token: keep it on a network "
                    "only Vigil reaches, or behind Caddy's remote admin with a "
                    "client certificate. Admit it through MCP_RUNNER_EGRESS_ALLOW "
                    "(Compose) or mcpRunner.networkPolicy.extraEgress (Helm)."
                ),
            ),
            # Unset verifies: the tool reads None as True.
            IntegrationField(
                "verify_ssl",
                value_type="bool",
                default=True,
                label="Verify SSL Certificate",
            ),
            IntegrationField(
                "ca_cert_path",
                label="CA Certificate Path",
                placeholder="/etc/vigil/certs/caddy-admin-ca.pem",
                help=(
                    "PEM trusted for this integration only: the CA of Caddy's "
                    "admin certificate. A path on the Vigil backend host; mount it "
                    "into the container. Leave blank for the default store. "
                    "Ignored when SSL verification is off."
                ),
            ),
            IntegrationField(
                "client_cert_path",
                label="Client Certificate Path",
                placeholder="/etc/vigil/certs/vigil-admin.pem",
                help=(
                    "PEM certificate Vigil presents to Caddy's remote admin "
                    "(admin.remote with access_control). A path on the Vigil "
                    "backend host. Leave blank on a plain admin listener."
                ),
            ),
            IntegrationField(
                "client_key_path",
                label="Client Key Path",
                placeholder="/etc/vigil/certs/vigil-admin.key",
                help="The client certificate's private key, unless it is in the same PEM.",
            ),
        ),
        name="Coraza",
        description=(
            "Switches one SecLang rule to block for one host on a Caddy edge "
            "running coraza-caddy (Caddy v2.11.9, coraza-caddy v2.7.1): appends "
            "one marked SecRuleUpdateActionById to that host's own waf handler "
            "through Caddy's admin API, and removes it on Unblock, so the rule "
            "observes again. Vigil ships no WAF and no rules, and changes no "
            "directive it did not mark. It also carries mark_ip: one address "
            "added to, and removed from, the ranges of the matcher the site "
            "tags vigil_mark, whose route decides what happens."
        ),
        summary=(
            "Block requests matching one observed SecLang rule on one host of "
            "your Caddy + Coraza edge, and Unblock again."
        ),
        functionality_type="Detection & Response",
        docs_url="https://github.com/Vigil-SOC/vigil/blob/main/docs/coraza.md",
    )
)
