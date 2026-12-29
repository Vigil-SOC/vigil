"""Palo Alto integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

PALO_ALTO = register_descriptor(
    IntegrationDescriptor(
        id="palo-alto",
        category="Cloud Security",
        mcp_servers={
            # Kept as custom tool. Prisma AIRS MCP (official, Jan 2026) focuses on
            # securing AI agents, not PAN-OS firewall management. Evaluate if it covers
            # block_ip/get_threats use cases.
            "palo-alto": {
                "command": "python3",
                "args": ["core/integrations/palo_alto/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "hostname",
                label="Firewall Hostname",
                required=True,
                placeholder="firewall.example.com",
            ),
            IntegrationField("api_key", secret=True, label="API Key", required=True),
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
                placeholder="/etc/vigil/certs/root-ca.pem",
                help=(
                    "PEM trusted for this integration only, in place of the default "
                    "store: the private CA that signed the server certificate. A path "
                    "on the Vigil backend host; mount it into the container. Leave "
                    "blank for the default store. Ignored when SSL verification is off."
                ),
            ),
        ),
        name="Palo Alto Networks",
        description=(
            "One PAN-OS firewall, vsys1: reads threat logs, blocks single "
            "IPv4/IPv6 addresses under the User-ID tag 'vigil-block' and marks "
            "them for the site's own quiet handling under 'vigil-mark' (no "
            "commit, no expiry). One-time setup on the firewall: a dynamic "
            "address group filtered on the tag, used by an enabled deny or drop "
            "security rule (block) or by any enabled security, PBF, NAT, DoS or "
            "QoS rule (mark), and an API key with User-ID and configuration "
            "read rights. Test fails until a block or a mark is set up."
        ),
        summary=(
            "Read threat logs from one Palo Alto firewall (vsys1), block single "
            "IPs via the 'vigil-block' tag and mark them via 'vigil-mark'."
        ),
        functionality_type="Network Protection",
        docs_url="https://docs.paloaltonetworks.com/pan-os/10-0/pan-os-panorama-api",
        logo="paloalto.svg",
    )
)
