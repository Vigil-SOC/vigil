"""VulnMCP: what a CVE is, from the operator's own Vulnerability-Lookup (#7371).

A card that only owns a remote server, as Splunk's official one does: Vigil
ships neither VulnMCP nor Vulnerability-Lookup and connects to the address the
operator saves. Its ``get_vulnerability`` is bound to ``vulnerability_record``
in ``core/integrations/bindings.yaml``; ``create_sighting`` is classed
irreversible and bound to nothing (migration 0220), so chat is refused it.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

VULNMCP = register_descriptor(
    IntegrationDescriptor(
        id="vulnmcp",
        category="Threat Intelligence",
        mcp_servers={
            # Remote over streamable HTTP; the URL and token are read from the
            # card at each connect. ":-" makes the token optional: a bare
            # ${VULNMCP_TOKEN} would hold the connect until one is saved.
            "vulnmcp": {
                "url": "${VULNMCP_URL}",
                "headers": {"Authorization": "Bearer ${VULNMCP_TOKEN:-}"},
                # VulnMCP's own HTTP transport has no TLS; the field's help says
                # what travels in clear.
                "plain_http": True,
            },
        },
        fields=(
            IntegrationField(
                "url",
                kind="url",
                label="VulnMCP Server URL",
                required=True,
                help=(
                    "Your VulnMCP server's streamable-HTTP endpoint, http:// or "
                    "https://, ending /mcp. A server inside the site is often "
                    "plain http: anything sent to it, a token included, then "
                    "travels in clear."
                ),
            ),
            IntegrationField(
                "token",
                secret=True,
                label="Bearer Token",
                help=(
                    "Optional: only if a proxy in front of VulnMCP asks for one. "
                    "Sent as Authorization: Bearer <token>, in clear over http. "
                    "Stored encrypted server-side; never sent to the browser."
                ),
            ),
        ),
        name="VulnMCP (Vulnerability-Lookup)",
        summary=(
            "What a CVE is, read from your own Vulnerability-Lookup through "
            "your VulnMCP server."
        ),
        description=(
            "Vigil reads what a CVE is (title, description, affected products, "
            "severity, weaknesses, references, dates) through a VulnMCP server "
            "you run, from the Vulnerability-Lookup instance it points at. Vigil "
            "includes neither: you run both and give the server's address here. "
            "VulnMCP reads its lookup address from VULNMCP_LOOKUP_URL and its "
            "product-name guesser from VULNMCP_CPE_GUESSER_URL, and both default "
            "to public services; its classifier tools download models from "
            "Hugging Face the first time they run. A site with no route out must "
            "set both addresses and pre-load the models or leave those tools "
            "unused. Vigil cannot see or check any of those settings. A sighting "
            "written through a server pointed at a public instance is published "
            "there, so Vigil classes create_sighting as cannot be undone: chat "
            "is refused it and no run holds it. A token sent over "
            "http travels in clear."
        ),
        functionality_type="Data Enrichment",
        docs_url="https://github.com/vulnerability-lookup/VulnMCP",
    )
)
