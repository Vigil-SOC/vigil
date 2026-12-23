"""RSS integration descriptor — source of truth for its registry entries.

Each instance is one public HTTPS RSS 2.0 or Atom feed. There is no MCP server:
the collector in ``services/api/rss_facts.py`` pulls entries into ``rss_entries``
and agents read them with the ``list_rss_entries`` backend tool.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

RSS = register_descriptor(
    IntegrationDescriptor(
        id="rss",
        category="Threat Intelligence",
        # server_checked: the save's rules (client.refusal) run before saving.
        fields=(
            IntegrationField(
                "url",
                kind="url",
                label="Feed URL",
                required=True,
                placeholder="https://www.cisa.gov/cybersecurity-advisories/all.xml",
                help=(
                    "A public https RSS 2.0 or Atom feed that needs no sign-in. Private "
                    "and loopback addresses are refused, and a redirect is not "
                    "followed: save the URL the feed lives at."
                ),
                server_checked=True,
            ),
            IntegrationField(
                "interval_seconds",
                value_type="int",
                default=900,
                label="Poll Interval (seconds)",
                help="How often Vigil reads the feed. Default 900 (15 min); minimum 300.",
                server_checked=True,
            ),
        ),
        instances=True,
        name="RSS",
        description=(
            "Reads a public RSS or Atom feed (vendor advisories, CERT bulletins, "
            "research) so agents can cite recent entries. Add another instance for "
            "each feed."
        ),
        functionality_type="Threat Intelligence",
        docs_url="https://github.com/Vigil-SOC/vigil/blob/main/docs/rss.md",
    )
)
