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
        fields=(
            IntegrationField("url"),
            IntegrationField("interval_seconds", value_type="int", default=900),
        ),
        instances=True,
    )
)
