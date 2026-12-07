"""InternetData descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

INTERNETDATA = register_descriptor(
    IntegrationDescriptor(
        id="internetdata",
        category="Threat Intelligence",
        mcp_server_names=("internetdata",),
        fields=(IntegrationField("api_key", secret=True),),
    )
)
