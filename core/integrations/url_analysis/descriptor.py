"""Url Analysis integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

URL_ANALYSIS = register_descriptor(
    IntegrationDescriptor(
        id="url-analysis",
        category="Threat Intelligence",
        mcp_servers={
            "url-analysis": {
                "command": "python3",
                "args": ["core/integrations/url_analysis/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(IntegrationField("service"),),
    )
)
