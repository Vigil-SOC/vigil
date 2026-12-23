"""Hybrid Analysis descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

HYBRID_ANALYSIS = register_descriptor(
    IntegrationDescriptor(
        id="hybrid-analysis",
        category="Sandbox / Analysis",
        mcp_servers={
            "hybrid-analysis": {
                "command": "python3",
                "args": ["core/integrations/hybrid_analysis/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                required=True,
                help=(
                    "Get your API key from "
                    "https://www.hybrid-analysis.com/my-account?tab=api-key"
                ),
            ),
        ),
        name="Hybrid Analysis",
        description="Analyze suspicious files using Hybrid Analysis sandbox.",
        functionality_type="Malware Analysis",
        docs_url="https://www.hybrid-analysis.com/docs/api/v2",
    )
)
