"""Independent hosted agent and case-ticketing connections."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

LINEAR = register_descriptor(
    IntegrationDescriptor(
        id="linear",
        name="Linear",
        category="Incident Management",
        description="Connect agent tools with OAuth. Optionally create and link issues from cases with a separate API key.",
        docs_url="https://linear.app/docs/mcp",
        mcp_servers={"linear": {"url": "https://mcp.linear.app/mcp", "oauth": True}},
        fields=(
            IntegrationField(
                "api_key",
                secret=True,
                label="Case ticketing API key",
                help="Use a dedicated team-restricted key with Read and Create and update issues.",
            ),
            IntegrationField("workspace_id", label="Workspace ID"),
            IntegrationField("team_id", label="Team ID"),
            IntegrationField("project_id", label="Project ID (optional)"),
            IntegrationField(
                "ticketing",
                label="Enable case ticketing",
                value_type="bool",
                default=False,
            ),
        ),
    )
)
