"""Joe Sandbox integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

JOE_SANDBOX = register_descriptor(
    IntegrationDescriptor(
        id="joe-sandbox",
        category="Sandbox Analysis",
        mcp_servers={
            # Clone first: git clone https://github.com/joesecurity/joesandboxMCP.git
            # ~/mcp-servers/joesandboxMCP && cd ~/mcp-servers/joesandboxMCP && uv venv
            # && uv pip install -e .
            "joe-sandbox": {
                "command": "uv",
                "args": [
                    "--directory",
                    "${HOME}/mcp-servers/joesandboxMCP",
                    "run",
                    "main.py",
                ],
                "env": {
                    "JBXAPIKEY": "${JOE_SANDBOX_API_KEY}",
                    "ACCEPTTAC": "TRUE",
                },
            },
        },
        fields=(
            IntegrationField("api_key", secret=True),
            IntegrationField("api_url"),
        ),
    )
)
