"""GitHub descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

GITHUB = register_descriptor(
    IntegrationDescriptor(
        id="github",
        category="Reference Servers",
        mcp_servers={
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
                "env": {
                    "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}",
                },
            },
        },
        fields=(
            IntegrationField(
                "token",
                secret=True,
                label="Personal Access Token",
                required=True,
                placeholder="ghp_...",
                help=(
                    "Generate at GitHub → Settings → Developer settings → Personal "
                    "access tokens → Tokens (classic). Recommended scopes: repo, "
                    "workflow, read:org, read:user, user:email."
                ),
            ),
        ),
        name="GitHub",
        description=(
            "Access GitHub repositories, issues, pull requests, and code search via "
            "the official MCP server."
        ),
        summary=(
            "Access GitHub repos, issues, PRs, and code search. Useful for looking up "
            "detection rule history, IaC configs, or creating remediation issues."
        ),
        functionality_type="Source Control & Collaboration",
        docs_url="https://docs.github.com/en/rest",
        logo="github.svg",
    )
)
