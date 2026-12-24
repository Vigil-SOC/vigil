"""GitHub descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

# Unset is a token: every card saved before the App choice keeps working.
APP, PAT = "app", "pat"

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
                "auth_mode",
                default=PAT,
                form_default=APP,
                default_if_saved=(("token",), PAT),
                label="Authentication",
                kind="select",
                options=(
                    (APP, "GitHub App (recommended)"),
                    (PAT, "Personal Access Token (PAT)"),
                ),
                help=(
                    "Prefer a GitHub App: it uses short-lived tokens and can be "
                    "limited to selected repositories without relying on a personal "
                    "account. One choice for every use of GitHub in Vigil; "
                    "github.com only, so GitHub Enterprise Server needs a token. "
                    "See docs/github-app.md."
                ),
            ),
            IntegrationField(
                "app_id",
                label="App ID",
                required=True,
                placeholder="123456",
                help="The numeric App ID on the GitHub App settings page, not the Client ID.",
                show_when=("auth_mode", (APP,)),
            ),
            IntegrationField(
                "installation_id",
                label="Installation ID",
                required=True,
                placeholder="12345678",
                help=(
                    "The number at the end of the installation settings URL after "
                    "you install the App on the repositories Vigil will use. It "
                    "needs contents: write, pull requests: write, metadata: read "
                    "and issues: read."
                ),
                show_when=("auth_mode", (APP,)),
            ),
            IntegrationField(
                "app_private_key",
                secret=True,
                label="App Private Key (PEM)",
                required=True,
                multiline=True,
                placeholder="-----BEGIN RSA PRIVATE KEY-----\n...",
                help=(
                    "Paste the entire private key generated in GitHub App settings, "
                    "including its BEGIN and END lines."
                ),
                show_when=("auth_mode", (APP,)),
            ),
            IntegrationField(
                "token",
                secret=True,
                label="Personal Access Token",
                required=True,
                placeholder="ghp_...",
                help=(
                    "If you cannot use a GitHub App, prefer a fine-grained token "
                    "limited to the repositories and permissions you need, with an "
                    "expiration. A classic token (GitHub → Settings → Developer "
                    "settings) needs repo, workflow, read:org, read:user, user:email."
                ),
                show_when=("auth_mode", (PAT,)),
            ),
        ),
        name="GitHub",
        description=(
            "Access GitHub repositories, issues, pull requests, and code search via "
            "the official MCP server. A GitHub App is recommended."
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
