# GitHub App authentication

**Settings → Integrations → GitHub** takes one credential, a **GitHub App**
(recommended) or a **Personal Access Token**, and every use of GitHub in Vigil
signs in with it:

| Use | Where |
|---|---|
| The GitHub MCP server | host-native stdio and the MCP runner |
| Detection rollout pull requests | `core/detections/inventory/rollout.py` |
| Cloud-fix pull requests | `core/response/open_fix.py` |
| Private skill-source and rule-library clones | `core/skills/skill_sources.py` |

An App is installed on selected repositories and signs in with short-lived
installation tokens, so nothing depends on one person's account. A card saved
before this choice, or with `auth_mode` unset, is a token card and works as it
did.

## Set up

1. Create a GitHub App (Settings → Developer settings → GitHub Apps). No
   webhook, callback URL or OAuth client secret is needed.
2. Give it these **repository permissions**, the least Vigil's uses need:

   | Permission | Level | For |
   |---|---|---|
   | Metadata | Read | everything (GitHub grants it always) |
   | Contents | Read and write | rollout and cloud-fix commits; skill clones; MCP file reads |
   | Pull requests | Read and write | rollout and cloud-fix PRs; MCP PR reads |
   | Issues | Read | MCP `list_issues`, `get_issue`, issue search |

   Read-only use (MCP reads and skill clones) needs only Contents, Pull
   requests and Issues at Read. Add Issues: Read and write if agents file
   issues or comments through the MCP server.
3. Install it on **selected repositories**: the ones Vigil will open PRs in,
   clone skills or rules from, and read through the MCP server. A repository the
   App is not installed on answers `404` or `403 Resource not accessible by
   integration`; Vigil's error then says to check the App's permissions and
   installation.
4. Generate a private key (a `.pem`). In the card, choose **GitHub App**, enter
   the **App ID** (not the Client ID) and the **Installation ID** (the number at
   the end of the installation's settings URL), and paste the whole PEM. The key
   is stored encrypted and never shown again.

Env-only deployments set `GITHUB_AUTH_MODE=app`, `GITHUB_APP_ID`,
`GITHUB_APP_INSTALLATION_ID` and `GITHUB_APP_PRIVATE_KEY` (`env.example`; Helm
`secrets.githubAuthMode`, `githubAppId`, `githubAppInstallationId`,
`githubAppPrivateKey`). `\n` in the key stands for a line break.

## How it behaves

- Vigil mints an installation token from the App ID, installation ID and key
  (`POST /app/installations/{id}/access_tokens`), keeps it in memory, and mints
  another five minutes before it expires. Concurrent callers in one process
  share one mint. Processes on one host share the token through a `0600` file
  in the state directory (`github_app_token.json`), so they send the MCP runner
  the same environment and do not restart each other's server.
- App mode never falls back to a saved token. An incomplete App configuration
  fails with the name of the missing field. A private clone that cannot get a
  token is an error, never an anonymous clone.
- A `401` is never retried: the cached token is dropped, the failing request is
  not repeated, and the next call mints a new token.
- The MCP server starts with the installation token as its credential and
  without the saved token or the App's fields. A refreshed token restarts a
  running server before its next tool call. In token mode the App's fields are
  never passed on.
- Switching modes keeps the saved private key and token, but the App ID and
  Installation ID are saved as plain settings and are dropped by a save made in
  token mode: enter them again when you switch back.
- The key and the tokens are never passed to git's environment and never appear
  in logs or error text.

## github.com only

An App token is sent to `api.github.com` and `github.com` only. A rollout or
cloud-fix repository marked **GitHub Enterprise Server** is refused in App mode
with a message to use a token. GitHub Enterprise Server stays on a Personal
Access Token.

## MCP tools that need a user

The pinned `@modelcontextprotocol/server-github` (archived upstream; replacing
it is out of scope) calls the REST API as whoever its token is. An installation
token acts as the App, limited to the repositories it is installed on, so tools
that act for a user or outside those repositories do not work with it:
`create_repository` and `fork_repository` create repositories under a user or
organization account, and search tools return only what the installation can
see (`search_code` may answer `incomplete_results` until a new repository is
indexed). Read, issue, branch, file and pull request tools work within the
installation's permissions. To use the unsupported tools, switch the card to a
token; that also changes the credential for rollout, cloud fixes and clones.
