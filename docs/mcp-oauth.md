# OAuth on the MCP surface

Vigil's own MCP server answers at `/mcp`. A client reaches it in one of two ways, and both stay supported:

- **A personal API token** (`vgl_api_`, or an older `vgl_mcp_`). You mint it in Settings or with `python -m core.auth.mcp_token <username>`, and the client sends it as a bearer header. Use this for headless and CLI callers: scripts, CI, the Claude Code plugin's own server entry, and anything with no browser.
- **OAuth.** The client starts from the URL alone. It discovers Vigil's authorization server, identifies itself (see [How clients register](#how-clients-register)), and sends a person to Vigil's consent page. When the person approves, the client receives tokens. Use this for hosted connectors, which cannot hold a pasted token, and for interactive clients that would rather sign in.

OAuth is off by default, and it stays off until an operator turns it on.

## Turning it on

OAuth goes on only when all three of these hold. Vigil checks them each time a request arrives, not just when the switch is flipped:

1. **The MCP surface is open.** Settings → Connect clients to Vigil, or `VIGIL_MCP_ENABLED`.
2. **The public base URL is https or loopback.** That URL is `VIGIL_FRONTEND_URL`; unset, it falls back to the console on `localhost`, which counts as loopback. Under a sub-path deploy it carries the same prefix as `VIGIL_CONTEXT_PATH`, and it has no query or fragment. Plain `http` is accepted only for `localhost`, `127.0.0.1` and `::1`.
3. **`mcp.oauth_enabled` is on.** Use the **OAuth for MCP clients** switch on the same panel. `VIGIL_MCP_OAUTH_ENABLED` sets the value an install boots with, and a value saved from Settings wins over it.

**Allow dynamic client registration (deprecated)** on the same panel sets `mcp.oauth_dynamic_registration`. `VIGIL_MCP_OAUTH_DYNAMIC_REGISTRATION` sets the value an install boots with, and it defaults to true. Leave it on while any client you use still registers at `/register`. See [How clients register](#how-clients-register) for when to turn it off.

If you switch it on while (1) or (2) does not hold, Vigil refuses and gives the reason. A value that was already stored, or set by the environment, has no effect until both hold. The panel then reads "OAuth is switched on but not in effect" and gives the reason.

Turning OAuth off stops new connections and refreshes; it does not end existing grants. An access token already issued keeps working on `/mcp` until its hour is up, and the grants work again if OAuth is turned back on. To cut a client off, revoke its grant (see [A grant is a token](#a-grant-is-a-token)).

Every URL comes from `VIGIL_FRONTEND_URL`, never from a request's `Host` header. The panel shows each one:

| | Value |
|---|---|
| Issuer | the origin of `VIGIL_FRONTEND_URL`, with no path |
| Resource | `VIGIL_FRONTEND_URL` + `/mcp` |
| Server metadata | `{issuer}/.well-known/oauth-authorization-server` |
| Resource metadata | `{issuer}/.well-known/oauth-protected-resource{context path}/mcp` |

While OAuth is off, every OAuth path returns 404. A refused `/mcp` request then gets a bare `WWW-Authenticate: Bearer` header. While OAuth is on, that header also carries `resource_metadata="…"`, which is where a client begins discovery, and `scope="mcp"`.

## The reverse-proxy rule

The authorization server sits at the **host root**, even when the console is served under `VIGIL_CONTEXT_PATH`. Route these paths on the public host to the Vigil backend, in addition to `/mcp` (which is `{context path}/mcp`):

- `/.well-known/oauth-authorization-server`
- `/.well-known/oauth-protected-resource` and everything under it
- `/authorize`
- `/token`
- `/register`
- `/revoke`

A proxy that sends the whole host to Vigil needs nothing more. A proxy that sends only `/vigil/*` to Vigil, or that sends paths to the console and the API separately, needs each of these routes added. Otherwise discovery receives a 404 or the console's HTML. The consent page (`{base}/oauth/authorize`) and its API (`{base}/api/oauth/authorizations/…`) are ordinary console addresses under the context path.

As a Caddy example with no context path, for `./start.sh`: there the console runs on `:6988` behind Vite, which forwards only `/api`, so put this in front and point `VIGIL_FRONTEND_URL` at it (`http://localhost:8480`):

```caddy
:8480 {
  @vigil path /.well-known/oauth-authorization-server* /.well-known/oauth-protected-resource* /authorize /token /register /revoke /mcp /mcp/* /api/*
  handle @vigil {
    reverse_proxy 127.0.0.1:6987   # the backend
  }
  handle {
    reverse_proxy 127.0.0.1:6988   # the console, including the consent page
  }
}
```

Under a context path, `/mcp` and `/api` move under it (`/vigil/mcp`, `/vigil/api/*`) and the six OAuth paths stay at the root.

Keep the `/register` route even with dynamic registration off. Vigil then answers it with a 404, and a client gets that rather than the console's HTML.

## How clients register

A client needs a `client_id` before it can send a person to `/authorize`. The MCP specification (revision 2026-07-28) gives clients this order, and they follow it:

1. **A pre-registered `client_id`**, if the client was configured with one for this server. Vigil has no way to pre-register a client, so this step does not apply.
2. **A client ID metadata document.** The `client_id` is an `https` URL, and the client publishes a JSON document about itself at that URL. Vigil fetches the document and treats it as the client's registration. Vigil advertises this with `"client_id_metadata_document_supported": true` in its server metadata. See [Client ID metadata documents](#client-id-metadata-documents).
3. **Dynamic client registration** (RFC 7591). The client posts its name and redirect URIs to `/register` and receives a `client_id`. A client uses this only when the server does not advertise metadata documents.

Metadata documents are the path the specification recommends. Dynamic registration is deprecated as of 2026-07-28. It stays in the specification for at least 12 months, so it can be removed no earlier than 2027-07-28.

Vigil supports both. While **Allow dynamic client registration (deprecated)** is on, the server metadata carries `registration_endpoint` and `/register` works. Turn it off and `registration_endpoint` leaves the metadata and `/register` answers 404. Clients that already registered keep working, and so do their grants. Turn it off when every client you use connects with a metadata document; the `client_id` on its `oauth.grant_issued` entry is then an `https` URL. Keep it on for an install that cannot reach the internet (see below).

Vigil plans to turn dynamic registration off by default for new installs once the common clients are confirmed to use metadata documents, and to remove it no earlier than 2027-07-28. An install's saved value is kept until then.

## Client ID metadata documents

A `client_id` that is an `https` URL is read as the address of a metadata document. Any other `client_id` is looked up among the dynamically registered clients, as before.

Vigil fetches only a URL that:

- uses `https`, on the default port;
- has a path, and no fragment, query or user information;
- names a host, not an IP address;
- is at most 2,000 characters.

### The fetch

The Vigil backend fetches the document itself, over HTTPS:

- It waits at most 5 seconds and reads at most 5 KB.
- It does not follow redirects. A 3xx response refuses the client.
- It refuses a host that resolves to a loopback, private, link-local, cloud-metadata or reserved address. It then connects to the address it checked, so a second DNS answer cannot change the target.

The backend therefore needs outbound access on port 443 to each client's host, for example `claude.ai` for Claude. An air-gapped install cannot fetch documents. There, keep dynamic registration on, or use personal API tokens.

### The cache

Vigil keeps the document it fetched. How long a copy counts as fresh comes from the response's `Cache-Control: max-age` or `Expires`, held between 5 minutes and 24 hours. `no-store` or `no-cache` counts as 5 minutes, and a response with neither header stays fresh for 1 hour. When it refetches, Vigil sends the stored `ETag` or `Last-Modified`, so an unchanged document costs one 304.

Only `/authorize` refetches, and only when its copy is stale. `/token`, refresh and `/revoke` use the stored copy, so a client's host being down stops new connections but not existing ones. After a fetch or a check fails, Vigil does not try that URL again for 60 seconds, unless you change the redirect allowlist or the trusted client IDs in the meantime: then the next try goes through at once.

The first successful fetch writes `oauth.client_metadata_fetched` on the trail. A later fetch that changes the client's name or redirect URIs writes it again.

### What the document must hold

Vigil refuses the client if the document fails any of these checks:

- It is a JSON object.
- Its `client_id` equals the URL it was fetched from, byte for byte. A trailing slash, a change of case or a different percent-encoding is a mismatch.
- It has `client_name` and `redirect_uris`.
- It lists at most 10 redirect URIs, each at most 2,000 characters, none with a fragment, and each loopback or `https`.
- `token_endpoint_auth_method` is absent or `none`. Every client is public and uses PKCE (S256), so a document that asks for `private_key_jwt` or a client secret is refused.
- `grant_types`, if present, includes `authorization_code`, and `response_types`, if present, includes `code`.
- `scope`, if present, includes `mcp`.
- Its redirect URIs pass the trust rule below.

A refusal writes `oauth.client_metadata_refused` on the trail with the reason, and the client gets no consent page.

The `redirect_uri` in each request must be one the document lists. A loopback URI matches on any port, as it does for a registered client.

## Redirect URIs: the allowlist

A client names the redirect URIs it will use, in its metadata document or when it registers. Vigil accepts only two kinds:

- **Loopback**: `http` or `https` on `localhost`, `127.0.0.1` or `::1`, on any port. Desktop and CLI clients use these, and they need no setup.
- **The URIs an operator allows**, matched exactly. The list is `mcp.oauth_redirect_allowlist`, under **Redirect URIs allowed** in Settings → Connect clients to Vigil. It starts empty, and no vendor's callback is built in. Each entry must be an absolute `https` URI with no fragment, and the list holds up to 50.

The same rule applies to both kinds of client. A metadata document passes only if every redirect URI it lists is loopback or allowed, unless its `client_id` is a trusted client ID (below).

A URI with a fragment is refused even on loopback. Vigil refuses a registration that names any other URI with `invalid_client_metadata`, and refuses a metadata document that lists one. The refusal goes on the audit trail as `oauth.client_registration_refused` or `oauth.client_metadata_refused`, with the `redirect_uri` as Vigil parsed it (host lowercased), which is the string to allow. To let that client in:

1. Find the refusal. The panel lists up to 10 recently refused URIs (newest first, from the last 30 days, leaving out any already allowed) under the allowlist field, and Settings › Audit shows each entry ("Refused an OAuth client's redirect URI … allow it in mcp.oauth_redirect_allowlist").
2. Check that the URI belongs to the client you mean to allow.
3. Click **Allow** next to it, or paste it into the field.
4. Have the client connect again. Its next registration, or its next metadata document check, succeeds.

If you later remove a URI from the list, a client already registered with it can no longer use it.

The published callbacks of common hosted clients are listed below as equals, so add only the ones you use. The vendor's documentation is the authority, and the refusal on the trail shows the string a client needs.

| Client | Redirect URI |
|---|---|
| Claude (claude.ai, desktop, mobile) | `https://claude.ai/api/mcp/auth_callback`, and `https://claude.com/api/mcp/auth_callback`, which Anthropic says it may move to |
| ChatGPT connectors | `https://chatgpt.com/connector_platform_oauth_redirect` (used when the server advertises RFC 9207 `iss`, as Vigil does) |

Claude Code, MCP Inspector, the MCP SDKs and other local clients use loopback, so they need no entry.

### Trusted client IDs

For a hosted client that publishes a metadata document, you can trust the client instead of each callback. The list is `mcp.oauth_client_id_allowlist`, under **Trusted client IDs** on the same panel. Each entry is a `client_id` URL, matched exactly, and must be an absolute `https` URL. The list starts empty and holds up to 50.

When a document's `client_id` is on the list, Vigil accepts its `https` redirect URIs without listing each one. The document's other checks still apply, and so does the request's own `redirect_uri` check. A trusted client ID covers only that document; a client that registers at `/register` still needs its redirect URIs allowed.

Taking a client ID off the list takes effect on the next request. The stored document stays, but its `https` redirect URIs that are not on the redirect allowlist stop counting, so the client can no longer start a new authorization with them. Grants it already holds keep working until you revoke them.

The panel lists client IDs recently refused for a redirect URI with a **Trust** button, as it does for redirect URIs. A document refused for any other reason (it would not fetch, or failed a check) is left out, since trusting it would change nothing. Before you trust one, open the URL and check that the document belongs to the client you mean to trust. Trusting a client ID trusts whoever controls that URL, and any redirect URI they later add to it.

## Connecting a client

1. The client calls `/mcp` and receives a 401 whose header names the protected-resource document. That document names the issuer, and the issuer's metadata names the endpoints.
2. The client identifies itself. A client that supports metadata documents sends its document's URL as the `client_id`, and Vigil fetches and checks the document at `/authorize` (see [Client ID metadata documents](#client-id-metadata-documents)). Any other client registers at `/register` first, if dynamic registration is on. Every client is public: Vigil issues no client secret and requires PKCE (S256). Each client may name at most 10 redirect URIs.
3. The client sends the person's browser to `/authorize`, which forwards it to the console's consent page. The person signs in if they need to, then sees the client's name and where it returns to, and approves or denies.
   - For a metadata-document client, the page also reads "Identity published by" and the `client_id` host. Check that the host is the client you expect.
   - When every redirect URI the client names is loopback, the page warns: "This app runs on your computer. Approve only if you started it just now." Any program on a computer can claim to be a local client, so approve only a sign-in you started.
   - Approving is minting a credential for yourself, so the token-minting rules apply. A service account cannot approve. A person outside their confirmation window is asked to confirm it's them first.
   - Denying returns `error=access_denied` to the client.
4. The client exchanges the code at `/token`. It receives a `vgl_oat_` access token and a `vgl_ort_` refresh token, and calls `/mcp` as the person who approved, with that person's role.

From Claude Code, add the server without a header and sign in. The [plugin README](../clients/claude-code/README.md#sign-in-with-oauth-instead-of-a-token) explains how this fits with the plugin's skills.

```bash
claude mcp add --transport http vigil https://vigil.example.com/mcp
claude mcp login vigil
```

## Lifetimes and limits

| | |
|---|---|
| Pending request (approve or deny it within) | 10 minutes |
| Authorization code | 60 seconds, usable once, and only while the approving sign-in stays open |
| Access token (`vgl_oat_`) | 1 hour, and never past the grant |
| Grant | the holder's token lifetime under the token policy, at most 90 days |
| Each refresh | rotates both tokens |
| Metadata document copy | fresh for its `max-age` or `Expires`, held between 5 minutes and 24 hours (1 hour with no cache headers); refetched only at `/authorize` |
| Failed or refused document | not tried again for 60 seconds, or until an allow list changes |
| Client (registered, or from a document) with no grant and no pending request | deleted after 30 days unused |

Vigil holds at most 1,000 dynamically registered clients and, separately, at most 1,000 clients from metadata documents.

The limits below apply per client address:

| Endpoint | Limit |
|---|---|
| `/register` | 20 per hour |
| `/token` | 60 per minute |
| `/revoke` | 30 per minute |
| `/authorize` | 60 per minute |

When a client goes over a limit, Vigil answers 429 with `Retry-After: 60`. Document fetches have no limit of their own: they happen only at `/authorize`, within its limit.

## A grant is a token

A grant is a row in the same table as personal API tokens. It appears in Settings › Team & access under **API tokens** (and **All API tokens** for a `users.write` holder), labelled with the client's name and marked **Connected app**. For a metadata-document client, the `client_id` host appears next to the name. It can be revoked but not rotated.

A grant ends when any of the following happens:

- **Revoke** in the tokens list ("Hold to revoke"). Its holder or an administrator can do this.
- The app calls `/revoke` with either token. That ends the whole grant, and the trail records `credential.revoked` with reason "by the app".
- The holder's account is deactivated.
- It reaches its expiry.
- The unused-token rule finds it idle past `token_unused_days`. This works the same as for any other token.
- The refresh token just replaced by a rotation is presented again. Someone else may then hold a copy, so Vigil ends the grant, records `oauth.refresh_reuse`, and sends the holder a high-priority notice.

After a grant ends, its access token gets a 401 at `/mcp` and its refresh token gets `invalid_grant`. To connect again, the person approves a new request.

## On the audit trail

Registration, a metadata document's fetch or refusal, consent, the grant and refresh reuse each write an entry. [The audit trail page](audit-trail.md#oauth-on-the-mcp-surface) lists them. A tool call through a grant acts as the person who approved it, and the trail names that person; case handoff and closure entries also carry the grant's `credential_id`.

## Connecting Vigil to a server that signs in with OAuth

Everything above is about clients signing in to Vigil. Vigil can also be the client: it signs in to a remote MCP server that accepts only OAuth, and then the backend and the daemon read that server with no person present.

**Mark the entry.** A remote entry in a descriptor's `mcp_servers`, or a declared source's front matter (`sources/<name>.md`), carries `oauth`:

```yaml
url: https://mcp.example.com/mcp
oauth: true            # or: oauth: {scope: "read:findings"}
```

An entry with `oauth` may not also set an `Authorization` header; Vigil refuses it. For a declared source, `oauth` is part of its launch, so adding or changing it waits for a person to accept, as a new URL does.

**Wiz** is the first shipped entry with the key: `wiz`, at `https://mcp.app.wiz.io/` (the `resource` in Wiz's protected-resource metadata, trailing slash included), with `oauth: {scope: "read:all offline_access"}`. Wiz also offers `create:penetration_test_findings`; Vigil does not ask for it, so the grant cannot write to Wiz. Its tools are unclassified until an admin classes them. The server is Wiz's hosted one, so a site with no outbound connection leaves the entry not connected.

**Linear** is `linear`, at `https://mcp.linear.app/mcp`, with `oauth: true`: the grant is whatever the admin allows on Linear's consent screen, and its tools can create and update issues within it. Its tools are unclassified until an admin classes them. Like Wiz, it is Linear's hosted server, and a site with no outbound connection leaves it not connected.

**Connect.** Until an admin connects it, the server is held with the reason "not connected": `GET /api/mcp/servers/status` reads `not_set_up` with `setup_action: oauth_connect`, and nothing is sent to it.

- `POST /api/mcp/servers/{name}/oauth/connect` (needs `integrations.write`) discovers the server's authorization server from the server itself, identifies Vigil, and answers with `authorization_url`. Send the browser there.
  - Vigil identifies itself with dynamic registration where the server offers it. A body of `{"client_id": "...", "client_secret": "..."}` wins over that, for a vendor that issues Vigil a client ID; it is kept for later Connects. The secret is optional.
  - The sign-in returns to `VIGIL_FRONTEND_URL` + `/api/mcp/oauth/{name}/callback`. Like everything on this page, that address comes from `VIGIL_FRONTEND_URL`, never from a request, and must be https or loopback. Register it with the vendor when you enter a client ID. Against Vigil's own OAuth server, put it on **Redirect URIs allowed**.
- The callback checks that the sign-in is pending for that server, from the browser that pressed Connect (a short-lived cookie), started by an admin who still holds `integrations.write`. It exchanges the code and returns to Settings with `mcp_oauth=connected`, or `mcp_oauth=failed&reason=…`. A sign-in that is stopped or refused leaves a grant already in place as it was.
- `GET /api/mcp/servers/{name}/oauth` reads who granted access, when, the scopes, the last renewal, and any refusal. It never returns a token or the client secret.
- `DELETE /api/mcp/servers/{name}/oauth` asks the server to revoke the grant, where its metadata has a `revocation_endpoint`, and deletes the stored grant.
- In the console, **Settings → Integrations** shows this status in the server's details drawer, and on its row in **Declared sources** under Advanced, with Connect (and an optional client ID and secret) or Disconnect for a person with `integrations.write`. Every status row of a server with `oauth` carries `"oauth": true`, connected or not.

**Reading with no person present.** The grant is one per server, made by an admin, and every read uses it: the daemon's, each agent's, each worker's. It is one secret, `MCP_OAUTH_GRANT_<NAME>`, in Vigil's secrets store. Vigil renews the access token a minute before it expires, through the same CA bundle, proxy and destination guard as the read. One renewal runs at a time across processes (a database lock per server), and a process that finds the grant already renewed uses that one, so a server that rotates refresh tokens does not see one used twice. Where secrets cannot be saved (`VIGIL_DIR_EPHEMERAL`), Connect is refused.

**When the grant fails.** A renewal answered 400 or 401, or a read still answered 401 after a renewal, marks the grant refused. From then on the server is held with "not checked: sign in again", on its status, on its source health, and on each tool call. No further request is sent to it, and Vigil does not retry: an admin connects again. A renewal that fails another way (a 5xx, a 429) fails that read only, and the next read tries again.

The four trail entries are listed in [the audit trail page](audit-trail.md#signing-in-to-a-remote-mcp-server). The grant secret's name is redacted in a support bundle by its prefix.
