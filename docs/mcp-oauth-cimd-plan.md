# Plan: Vigil's MCP OAuth on the 2026-07-28 spec (Client ID Metadata Documents in, Dynamic Client Registration out)

Status: implementation in progress on branch `feat/mcp-oauth-cimd` (see [Implementation notes](#implementation-notes)). Proposed 2026-12-01. Builds on epic #4763 (open; children #4774 and #4776 still open).
Owner of the decisions below: the maintainer.

---

## 1. What the spec changed

MCP protocol revision **2026-07-28** changed how a client gets a `client_id`:

| | 2025-11-25 | 2026-07-28 |
|---|---|---|
| Client ID Metadata Documents (CIMD) | SHOULD | **SHOULD**, and the recommended path for new implementations |
| Dynamic Client Registration (DCR, RFC 7591) | MAY | **MAY, deprecated** (PR #2858). It stays in the spec for at least 12 months after 2026-07-28, so it can be removed no earlier than **2027-07-28** |
| Client order of preference | pre-registered → CIMD → DCR → ask the user | same order. Clients now check for `client_id_metadata_document_supported` and use DCR only when it is absent |
| RFC 9207 `iss` in the authorization response | — | AS **SHOULD** send it. If the AS sends it, it **MUST** advertise `authorization_response_iss_parameter_supported: true`. Clients **MUST** validate it |
| Credentials bound to the issuer (SEP-2352) | — | Clients key stored credentials by `issuer` and re-register on a new AS |
| `application_type` in DCR (SEP-837) | — | Clients **MUST** send it to OIDC servers (`native` for loopback, `web` for hosted) |

"DCR is dropped" means deprecated, not removed. Clients that implement the new order (claude.ai, Claude Code, the MCP SDKs, ChatGPT, Inspector) will stop calling `/register` once an AS advertises CIMD. An AS that offers only DCR keeps working for now. It is on borrowed time, and it is no longer the path the clients test first.

### CIMD in one paragraph

The `client_id` is an `https` URL with a path, for example `https://claude.ai/oauth/mcp-client.json`. The client hosts a JSON document at that URL. The document holds at least `client_id` (equal to the URL), `client_name` and `redirect_uris`. When an AS sees a URL-shaped `client_id` at `/authorize`, it fetches the document, checks it, and treats it as the client's registration. The AS stores no registration and runs no `/register` call, and the client uses the same `client_id` on every AS.

### Normative requirements on the AS (what Vigil must do)

From the [client registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration) and [security considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations) pages, which point to `draft-ietf-oauth-client-id-metadata-document-00`:

- Advertise `"client_id_metadata_document_supported": true` in the RFC 8414 metadata.
- SHOULD fetch the document when the `client_id` is URL-shaped.
- MUST check that the fetched `client_id` equals the URL exactly.
- MUST check that the document is valid JSON and contains the required fields.
- MUST check the request's `redirect_uri` against the document's `redirect_uris`.
- SHOULD cache the document according to its HTTP cache headers.
- MUST weigh draft §6. SHOULD guard against SSRF on the fetch.
- MUST show the redirect URI's hostname on the consent screen.
- SHOULD show an extra warning when a client's redirect URIs are all `localhost`, because CIMD cannot stop localhost impersonation.
- MAY apply domain-based trust policies (draft §6.4, §6.8).
- All AS endpoints MUST be HTTPS, and every redirect URI MUST be `localhost` or `https`.

---

## 2. Where Vigil is today (main @ ccf28b92a)

Epic #4763 built a per-instance authorization server at the host root. It runs on mcp 2.3.0's route builders (`services/api/oauth_surface.py`), with Vigil's own provider (`core/auth/oauth_server.py`). Registration is **DCR only**. That was decision **D6**, and CIMD was "deferred unless #4774 finds a real client that needs it." The 2026-07-28 spec is that reason.

### Gap analysis against 2026-07-28

| Requirement | Today | Gap |
|---|---|---|
| Advertise CIMD support | metadata has `registration_endpoint` only | **Missing** |
| Resolve a URL `client_id` at `/authorize` and `/token` | `get_client()` looks up `oauth_clients` by id only | **Missing**. mcp 2.3.0 has no server-side CIMD (latest on PyPI is still 2.3.0) |
| `oauth_clients.client_id` length | `String(50)`; also `mcp_credentials.oauth_client_id` and `oauth_pending.client_id` | **Too short** for URL ids (cap needed, e.g. 2000) |
| SSRF-safe fetcher with cache | none | **Missing** |
| Redirect check against the document | redirect check runs against the stored registration (`VigilClient.validate_redirect_uri`, loopback any port) | Reusable. Feed it the document's `redirect_uris` |
| Operator gate on non-loopback redirects | `mcp.oauth_redirect_allowlist` (exact URIs) | Reusable. Possibly add a client-ID trust list (D13) |
| Consent shows the redirect hostname | `ConsentScreen.tsx` shows `redirect_host` | Done |
| Localhost-only warning | none | **Missing** (SHOULD) |
| Consent shows where the client's identity comes from | name only | **Add** the `client_id` host ("published by claude.ai") |
| RFC 9207 `iss` | sent (`construct_redirect_uri(..., iss=issuer)`), advertised `true` | Done |
| PKCE S256, `code_challenge_methods_supported` | SDK advertises `["S256"]`, PKCE mandatory | Done |
| RFC 8707 `resource` / audience | `_authorize` refuses a foreign `resource` (`invalid_target`). Grants store `resource` (0099) | Done |
| `scope` in the `WWW-Authenticate` challenge | `Bearer resource_metadata="…"` only (`services/api/mcp_surface.py:110`) | Small gap (SHOULD). Add `scope="mcp"` |
| `insufficient_scope` step-up | single scope `mcp` (D5) | N/A while D5 stands |
| DCR `application_type` | ignored | Accept and record it. Nothing to enforce (Vigil is not OIDC) |
| Turn DCR off | `/register` is always on when OAuth is on | **Missing** switch |
| Public clients only, `none` auth | yes (D6 addition) | Unchanged. `private_key_jwt` for CIMD clients deferred (D16) |

---

## 3. Decisions

D1–D11 from #4763 stand. **D6 is replaced.** New decisions D12–D19 are proposed below, each with a recommended default.

| # | Decision | Proposed | Reversal cost |
|---|---|---|---|
| **D6′** | Client registration | **CIMD first, DCR kept for compatibility.** Advertise both while DCR is in its deprecation window. Add a switch for DCR (D14). Redirect rules (loopback any port + operator allowlist) apply the same way to both | Low |
| D12 | Which `client_id` URLs Vigil will fetch | `https` only, with a path, no fragment, no userinfo, no IP-literal host, default port only, at most 2000 chars. A `client_id` that is not a URL is looked up in `oauth_clients` as today | Low |
| D13 | Trust policy for CIMD clients | A CIMD client is accepted when **every** `redirect_uri` in its document is loopback or on `mcp.oauth_redirect_allowlist`. This is the same rule as DCR, so operators learn one thing. **Plus** an optional `mcp.oauth_client_id_allowlist`: exact `client_id` URLs whose documents' `https` redirects are trusted without listing each one. Both lists start empty. A refusal lands on the trail with an **Allow** button, as redirect refusals do today | Low |
| D14 | DCR switch | `mcp.oauth_dynamic_registration`. **On** by default until #4774 shows the clients Vigil names (Claude hosted, Claude Code, MCP SDK, Inspector, ChatGPT) all use CIMD. Then **off** by default for new installs. Existing installs keep their value. Off means `registration_endpoint` is left out of the metadata and `/register` returns 404. Existing DCR clients and grants keep working | Low |
| D15 | Removing DCR | Not before the spec removes it (no earlier than 2027-07-28) **and** one Vigil release has shipped with DCR off by default. At removal, DCR-registered `oauth_clients` rows stay until their grants end and the 30-day purge takes them | Medium |
| D16 | Client authentication for CIMD clients | **Public (`none`) + PKCE S256 only**, as for DCR. A document that declares `token_endpoint_auth_method` other than `none` (e.g. `private_key_jwt`) is refused with a clear trail entry. Revisit if #4774 finds a client that requires `private_key_jwt` | Medium |
| D17 | Fetch and cache | See §4.2: 5 s timeout, 5 KB body cap, no redirects, SSRF filter with a pinned resolved IP, cache honouring `Cache-Control`/`Expires`, clamped to 5 min–24 h. Refetch at `/authorize` when stale. `/token` and refresh use the cached row and do **not** refetch on the hot path | Low |
| D18 | Where the fetched document lives | In `oauth_clients` (new `source = 'metadata_document'`, plus `document`, `fetched_at`, `expires_at`, `etag`). The row is a cache and the anchor for grants' foreign key, not a registration. Purged by the existing 30-day unused rule | Medium |
| D19 | Consent display | Show `client_name`, **the `client_id` host** ("Identity published by `claude.ai`"), and the redirect host. When every redirect is loopback, show a warning: "This app runs on your computer. Approve only if you started it just now." Do not fetch or render `logo_uri` (an SSRF/tracking pixel). Show `client_uri` as text only if its host equals the `client_id` host | Low |

---

## 4. Design

### 4.1 Where CIMD plugs into the SDK

mcp 2.3.0's `/authorize`, `/token` and `/revoke` handlers all call `provider.get_client(client_id)`. Vigil's provider can therefore resolve URL ids **without forking any SDK route**:

```
VigilOAuthProvider.get_client(client_id)
  ├─ not URL-shaped           → oauth_clients lookup (DCR / legacy), unchanged
  └─ URL-shaped (D12)
       ├─ cached row fresh    → VigilClient from row.document
       ├─ stale / missing     → fetch (4.2) → validate (4.3) → upsert row → VigilClient
       └─ fetch/validate fail → None   (SDK answers invalid_client / does not redirect)
```

`VigilClient.validate_redirect_uri` (loopback any port, else exact) then applies to the document's `redirect_uris` unchanged. The checks from `_client_from` (drop URIs the operator has since de-listed) apply as well.

Verify first (spike, §6 phase 0): does the 2.3.0 authorize handler limit `client_id` length or charset before calling `get_client`? Does it call `get_client` more than once per request? A fetch in `get_client` must be idempotent and cached per request. If the SDK blocks this, wrap the authorize route as `_revoke_route` already does, rather than forking the module.

Watch upstream: if the Python SDK adds server-side CIMD, compare it with this design and either adopt it or stay on Vigil's provider-level path. Vigil's SSRF and trust rules stay in any case.

### 4.2 The fetcher (`core/auth/oauth_cimd.py`, new)

- `httpx` client, HTTPS only, **`follow_redirects=False`** (a 3xx is a refusal), 5 s total timeout, stream the body and abort past 5 KB.
- `Accept: application/json`. Require a JSON content type.
- **SSRF:** resolve the host once and refuse if *any* address is loopback, private (RFC 1918 / ULA), link-local (incl. `169.254.169.254`), CGNAT, multicast, unspecified or reserved. Connect to the **resolved IP** with SNI/Host set to the name, so DNS rebinding between check and connect cannot change the target. Reuse any existing egress guard in the codebase if one exists. Search before writing a new one.
- Proxy: honour the install's outbound proxy settings, if Vigil has them, so air-gapped installs fail closed with a clear message.
- Rate and concurrency: one in-flight fetch per `client_id` (a lock). Negative-cache failures for 60 s, so a bad `client_id` cannot turn `/authorize` into a fetch amplifier. `/authorize` keeps its existing 60/min per address limit.
- Conditional GET with the stored `ETag` / `Last-Modified`.
- Cache lifetime: from `Cache-Control: max-age` / `Expires`, clamped to **[5 min, 24 h]**. `no-store` is treated as 5 min.

### 4.3 Validation of the document

Refuse (and write `oauth.client_metadata_refused` with the reason) when:

- it is not a JSON object, or `client_id` ≠ the fetched URL byte-for-byte;
- `client_name` or `redirect_uris` is missing or empty, or there are more than 10 redirect URIs or any URI is over 2000 chars (today's DCR caps);
- any redirect URI has a fragment, or is neither loopback nor `https`;
- any redirect URI fails D13 (not loopback, not on the redirect allowlist, and the `client_id` is not on the client-ID allowlist);
- `token_endpoint_auth_method` is present and not `none` (D16), or the document carries `client_secret`;
- `grant_types` / `response_types` are present and exclude `authorization_code` / `code`;
- `scope` is present and lacks `mcp`.

Names and URIs are length-capped before they reach the trail (as `_register` does today).

### 4.4 Storage (one migration, next free revision after `0144`)

- Widen `oauth_clients.client_id`, `oauth_pending.client_id` and `mcp_credentials.oauth_client_id` from `String(50)` to `String(2000)`. This is an in-place `ALTER … TYPE`, and the FKs follow.
- Add to `oauth_clients`: `document JSONB NULL`, `fetched_at`, `expires_at`, `etag TEXT NULL`, `application_type VARCHAR(20) NULL` (DCR only, recorded).
- `source` gains the value `metadata_document`.
- The migration must keep a single Alembic/upgrade head (see the #4766 collision note). Run the frozen-snapshot and contract checks.

### 4.5 Metadata and discovery

- Add `client_id_metadata_document_supported: true` to the document built in `build_routes()`.
- Leave out `registration_endpoint` when D14's switch is off. `ENDPOINTS` / `claims()` keep claiming `/register` so it returns a clean 404 rather than the SPA shell.
- Add `scope="mcp"` to the `/mcp` 401 challenge (`services/api/mcp_surface.py`).

### 4.6 Consent screen, Connected apps, trail

- `pending_request()` adds `client_id_host` and `loopback_only`. `ConsentScreen.tsx` renders them per D19.
- Connected apps (tokens list) shows the `client_id` host next to the app's name for CIMD clients. Revocation, rotation-reuse, deactivation and expiry are unchanged, because a grant is still one `mcp_credentials` row.
- New trail events: `oauth.client_metadata_fetched` (first fetch, and any change of `redirect_uris` or `client_name` on refetch), `oauth.client_metadata_refused`. The Settings panel lists recent refusals with **Allow** for a redirect URI or a `client_id`, as it does today for redirect refusals.
- If a refetched document drops a redirect URI, pending requests for that URI fail at code exchange (exact redirect check). Existing grants are not ended: the grant is bound to the person and client, not the redirect.

### 4.7 Settings

On the Vigil MCP server panel:
- **Allow dynamic registration (deprecated)**: D14 switch, with the date the spec may remove it.
- **Trusted client IDs**: D13 list, exact `https` URLs, up to 50.
- The existing **Redirect URIs allowed** list is unchanged.

---

## 5. Things Vigil is *not* doing here

- Vigil as an MCP *client* to third-party OAuth MCP servers (publishing its own CIMD). Today the connectors under `tools/` and Settings use API keys and tokens. Track this separately if a hosted connector ever needs Vigil to sign in to it.
- `private_key_jwt` or confidential clients (D16).
- Software statements, enterprise-managed authorization (ID-JAG, `ext-auth`), more scopes than `mcp`.
- Turning OAuth on by default. That stays with #4776.

---

## 6. Delivery plan

Each phase is one PR unless noted. Every PR that touches authorize, token, consent, the fetcher or the gate gets a human review before merge, as #4763 requires.

### Phase 0: Spike and interop evidence (folds into #4774)

- Extend **#4774** so it also records, for each client against a CIMD-advertising test AS: does it use CIMD? What is its `client_id` URL? What does its document contain (redirects, auth method, `application_type`)? Does it still call `/register` when both are offered?
- Spike: confirm the §4.1 hook works on mcp 2.3.0 (length/charset limits, number of `get_client` calls).
- **Done when:** a table of real clients × {CIMD URL, redirects, auth method, DCR fallback} is on #4774, and the spike says "provider hook" or "wrap the route".

### Phase 1: Storage

- Migration per §4.4 and model updates. No behaviour change.
- **Done when:** a single head; up and down migrations run on a copy of a populated DB; existing DCR grants still refresh.

### Phase 2: Fetcher and validator (`core/auth/oauth_cimd.py`)

- §4.2 and §4.3, with unit tests only. Not wired in yet.
- **Done when:** the tests in §7 "fetcher" pass.

### Phase 3: Wire CIMD into the AS, behind the existing OAuth switch

- `get_client` resolution, `client_id_metadata_document_supported: true`, trail events, `scope` in the challenge.
- **Done when:** on the fixture HTTPS deployment, the MCP SDK client (with CIMD enabled) connects from the URL alone. It never calls `/register`. Its grant shows under Connected apps with the client's host. Revoke ends it. A document with a non-allowlisted `https` redirect is refused and shows up with **Allow**.

### Phase 4: Consent and Settings UI

- D19 consent changes, the D13 trusted-client list, and the D14 switch (default **on**).
- **Done when:** a loopback-only client shows the warning, a hosted client shows "published by `<host>`", and toggling DCR off removes `registration_endpoint` and makes `/register` 404 while existing DCR grants keep working.

### Phase 5: Docs and plugin

- `docs/mcp-oauth.md`: a new "How clients register" section (CIMD first, DCR deprecated with its date), the trust rules, the fetcher's egress needs (the AS must reach the client's host over 443), and the reverse-proxy note (unchanged paths).
- `docs/audit-trail.md`: the new events.
- `clients/claude-code` README: sign-in no longer registers a client.
- `docs/mcp-bearer-to-oauth-guide.md` (currently untracked): its Step 3 describes DCR (`/register`). Update it to CIMD before it is committed.

### Phase 6: Security review (folds into #4776)

- Add to #4776's scope: the fetcher (SSRF, rebinding, size/time limits, cache poisoning), D13 trust rules, localhost impersonation, and consent wording.
- **Done when:** the review is signed off. Vulnerabilities go through a private advisory.

### Phase 7: Flip DCR off by default

- Gate: Phase 0's table shows every named client uses CIMD, and Phase 6 has signed off.
- New installs default `mcp.oauth_dynamic_registration` off. The release notes tell operators how to turn it back on for an old client.

### Phase 8: Remove DCR (no earlier than 2027-07-28)

- Gate: D15. Remove `/register`, the switch, and `_register`. The DCR rows age out through the 30-day purge once their grants end.

### Suggested issues

File under epic #4763, or a new epic "MCP OAuth on 2026-07-28" that links it:

1. Spike: CIMD via the provider's `get_client` on mcp 2.3.0 (Phase 0)
2. Widen OAuth client ids for URL `client_id`s and store fetched documents (Phase 1)
3. An SSRF-safe, cached Client ID Metadata Document fetcher and validator (Phase 2)
4. The AS accepts Client ID Metadata Documents and advertises them (Phase 3)
5. Consent shows who published the client and warns on loopback-only apps; trusted client IDs; the DCR switch (Phase 4)
6. Docs and plugin for CIMD (Phase 5)
7. Dynamic registration off by default for new installs (Phase 7, `state:blocked` on #4774 and #4776)
8. Remove dynamic registration (Phase 8, blocked until 2027-07-28)

Plus edits to **#4774** (record CIMD behaviour) and **#4776** (review the fetcher).

---

## 7. Tests

**Fetcher (unit)**
- Refuses: `http`, IP-literal host, non-default port, userinfo, fragment, no path, more than 2000 chars.
- Refuses when DNS resolves to `127.0.0.1`, `10/8`, `169.254.169.254`, `::1` or `fc00::/7`. Refuses a name that resolves to public then private (rebinding): the connection goes to the pinned IP.
- Refuses a 3xx, a body over 5 KB, a slow server over 5 s, a non-JSON content type, or invalid JSON.
- Cache: `max-age` honoured and clamped; `ETag` → 304 reuses the row; negative cache for 60 s.

**Validation (unit)**
- `client_id` mismatch (trailing slash, case, percent-encoding all count as mismatch); missing name or redirects; secret present; auth method `private_key_jwt`; non-loopback redirect not allowlisted; client-ID allowlist admits it.

**AS (integration, live stack like #4817/#4823)**
- SDK client via CIMD: discovery → authorize → consent → token → `list_tools` → refresh → revoke. Nothing written by `/register`.
- Redirect in the request not in the document → no redirect to it, error page.
- Document changes between authorize and token → exchange uses the pending row's redirect and succeeds; a removed redirect fails.
- DCR switch off → metadata has no `registration_endpoint`, `/register` 404, old DCR grant refreshes.
- `/mcp` 401 carries `scope="mcp"`.
- Abuse (#4775 style): a flood of distinct URL `client_id`s at `/authorize` is bounded by the rate limit and the negative cache; `oauth_clients` growth is bounded by `MAX_CLIENTS` (count CIMD cache rows too, or give them their own cap).

**Contract**
- Frozen tools snapshot unchanged; `/api/v1` contract diff limited to the consent and settings fields added.

---

## 8. Risks

| Risk | Mitigation |
|---|---|
| SSRF from an unauthenticated `/authorize` | §4.2 filter + pinned IP + no redirects + size/time caps; reviewed in #4776 |
| Localhost impersonation (any local app can claim a loopback CIMD client) | D19 warning; step-up sign-in already required for consent (D9) |
| Air-gapped / egress-restricted installs cannot fetch documents | DCR stays on until Phase 7. Docs say the AS needs outbound 443 to client hosts. A clear refusal reason on the trail |
| A hosted client's document host is down | Cached row serves `/token` and refresh. Only new authorizations fail, with a clear error |
| Python SDK ships its own CIMD with different semantics | Provider-level hook keeps Vigil's rules. Re-evaluate on each `mcp` bump (Dependabot) |
| Spec changes the CIMD draft version | Validation is table-driven. Track `draft-ietf-oauth-client-id-metadata-document` revisions |
| `MAX_CLIENTS` filled by cache rows, blocking DCR | Separate cap or LRU eviction for `metadata_document` rows |
| Migration collisions (as in #4766) | Rebase before merge; single-head check in CI |

---

## Sources

- MCP 2026-07-28 client registration: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration
- MCP 2026-07-28 authorization: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
- MCP 2026-07-28 security considerations: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations
- MCP 2026-07-28 changelog: https://modelcontextprotocol.io/specification/2026-07-28/changelog
- IETF draft: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-00
- In-repo: epic #4763 (decisions D1–D11), `core/auth/oauth_server.py`, `services/api/oauth_surface.py`, `docs/mcp-oauth.md`

---

## Implementation notes

Phases 1–5 are built on branch `feat/mcp-oauth-cimd`: storage, the fetcher and validator, CIMD wired into the AS, the consent and Settings changes (with the DCR switch on by default), and the docs and plugin README.

Still to do:

- Phase 6: the security review, under #4776.
- Phase 7: dynamic registration off by default for new installs, gated on #4774.
- Phase 8: removing dynamic registration, not before 2027-07-28.

Not yet verified: migration `0145` and the full flow against a real Postgres. Verified so far: the fetcher against the live network (refuses loopback hosts, oversized bodies and wrong-host certificates), the document validator, the provider's resolution logic with storage stubbed, and the OAuth surface with dynamic registration on and off.
