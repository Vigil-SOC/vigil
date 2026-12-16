# agentgateway: denying or slowing one agent's identity, or denying one MCP tool

Vigil can stop one AI agent at an [agentgateway](https://agentgateway.dev)
on Kubernetes by adding a Deny for that agent's JWT identity to **one**
`AgentgatewayPolicy` that you create for Vigil, and removing it again. In the
same policy it can deny one MCP tool, or every tool on one MCP target, for
every caller or for one identity, and it can slow one identity: delay each
of its calls and answer about 1 in 4 as the gateway's own timeout. Vigil
never creates, deletes or reads another policy, and never writes the policy's
`jwtAuthentication` or `targetRefs`.

The server is in-repo (`core/integrations/agentgateway/`), started by Vigil's
MCP runner over stdio, with its connection entered in Settings → Integrations
→ **agentgateway**. It carries the `block_agent` act (docs/acts.md): a run or
a person proposes it on a declared agent's key, and once approved, or
released by the ceiling, Vigil denies one of that agent's declared
identities here; the case reads *blocked*, and Unblock removes the hold. It
carries `block_tool` the same way, on `tool:<server>/<tool>` or
`tool:<server>/*`, optionally scoped to one declared agent with
`@agent:<name>`, through `agw_block_tool`, and `slow_agent` on the same key
through `agw_slow_identity`: the case reads *slowed*. Its
tools are also callable from chat like any other MCP tool, gated by their
classes.

**Pinned version: agentgateway v1.8.1** (Kubernetes controller, Gateway API
v1.7.0). The facts below were measured on that release.

## What it writes

The Deny is one CEL expression per identity, built from a checked literal on
the configured claim (default `sub`):

```
has(jwt.sub) && jwt.sub.lowerAscii() == 'agent-a'
```

- The identity is lower-cased. One outside printable ASCII, or holding `'`,
  `"` or `\`, is refused, never escaped. The claim must be a bare identifier
  (`[A-Za-z_][A-Za-z0-9_]*`). Use `azp` where `sub` is the person an agent
  acts on behalf of.
- `has()` comes first, so a token without the claim passes rather than
  failing closed.
- Several identities are several expressions in the same list; any one
  denies.
- With nothing denied the list is `["false"]`, which matches nothing (the
  CRD refuses an empty list).

A tool block (`agw_block_tool`) writes one of three shapes:

```
has(mcp.tool) && mcp.tool.target == 'files' && mcp.tool.name == 'delete_file'
has(mcp.tool) && mcp.tool.target == 'files'
has(mcp.tool) && mcp.tool.target == 'files' && mcp.tool.name == 'delete_file' && has(jwt.sub) && jwt.sub.lowerAscii() == 'agent-a'
```

- One tool for every caller (`files/delete_file`), every tool on one target
  for every caller (`files/*`), or either of those for one identity: the
  identity's clause is appended, checked and lower-cased as above. The
  scoped form of `files/*` is the second line followed by the identity's
  clause.
- `<server>` is the target name in the `AgentgatewayBackend`
  (`spec.mcp.targets[].name`), which is what `mcp.tool.target` holds.
  `<tool>` is the upstream tool's own name. Behind a backend with several
  targets the agent sees `<target>_<tool>` (`files_delete_file`), but
  `mcp.tool.name` holds the bare `delete_file`: block `files/delete_file`.
- Server and tool parts are 1-128 of `A-Z a-z 0-9 _ . -`, case kept, since
  `mcp.tool.name` compares exactly. `*` is allowed only as the whole tool
  part. The argument must hold exactly one `/`. Anything else is refused,
  never escaped.

A slow (`agw_slow_identity`) writes two fields, never the Deny list. For
`agent-a` on claim `sub`:

```yaml
delay:
  duration: "(has(jwt.sub) && jwt.sub.lowerAscii() == 'agent-a') ? 500 + int(random() * 2500.0) : 0"
directResponse:
  conditional:
  - condition: "((has(jwt.sub) && jwt.sub.lowerAscii() == 'agent-a')) && random() < 0.25"
    policy:
      status: 504
      body: request timeout
      headers:
      - {name: content-type, value: "'text/plain'"}
```

- The identity clause is the Deny's, checked and lower-cased the same way.
- Several slowed identities are ORed, each in parentheses and sorted, in both
  fields. When the last slow hold lifts, both fields are removed.
- The spread (0.5–3 s) and the fraction (1 in 4) are constants in the
  server, not settings. The failure is what agentgateway answers when a
  route's request timeout expires: nothing in it names a policy, Vigil or
  a decoy.
- The slow applies to everything the identity sends through the Gateway, not
  only MCP calls. Other callers, and tokens without the claim, are not
  touched.

Each block adds a **hold** to the annotation `vigil.deeptempo.ai/holds` on
the policy: `{hold id: {identity, claim, note, at}}`, and a tool hold adds
`server` and `tool` (its `identity` and `claim` only when scoped). A slow
hold adds `slow: true`. Two blocks that build the same expression make two
holds and one expression; the expression goes only when its last hold is
removed. The same goes for two slows of one identity. A Deny and a slow of
one identity are separate holds, and each lifts on its own.

Every write is a JSON merge patch of
`spec.traffic.authorization.policy.matchExpressions` and that annotation.
A slow or its unblock also writes `spec.traffic.delay` and
`spec.traffic.directResponse`, rebuilt from all open slow holds, and nothing
else. Each write carries the `resourceVersion` Vigil just read. If the policy changed in
between, the API server answers 409 and Vigil reports it; it does not retry.

## Tools

| Tool | Class | Answers |
|---|---|---|
| `agw_block_identity` (`identity`, `note`) | irreversible | `requested`, with `hold`, the `identity` and what else the policy `also_denied` |
| `agw_block_tool` (`tool`, optional `identity`, `note`) | irreversible | `requested`, with `hold`, the `server`, `tool` and `identity` (when scoped) and what else the policy `also_denied` |
| `agw_slow_identity` (`identity`, `note`) | irreversible | `requested`, with `hold`, the `identity`, `slow: true` and the other identities `also_slowed` |
| `agw_unblock_identity` (`hold`) | irreversible | `unblocked` or `failed`, with `entry_present` (whether the Deny or slow was still there) and `still_denied` or `still_slowed` (another hold keeps it) |
| `agw_read_block` (`hold`) | read_unverified | `blocked` (`slowed` for a slow hold), `failed` or `requested`, with the conditions read |

`tool` is `<server>/<tool>` or `<server>/*`. Unblock and read take the hold
id of any kind of hold. `also_denied` lists an identity as itself and a
tool deny as `files/delete_file` or `files/delete_file for agent-a`.

A block is refused, and nothing written, unless the policy carries
`spec.traffic.jwtAuthentication`, its `authorization.action` is `Deny`, and
every expression is `false` or one this server built, and `delay` and
`directResponse` are exactly what this server builds from its open slow
holds (absent when there are none).

Unblocking a slow hold when those two fields are not what Vigil built
removes only the hold and leaves the fields alone. It answers
`entry_present: false`.

`agw_read_block` reads **blocked** only when the hold's expression is in the
policy and, at the current `metadata.generation`, `Accepted` is True with
reason `Valid` and `Attached` is True. It reads **failed** when `Accepted` is
False or reason `PartiallyValid` at the current generation, and **requested**
otherwise (the controller has not caught up, or the hold is gone). A slow
hold reads **slowed** under the same rule, when `delay` and `directResponse`
are exactly what the open slow holds build.

The classes are seeded by schema revisions `0151_agentgateway_classes`,
`0165_agentgateway_block_tool` and `0169_agentgateway_slow_identity`.

## Setup in the gateway's repository

### Vigil's policy

Create it once, beside your own policies. It targets the Gateway and carries
**the same `jwtAuthentication` the Gateway uses**:

```yaml
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayPolicy
metadata:
  name: vigil-deny
  namespace: agentgateway-system   # the Gateway's namespace
spec:
  targetRefs:
  - group: gateway.networking.k8s.io
    kind: Gateway
    name: my-gateway
  traffic:
    jwtAuthentication:              # copy of the Gateway's own
      mode: Strict
      providers:
      - issuer: https://idp.example.com
        audiences: [agents]
        jwks:
          remote: {url: https://idp.example.com/.well-known/jwks.json}
    authorization:
      action: Deny
      policy:
        matchExpressions: ["false"]
```

**No other policy may set `delay` or `directResponse` on the Gateway or its
routes.** These fields do not merge across policies (see *Slow* below). The
older policy on the Gateway wins. A route-level one wins on its route. Vigil
cannot see either from its own policy's status, since it reads no other
policy. Create Vigil's policy first. If another policy needs either field,
slow will not apply where that policy wins.

Vigil creates nothing because Kubernetes RBAC cannot limit `create` to one
name. `jwtAuthentication` is required because without authentication anywhere
on the Gateway the Deny does nothing (see below); carrying it in Vigil's own
policy guarantees the claim the Deny reads is verified wherever the policy
attaches.

### ServiceAccount, Role and RoleBinding

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: {name: vigil-block, namespace: agentgateway-system}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: vigil-block, namespace: agentgateway-system}
rules:
- apiGroups: [agentgateway.dev]
  resources: [agentgatewaypolicies]
  resourceNames: [vigil-deny]
  verbs: [get, patch, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: vigil-block, namespace: agentgateway-system}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: vigil-block}
subjects:
- {kind: ServiceAccount, name: vigil-block, namespace: agentgateway-system}
```

Check it cannot reach anything else:

```
kubectl auth can-i get agentgatewaypolicies/other -n agentgateway-system \
  --as system:serviceaccount:agentgateway-system:vigil-block   # no
kubectl auth can-i create agentgatewaypolicies -n agentgateway-system \
  --as system:serviceaccount:agentgateway-system:vigil-block   # no
```

### The token

```
kubectl -n agentgateway-system create token vigil-block --duration=720h
```

Paste it into Settings as the **Bearer Token**; mint a new one before it
expires. (A long-lived token is a `kubernetes.io/service-account-token`
Secret annotated with the account name.) Vigil reads the token from Settings
(or `AGENTGATEWAY_TOKEN`) only. It never reads an in-cluster service account,
even when that field is empty.

### Settings

| Field | |
|---|---|
| API Server URL | The Kubernetes API server, e.g. `https://k8s.example.com:6443` |
| Bearer Token | The token above |
| Namespace, Policy Name | Vigil's policy |
| Identity Claim | `sub` (default) or `azp` |
| Verify SSL, CA Certificate Path | The cluster CA PEM, mounted into the backend and runner containers |

**Test** reads the policy and fails, naming the reason, when it is missing or
unreadable, targets no Gateway, lacks `jwtAuthentication`, is not a `Deny`,
holds expressions Vigil did not write, holds a `delay` or `directResponse`
Vigil did not write (or lacks one its open slow holds build), or the controller rejects it at the current generation.

### Reaching the API server

The tools run in the MCP runner; **Test** runs in the backend, so both need a
route to the API server, and the CA path must exist in both containers. The
backend's egress is not filtered. The runner refuses private addresses by
default.

- **Compose**, with the egress filter on (`MCP_RUNNER_EGRESS_FILTER=1`, the
  shipped default): add the API server's host or address to
  `MCP_RUNNER_EGRESS_ALLOW`, e.g.
  `MCP_RUNNER_EGRESS_ALLOW=elasticsearch,10.20.0.40`.
- **Helm**: admit it in `mcpRunner.networkPolicy.extraEgress`. An in-cluster
  API server is reached through the `kubernetes` Service, but NetworkPolicy
  matches the endpoint after translation, so list the control-plane addresses
  (`kubectl get endpoints kubernetes`) and their port:

  ```yaml
  mcpRunner:
    networkPolicy:
      extraEgress:
      - to: [{ipBlock: {cidr: 172.18.0.2/32}}]
        ports: [{protocol: TCP, port: 6443}]
  ```

## Measured on v1.8.1

With a Gateway in front of a backend, a customer policy carrying Strict
`jwtAuthentication` and `authorization: Allow`, and Vigil's policy created
after it:

- **Deny rules from separate policies merge** and beat Allow. Vigil's Deny on
  the Gateway refuses agent A (403) while agent B, a token without the claim,
  and an on-behalf-of token pass (200); no token is 401. Both policies read
  Accepted and Attached. A customer Allow narrowed to agent A alone does not
  override it.
- **Route level does not weaken it.** A route-level `Allow` does not override
  the Gateway Deny; a route-level `Deny` adds to it.
- **A token without the claim passes**, because the expression starts with
  `has()`.
- **With no authentication anywhere, the Deny does nothing**: every request
  passes, including one with no token. A Deny reading `jwt.*` does not fail
  closed. Hence Vigil refuses a policy without `jwtAuthentication`.
- **An invalid expression reads `Accepted=True`, reason `PartiallyValid`**,
  while `Attached` stays at the previous generation. The controller drops
  that expression and applies the rest: a Deny that was only the invalid
  expression silently stops denying. Hence `blocked` needs reason `Valid` and
  both conditions at the current generation, and Vigil refuses to write a
  policy holding an expression it did not build.
- `matchExpressions: []` is refused by the CRD; `["false"]` matches nothing.

### Tool denies

With an `AgentgatewayBackend` serving `read_file` and `delete_file` on
target `files` and the same two on target `notes`, and the customer policy
above:

- **A tool deny refuses only the call.** The blocked `tools/call` is 403
  (`authorization failed`); the caller's other tools, `initialize` and
  `tools/list` stay 200, and `tools/list` still lists the blocked tool.
- **Scoped**, agent A's `delete_file` is 403 while agent B's is 200.
  **Unscoped**, every caller's is 403 and `read_file` is 200. **Server-wide**
  (`files/*`), every tool on `files` is 403 and every tool on `notes` 200.
- **Behind two targets**, the agent sees `files_delete_file` and
  `notes_delete_file`; `mcp.tool.target == 'files' && mcp.tool.name ==
  'delete_file'` refuses the first and passes the second.
- **A non-MCP route on the same Gateway passes** a tool deny: it does not
  fail closed on other traffic.
- **An identity deny and a tool deny in one list both apply**, and either
  hold lifts on its own.

### Slow

With the same setup, plus an HTTPRoute with `timeouts.request: 3s` in front
of an MCP backend, a plain HTTP route, and Vigil's fields written for
`agent-a` (each MCP check made with the Python MCP SDK client):

- **`jwt.<claim>` resolves in both fields.** A `delay.duration` keyed on
  agent A delays only agent A's requests: `initialize`, `tools/list` (and
  the `notifications/initialized` before it) and `tools/call`, and its
  calls on the plain route too. Agent B and a token without the claim are
  not delayed.
- **A `conditional` list with no fallback entry passes non-matching
  calls.** Agent B, a token without the claim and a non-MCP route all
  answered 200 with no added time.
- **The gateway's own timeout answer** is the same on the MCP route and the
  plain route (a backend sleeping past the timeout, or a delay longer than
  it): `HTTP/1.1 504 Gateway Timeout`, `content-type: text/plain`,
  `content-length: 15`, `date`, body `request timeout`. The slow failure
  matches it byte for byte, apart from the date.
- **`directResponse` header values are CEL.** An unquoted `text/plain` is
  dropped without a condition, so Vigil writes `'text/plain'`.
- **`int(random() * 500)`, the CRD's own example, delays nothing on
  v1.8.1.** CEL has no int × double, so it fails at request time, and the
  policy still reads Valid. `random() * 2500.0` works. Vigil writes
  `500 + int(random() * 2500.0)`.
- **The delay counts against the request timeout**, and it comes before the
  direct response. A 4 s delay under a 3 s route timeout answered the
  timeout above after 3 s. A failed call is also delayed. A route with no
  timeout set has none: a 20 s delay answered 200 after 20 s. The spread
  stops at 3 s so that a delayed call does not itself time out under a
  route timeout above 3 s. With an upstream that answers in under that
  margin, only the conditional's 1 in 4 fail.
- **Numbers.** 200 calls by agent A on the plain route: 144 answered 200
  and 56 answered 504 (28%). The added delay ran from 0.53 s to 3.01 s,
  mean 1.72 s. Agent B's calls stayed at the backend's own time.
- **What the MCP client sees.** A failed `initialize`, `tools/list` or
  `tools/call` raises `HTTPStatusError` (504), as a real gateway timeout
  does. A failure on the `notifications/initialized` POST closes the
  session (`ClosedResourceError`). Each HTTP request is its own draw, so an
  SDK session of four requests completes about a third of the time.
- **A Deny wins over a slow** of the same identity: its calls are 403 at
  once, with no delay. The two lift independently.
- **`mcp.tool` is readable in both fields** (`delay` keyed on
  `mcp.tool.name` delayed only that tool's call). Recorded only: slow is
  not scoped to a tool.
- **Other policies replace these fields, they do not merge.** A customer
  policy on the Gateway created in the same second, whose name sorts first,
  replaced Vigil's `delay` (agent A undelayed, agent B delayed). It did the
  same for `directResponse`. Policies created later (`aaa-…`, `zzz-…`) did
  not override Vigil's. A route-level `delay` replaced the Gateway's on
  that route only. In every case all policies read Accepted (Valid) and
  Attached, so Vigil's status does not show it.
- **An invalid expression in either field reads `Accepted=True`, reason
  `PartiallyValid`**, with `Attached` left at the previous generation, as
  for the Deny. The bad field is dropped: a bad `delay` delays nothing, and
  a bad condition fails nothing while a valid `delay` still applies.
