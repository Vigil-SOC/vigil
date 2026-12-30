# Acts

An act is a containment Vigil carries out once a person, or the autonomy
ceiling, approves it: isolate a host, disable an account, block an address or a
domain, end an account's sessions, quarantine a file, block or slow an AI agent, block an MCP tool, revoke one grant an application identity holds, block requests to one application, contain one Kubernetes workload under a sensor policy, mark an address for the site's own quiet handling. Which integration carries
an act is a **carrier**, a binding on the act tool's own row. A person sets it
with `PUT /api/v1/autonomy/tools/{name}` (`binding`); Vigil ships the carriers
for Defender, Carbon Black, Entra ID, Cloudflare (WAF, Gateway, Access), Palo
Alto, agentgateway, Tetragon and Coraza in `core/integrations/bindings.yaml`. A person's binding replaces the
shipped one for that tool; `{}` binds nothing.

The ceiling, the crown-jewel hold, a person's reversal hold, the hourly cap and
a workflow's step bar key on the act, never on the server that carries it.
The crown-jewel hold matches a declared crown jewel's selectors, patterns
(`host:dc*`) included: a run no person started leaves an act on a value a
pattern matches for a person, and the hold's reason names the pattern.

## The carrier

A carrier sits on the act tool's row. Every tool it names is a bare name of
that tool's own server (`mde_find_machine`, not
`microsoft-defender_mde_find_machine`), and a server carries at most one carrier
per act kind. A carrier missing a part its act needs is refused with a 422
naming the part.

| Field | | |
|---|---|---|
| `act` | string | The act kind, one of the table below. |
| `carrier` | string | Optional. The label a case and a refusal show, such as `Cloudflare WAF`. The server's name otherwise. |
| `id_arg` | string | The act tool's argument for the vendor's ID of the target. |
| `note_arg` | string | The act tool's argument for Vigil's note (`Vigil <action id>: <title>`). |
| `scope_arg` | string | Required on a `block_tool` or `contain_workload` carrier, and on a `block_request` carrier whose `takes` holds `request_rule`; refused on any other: the act tool's second argument, beside `id_arg`. On `block_tool`, the one literal identity a scoped block denies; on `contain_workload`, the sensor policy that enforces; on `block_request`, the rule id that blocks. |
| `act_state` | reading | What the act's answer says. |
| `state_read` | `{tool, arg}` | Optional. A tool that reads the act's state again, called with `arg` set to the act answer's field of the same name. |
| `read_state` | reading | With `state_read`: what its answer says. |
| `undo` | string | Optional. The tool that undoes the act. An act kind with no undo verb takes none. |
| `undo_from` | string | Optional, with `undo`. A field of the act's answer the undo is called with, under the same name (Cloudflare's `rule_id`). Without it the undo takes `id_arg` and `note_arg`, as the act does. |
| `capture` | object | Optional, and refused on any carrier but `isolate_host`: the tools that capture the isolated host. See [Carrying a capture](#carrying-a-capture). |

A target the vendor knows by its own ID is **looked up** first:

| Field | | |
|---|---|---|
| `lookup` | string | The lookup tool. |
| `lookup_arg` | string | Its argument for the target. |
| `address_arg` | string | Ignored. An address is never looked up: the vendor knows only the last machine to hold it, so a lookup carrier refuses an address target. |
| `rows` | string | Optional. The list the lookup answers in. Omitted, the answer is one record, or none when it says `found: false`. |
| `id` | string | Each record's vendor ID, passed to the act as `id_arg`. |
| `name` | string | Each record's name, shown to the person choosing. |
| `state` | reading | What a record says. With no `state_read`, a requested act holds once the lookup reads the act's done state. |

A **keyless** target is the vendor's key itself (an address, a domain, an email)
and has no lookup:

| Field | | |
|---|---|---|
| `takes` | list of strings | The target kinds the act takes: `address`, `network`, `domain`, `email`, `url`, `hash`, `path`, `account`, `object_id`, `single_label`, `text`, `not_an_address`, `token`, `agent` (an `agent:` key), `tool` (a `tool:` key), `grant` (a `grant:` key), `expression` (a rule expression), `workload` (`<namespace>/<name>@<policy>`), `request_rule` (a rule on a host, `<host>@<rule id>`). Any other target is refused on the row, in a sentence made from the label. |

### A reading

```json
{
  "read": [
    {"field": "isolation.pending.status", "map": {"Pending": "requested", "InProgress": "requested"}},
    {"field": "isolation.state", "map": {"isolated": "contained"}}
  ],
  "default": "not_contained"
}
```

Each entry reads one dotted path of the answer. The first entry whose value is
a key of its map gives its state; with none, the `default` does. A reading with
only a default reads every answer alike. A boolean value matches the key `true`
or `false`, a number its digits.

Every reading answers one state word: `requested` while the vendor still works
on it, `failed` when it refused, or the act's own words below.

## The state words

| Act | Done | Undone | Lookup's word once undone | Undo verb |
|---|---|---|---|---|
| `isolate_host` | `contained` | `released` | `not_contained` | Release |
| `disable_user` | `disabled` | `enabled` | `enabled` | Enable |
| `block_ip` | `blocked` | `unblocked` | `unblocked` | Unblock |
| `block_domain` | `blocked` | `unblocked` | `unblocked` | Unblock |
| `revoke_session` | `revoked` | none | none | none |
| `quarantine_file` | `quarantined` | `restored` | `restored` | Restore |
| `block_agent` | `blocked` | `unblocked` | `unblocked` | Unblock |
| `slow_agent` | `slowed` | `restored` | `restored` | Unblock |
| `block_tool` | `blocked` | `unblocked` | `unblocked` | Unblock |
| `revoke_grant` | `revoked` | `restored` | `restored` | Restore |
| `block_request` | `blocked` | `unblocked` | `unblocked` | Unblock |
| `contain_workload` | `contained` | `released` | `released` | Release |
| `mark_ip` | `marked` | `unmarked` | `unmarked` | Unmark |

`quarantine_file` ships with no carrier: until one is bound, a proposed
quarantine stays a proposal for a person.

`disable_user` on Entra ID reaches a person's account or an application
identity. Its lookup, `aad_get_account`, reads the target as a user and, when
Graph knows no user by it, as a service principal by object id, app id or exact
display name; the candidate names the user's UPN or the service principal's
display name. The act and its Enable set `accountEnabled` on
`/users/{id}`, or on `/servicePrincipals/{id}` when no user has that object id.
A service principal needs `Application.ReadWrite.All` (`Application.Read.All`
for the lookup alone). A refusal (a 403 without
the permission) reads as `failed`, with Graph's message on the row.

`block_agent` takes an agent's Entity Key, prefix included (`agent:svc/bot`),
never one holding `*`. Its target is not the vendor's key: each literal
`user:` identity the declared site lists for that agent (`site/*.md`
`agents`) is one candidate, its vendor ID the identity without `user:`, its
name saying which other declared agents share it. With several, a person
picks; the ceiling releases only a row with one. With none, the row says why
(no site declared, the agent undeclared, no identities, only patterns) and
points at declaring the agent or at `disable_user` / `revoke_session` on its
account. The crown-jewel hold and a person's reversal hold read both the
agent's key and the identity. agentgateway carries it
(docs/agentgateway.md).

`slow_agent` is the quiet form of `block_agent`: the agent's calls are
delayed and some answer the gateway's own timeout, so the agent is not told it
was caught. It takes the same target and resolves the same way, one candidate
per literal identity, and every hold and cap applies as to `block_agent`.
agentgateway carries it with `agw_slow_identity`: the read is `agw_read_block`
on its `hold`, saying `slowed` once the policy is attached, and Unblock is
`agw_unblock_identity` on the same hold, whose `unblocked` the carrier reads as
`restored`.

`block_tool` takes `tool:<server>/<tool>` (one MCP tool) or `tool:<server>/*`
(every tool on that server), optionally followed by `@agent:<name>` to deny it
to one declared agent only. Server and tool are each `A-Z a-z 0-9 _ . -`, up to
128 characters, case kept; `*` is only ever the whole tool part. `<server>` is
the name the carrier knows the server by (at agentgateway, the
`AgentgatewayBackend` target name) and `<tool>` the upstream tool's own name:
behind a gateway with several targets an agent sees `<target>_<tool>`, and the
target is written `tool:<target>/<tool>`. Unscoped, the row has one candidate,
its vendor ID `<server>/<tool>`. Scoped, the agent resolves as `block_agent`
does, one candidate per literal identity; with none, the row says why and also
points at `block_tool` without the agent. A person's reversal hold matches the
whole target, so it holds the same tool and scope and nothing else; an Unblock
of a scoped block writes its note on the agent's key once the vendor confirms
it, an unscoped one writes none. The crown-jewel hold reads the scope's agent key and identity.
agentgateway carries it.

### Carrying `block_tool`

Any MCP server can carry `block_tool` once a person binds its tools, with no
change to Vigil. The contract:

- The act tool takes `id_arg`, set to `<server>/<tool>` or `<server>/*`;
  `scope_arg`, set to one literal identity, and left out entirely when the
  block is for every caller; and `note_arg`.
- It answers through `act_state`. Its answer may carry a field the undo or the
  read takes back (`undo_from`, `state_read.arg`), as agentgateway's `hold`
  does. Without `undo_from`, the undo takes `id_arg`, `scope_arg` (when the
  block had one) and `note_arg`.
- It reports `blocked`, through `act_state` or `read_state`, only once the deny
  is enforced; until then, `requested`.

`contain_workload` (#7554) switches one Kubernetes workload from observe to
enforce under one named runtime sensor policy: a containment smaller than
`isolate_host`. Its target is `<namespace>/<name>@<policy>`: the namespace a
DNS-1123 label, the name and the policy DNS-1123 subdomains (lower case), no
`*` anywhere. Any other target is refused before it is asked, with the reason
on the case or in the proposal's answer. The target is the carrier's key: one
candidate, no lookup, its vendor ID the whole target. A person's reversal hold
matches the workload under **any** policy, so a Release under one policy holds
a new act on the same workload under another for 7 days. The crown-jewel hold
reads `workload:<namespace>/<name>` without the policy, so a site can declare
`workload:payments/*`. A person's Release, and a rejection, write their note on
`workload:<namespace>/<name>`; a later run on a case whose finding names that
workload recalls it through the case's linked entities. Tetragon carries it
([tetragon.md](tetragon.md)) with `tg_contain_workload`, which writes an
enforce-mode copy of a policy the operator listed, selecting only that
workload's pods; Release is `tg_release_workload`, which deletes that copy.
Both are classed irreversible at first. Until a carrier is connected, a
proposed containment stays a proposal for a person.

The policy's record also holds unattended carrying (#7573). Where the ceiling
would carry `contain_workload` for a run no person started, Vigil enforces only
a policy that has shown at this site what it matches. The policy resolves to
one Tetragon rule by its native key, `<namespace>/<policy>` before `<policy>`
(Vigil's own copy first, then a single library rule). No person released a
`contain_workload` under that policy, on any workload, in the last 7 days. No
finding resolving to it was judged false by a person within
`enforce_live_days` (a rollout limit, default 14, 0 to 90, set on Settings →
Limits & autonomy). Its current version holds a Caught pass that is not stale
under `caught_max_days`. And it has been live that long: Vigil's copy from its
current live stage row, a library rule from when the inventory first listed it.
Otherwise the act waits for a person, and the case says the first thing
missing, such as `policy block-shell has not earned enforce: no fresh Caught
pass on v1`. A record that can't be read holds the act. A person's approval is
never refused by it. A Tetragon rule on Detections → Rules shows the workloads
it was enforced on with how long each lasted (or that it is in force), how many
of those a person released, and the latest Release with its reason. An
enforcement its carrier reads *gone* (a policy deleted outside Vigil, or a
Caddyfile reload for a SecLang rule) ends there in that record as on the act:
it reads *gone since* that read, with how long it was in force, and is not
counted as an undo; a later read that finds it held puts it back in force.

### Carrying `contain_workload`

Any MCP server can carry `contain_workload` once a person binds its tools, with
no change to Vigil. The carrier is keyless (`takes: [workload]`) and needs
`scope_arg`. The contract:

- The act tool takes `id_arg`, set to `<namespace>/<name>`; `scope_arg`, set to
  the policy; and `note_arg`. It switches that policy from observe to enforce
  on that workload alone.
- It reports `contained`, through `act_state` or `read_state`, only once
  enforcement is active on that workload alone; until then, `requested`. Its
  answer names the policy that enforces.
- The undo returns the workload to observe and answers `released`. With
  `undo_from` it is called with that field of the act's answer; without it, it
  takes `id_arg`, `scope_arg` and `note_arg`, as the act does.

`revoke_grant` takes `grant:<identity>/<grant>`, split at the first `/`. The
identity is an account as `disable_user` takes one (an object id, an app id, a
name); the grant is written as the identity's fact read writes it
([entity facts](entity-facts.md)), so an `agent-grant` Finding's grant text is
the target unchanged: `<resource>: <permission>`, `<resource>: <scope>
(admin|<upn>)`, or `Entra ID: <role>` with ` (<scope>)` when the role is scoped
below the tenant. The target is the carrier's key: one candidate, no lookup. A
person's reversal hold matches the whole target; the crown-jewel hold and the
Restore's note read the identity's own key. Entra carries it with
`aad_revoke_grant`, which removes that one grant: an app role assignment, one
scope of a delegated grant (the grant goes when it was its last scope), or a
directory role assignment. Its answer is final, so there is no state read, and
its `restore` field holds the Graph ids that `aad_restore_grant` takes back to
put the same grant back. Vigil stores nothing else. A grant that matches none of
the identity's, or more than one, is refused with a sentence saying so, as is a
delegated grant whose consenter is written `a user` (one the fact read could
not name). A directory role scoped to an app is restored to that app scope. Both tools are classed
irreversible at first.

### Carrying `revoke_grant`

Any MCP server can carry `revoke_grant` once a person binds its tools. The
contract:

- The act tool takes `id_arg`, set to the whole target, and `note_arg`. It
  removes that one grant and nothing else, and refuses a grant text that names
  none or several.
- It answers through `act_state`: `revoked` once the grant is gone, `failed`
  with the provider's refusal or the reason otherwise.
- Its answer carries what the undo needs to put the same grant back
  (`undo_from`): provider ids only, never a token or secret. The undo answers
  `restored`, read by the same `act_state`.

`block_request` (#7385) blocks requests to one application, from any source
address, so a proven weakness can't be exploited while it is fixed. Its target
is the WAF custom rule's whole expression in the Cloudflare Rules language, so
two rules on one host are two acts: each is asked, joined, matched as already
decided and undone on its own. The expression is refused before it is asked,
with the reason on the case or in the proposal's answer, unless:

- it is at most 4096 characters (Cloudflare's limit), every quote and bracket
  is closed, it holds no raw string (`r"..."`, `r#"..."#`), and every word
  outside a string is a field or function name, a number, an address or
  network, a `$list` or `*` (so `80or` is refused, not read as `80 or`);
- after parentheses around the whole of it are dropped, no `or`, `||`, `xor`
  or `^^` stands outside brackets. Cloudflare reads `not` before `and`, `and`
  before `xor` and `xor` before `or`, so `http.host eq "a" and x or y` is
  `(... and x) or y` and matches requests to any host;
- split on the `and` / `&&` outside brackets, one operand is exactly
  `http.host eq "<host>"` (or `==`), the host a bare name or address. `in
  {...}`, `contains`, `matches` and `wildcard` do not count;
- every such host is listed as a test target under Settings → Limits &
  autonomy → Emulators (`test_targets` on the `emulation` row,
  docs/emulators.md), ignoring case. An `agent:` entry does not count, and
  `hosts` is not read. The reason names the listed targets.

The crown-jewel hold reads the expression's host as well as the expression.

The list is read again when the row is resolved, so a host taken off it since
the ask leaves the row with nothing to approve. `until` works as for any act
with an undo; nothing sets one by default.

`block_request` also takes `<host>@<rule id>` (#7680): one SecLang rule the
site's web edge runs in observe, switched to block for one host alone. The host
is a bare name or address listed as a test target, as above, and the reason
names the listed targets; the id is a positive integer. The target is read in
this shape whenever it holds `@` and no space or quote; an expression keeps
every check above unchanged. The list is read again when the row is resolved.
The crown-jewel hold reads `host:<host>`, and a person's Unblock, and a
rejection, write their note on `host:<host>`, so a later run on that host
recalls it; the reversal hold still matches the whole target.

The rule's record holds it as `contain_workload`'s policy record does: where the
ceiling would carry it for a run no person started, the id resolves to one
SecLang rule by its native key (Vigil's copy first, then a single library rule;
two library rules and no copy hold the act). No person unblocked a
`block_request` under that rule, on any host, in the last 7 days; no finding
resolving to it was judged false by a person within `enforce_live_days`; its
current version holds a fresh Caught pass; and it has been live that long.
Otherwise the act waits for a person with the first thing missing, such as
`rule 90001 has not earned enforce: no fresh Caught pass on v1`. A record that
can't be read holds the act, and a person's approval is never refused by it. A
SecLang rule on Detections → Rules shows the hosts it was enforced on, how long
each lasted, how many a person unblocked, and the latest Unblock with its
reason.

### Carrying `block_request` on a rule

Any MCP server can carry the rule shape once a person binds its tools. The
carrier is keyless (`takes: [request_rule]`) and needs `scope_arg`. The
contract:

- The act tool takes `id_arg`, set to the host; `scope_arg`, set to the rule
  id; and `note_arg`. It switches that rule to block for that host alone.
- It reports `blocked`, through `act_state` or `read_state`, only once the
  switch is active; until then, `requested`.
- It refuses a host whose WAF instance serves other hosts, and a rule not
  loaded there in observe.
- The undo returns the rule to observe and answers `unblocked`.

Coraza carries it ([coraza.md](coraza.md)) on a Caddy edge running
coraza-caddy, keyless, with `coraza_block_request` (`host`, `rule_id`,
`note`): it appends one marked `SecRuleUpdateActionById <id> "deny,status:403"`
to the `waf` handler of the route that serves that host alone, on the config's
`Etag`, and answers `blocked` once Caddy's running config holds it. It refuses
a route that serves other hosts too, and a rule not defined in that handler's
directives in `pass`. Unblock is `coraza_unblock_request` on the same host and
rule (no `undo_from`), which removes only that directive. `coraza_read_block`
reads `gone` once a reload from the Caddyfile has dropped it. Both acts are
classed irreversible.

Cloudflare WAF carries it with `cf_waf_block_request` (`expression`,
`description`), keyless. It reads the zone's `http_request_firewall_custom`
phase entrypoint ruleset, adds one rule with action `block` and a `ref` of
its own, and answers the new rule's `rule_id`. A zone with no custom rules gets
the entrypoint created holding the rule; Cloudflare refuses a second
entrypoint for the phase, so a rule added meanwhile is never replaced. Unblock
is `cf_waf_unblock_request` on that `rule_id`: it reads the entrypoint again
for the ruleset's id and deletes the rule, or answers done when the rule or the
whole entrypoint is already gone. Both answer done only on Cloudflare's
`success` true, and both are classed irreversible. The zone is the
integration's `zone_id`; without one, each answers an error. The API token
needs Zone WAF edit (Zone → WAF → Edit) on that zone.

`mark_ip` (#7597) puts one IPv4 or IPv6 address on one list the site owns in a
control, for quiet handling. The site's own policy on that list gives the
effect: a rate limit, a route to a decoy network the site runs, a tighter
segment. Vigil writes and removes the membership and never touches the policy.
The subject is not told. Vigil claims that the address is on the list and that
a rule named the list when the act was carried out, not what that rule does; the
case row lists each rule the carrier found and its action. A mark filed with no
`until` gets one 24 hours out, on every route that files a proposal (a run, a
decoy step, a person at the console or over `/mcp`); a given `until` is kept.
Each mark tool ships classed irreversible, so a person approves each one until a
site lowers the class or raises a workflow's tier.

The candidate on a `mark_ip` row carries one line: a private address can move
to another machine before the end time; a public address can be a shared exit,
and Vigil does not know who is behind it, unless a declared role covers it. A
`mark_ip` on an address a declared role named `ProxyServer`, `VPNServer`,
`Router` or `Firewall` covers (by an `ip:` or `cidr:` selector) is held for a
person, beside the crown-jewel and OT holds and under the same switch, with a
reason naming the role, the value, the file and line, the revision and the
selector. Declare an office or carrier exit under `Router` or `Firewall`. No
other act takes this hold. The finding exclusion list is not a way to declare
shared exits: Vigil does not triage a finding from an excluded address at all.

Palo Alto carries it with `pan_mark_ip` and Unmark is `pan_unmark_ip`
([palo-alto.md](palo-alto.md)). A self-hosted Caddy edge carries it with
`caddy_mark_ip` on the matcher the site tags `vigil_mark`, read back by
`caddy_read_mark` (*gone* after a Caddyfile reload), and Unmark is
`caddy_unmark_ip` ([coraza.md](coraza.md#mark_ip-one-address-on-the-sites-vigil_mark-list)),
with no outbound connection. Any connected server's tool can be bound as a
`mark_ip` carrier with `takes: [address]`, as for any keyless act. The act tool takes
`id_arg` (the address) and `note_arg`, answers `marked` through `act_state` once
the address is on the list, and its undo answers `unmarked`.

### Carrying a capture

An `isolate_host` carrier may also capture the host it isolated (#7656). Its
`capture` part names three tools, each a bare name of the carrier's own server:

```json
"capture": {
  "ask": "mde_collect_package",
  "handle": "action_id",
  "read": {
    "tool": "mde_get_machine_action",
    "arg": "action_id",
    "state": {
      "read": [{"field": "status", "map": {"Pending": "requested", "InProgress": "requested", "Succeeded": "ready", "Failed": "failed", "Cancelled": "failed", "TimeOut": "failed"}}],
      "default": "requested"
    }
  },
  "fetch": {"tool": "mde_get_package", "arg": "action_id"}
}
```

This is the part Microsoft Defender's `mde_isolate` ships with (#7657): it
asks for an investigation package, which needs the app's
`Machine.CollectForensics` permission; without it the ask is refused and the
isolation's capture is `not_available` in Defender's words. `mde_get_package`
downloads the package in the tool server; over `max_bytes` it answers the
machine action and its device page in the portal, never the download link.
A read Defender refuses for a moment (a 429) is a failed call, read again on
the next pass; keep `default: requested` so a status the map does not name is
read again too, rather than failing the capture.

A part missing a tool, an `arg` or `handle` is refused with a 422 naming it.
The contract:

- **ask** takes the act's `id_arg`, set to the same vendor ID the isolation
  used, and its `note_arg`. It answers at once; `handle` is the field of that
  answer (a dotted path) that names the capture.
- **read** takes `arg`, set to the handle. Its answer is read with `state`, a
  [reading](#a-reading) that answers only `requested`, `ready` or `failed`.
- **fetch** takes `arg`, set to the handle, and `max_bytes`, set to the upload
  limit (`max_upload_size_mb`). It answers either the package as an MCP
  embedded resource carrying a blob (its mime type and name kept), or
  `{location, until?}` when the package stays in the tool. A row with a numeric
  `size` beside the blob is the size the tool reports.

Vigil asks straight after the isolation's answer is recorded as `requested` or
`contained`, by a person's approval, the ceiling, or a run's own call, under
the same permission and `action_id`. It never waits on the capture, a capture
never changes the isolation, an undo asks for nothing, and an isolation on
practice data records `would have asked` and calls nothing. The isolation's
`execution_result.capture` is exactly one of `{evidence_id}`,
`{not_available: "no connected carrier can capture"}` (the carrier has no
capture part, or its tools are not connected), or `{not_available: <the
tool's own words>}` when the ask refused; then no evidence row is made. A
run that calls the ask tool itself on a run with a case, for a host isolated
outside Vigil, gets the same row: no action, approval or count against the
hourly cap.

The capture is a `host_capture` evidence row on the isolation's first case,
named for the host, its source the carrier label, its file empty. Its custody
says, in order:

- `asked`: who, what permitted it, the carrier, the three tools, the handle, the
  vendor ID, the action, and the times Vigil called and was answered, with the
  ask's answer (the vendor's own times in it).
- then one of `arrived` (SHA-256, size, the read's answer), `failed` (the
  tool's words), or `kept in tool` (location, and until when if the tool said).

A capture still `asked` is read again on the daemon's minute pass and when its
case is read. A `ready` one is fetched once: a package within the limit is
written under the case's evidence directory and its path, hashes and size are
set on the same row; one over the limit, by the size the tool reports or by
its own, is `kept in tool`. A capture still asked when its case closes is no
longer read, and stays `asked`. Vigil never fetches a URL itself: a location is
recorded, never followed. A run that calls the fetch tool itself sees the
package's name, mime type and size, never its bytes.

## When an act ends

A proposal of a kind with an undo verb may carry an end time: `until`, an ISO
8601 time (UTC when it has no offset), on `create_approval_action`. It is kept
on the row's `parameters.until` and shown on the case beside the act. It is
refused on a kind with no undo, or once already past, and the proposal's
answer says the end time the row holds. An ask whose end time passes while it
waits can no longer be approved. Nothing else sets one by default except a
`mark_ip`'s 24 hours, a decoy step's slow and a block naming a weakness; to keep an act longer, propose it again.

Once carried out, the act ends at its end time, undone through the same path
as a person's Unblock, Release or Enable, with the decider `system` and the
reason `ended at <until>`. Closing its case does not end it. What a close does
about containment in force is in [Containment a close leaves](#containment-a-close-leaves).
An act an earlier version marked `parameters.ended` when its case closed still
ends.

A merge is not a close. Merging a case into another moves all its acts that are
not pending, with an end time or not (approved, carried out, failed, an undo,
or an ask already settled), to the surviving case, however they were tied to
the merged case (by the cases they name, or only through their run or
investigation), in place of the merged case and once. They are listed there and
can be released there. Those with an end time end at it; one with none stays in
force until a person releases it, also on a case that is already closed. Acts of
merges made before this stay on the merged-away case.

### Containment a close leaves

An act is *answered for* when a person is named in `parameters.responsible`
(`who`, `set_by`, `at`) with a review date, or a person answered **Keep** to its
review (`parameters.review_answers`). The `review_at` stamped when it was carried
out never counts. The check a close asks (`core/cases/close_check.py`) lists, as
kind `containment`, each act in force that no other open case also names:

- **With no end time:** unless it is answered for.
- **With an end time:** never for an attack (`attack_confirmed`, `attack_blocked`,
  `resolved`); otherwise until it has ended, or a person answered it after the
  close began waiting.

An agent's close waits for what is listed. An API token or outside MCP close is
refused only over an act with no end time that is not answered for; one with an
end time, or answered for, does not refuse it. A person's close over an act with
no end time and no one answering for it writes the closer as `responsible` with a
review a week out when they may approve (`ai_decisions.approve`); otherwise the
review is due at once and nobody is named. An API or MCP close that goes through
without concluding an attack puts each act in force that no person has answered
in front of a person at once, timed or not. Needs you lists them as
**Containment to review**; a person keeps, gives an end time or releases.

The daemon looks every minute (`end_acts` in `services/daemon/scheduler.py`).
An act still `requested` waits until it reads done. An undo that fails stays on
the case as failed and is tried again on the next look, then after 2, 4, 8
minutes and so on, never more than an hour apart, until it holds. One refused
because a lift of the act is still open is tried again on the next look. An undo by `system` places no
reversal hold and writes no note: only a person's does.

A person's undo writes its analyst note when the vendor confirms it, never
when it is asked for, held, refused or failed, and a rejected held undo writes
none. The note names the person who asked and when, that the tool reported the
act undone and when Vigil read that, then the act and the person's reason (cut,
and said to be cut, if it does not fit); it is written by Vigil, in the same
transaction that records the confirmation and the original's change, so a
confirmed undo gets one note. Targets that get no note (a network, an unscoped
tool block) get none. The 7-day hold starts when the person decides, and its
reason says what became of the request: confirmed, failed or not confirmed,
and, once the vendor confirms it, that Vigil undid the act later.

## When an act has no recorded outcome

Vigil marks an approved act `running` before it calls the tool, and records the
answer after. If the answer is never recorded (the backend stopped while the call
was out, or the database refused the write) the act would say "Running" for good.

A call the tool does not answer within the act timeout (30 seconds) is the same:
the tool may have isolated the host or disabled the account, so Vigil records no
outcome. The act stays approved with its running mark, which keeps `why:
timed_out`, and reads Running, then Interrupted, like any lost answer; its
`attempt.timed_out` is true and the case's history says the call timed out and
its outcome is not known. This holds for a call a person approved and for one a
run no person started made directly. A refusal, an error and a denial still read
Failed, and so does an undo that times out: an undo is never sent again.

An approved act that is not held and has no recorded outcome 15 minutes after it
was set going reads **Interrupted**. "Set going" is the latest of its start, its
release from a stop and its approval; a release does not restart the clock of an
act that already has an unanswered start. The reading is computed each time the
act is read, from `started_at`, the release time (`parameters.released_at`) and
the approval time, and is never stored: the status stays `approved`, no job marks
anything, and acts already stuck read Interrupted with nothing to do. It is the
`attempt` field of an approval (`GET /api/v1/approvals`, the single read and the
agents' `list_approval_actions` and `get_approval_action`): `interrupted`,
`started`, `set_going_at`, `unanswered_at`, `unanswered_by`, `timed_out`. An undo, a drafted
fix, and a containment Vigil does not send (no tool, or a run's checkpoint,
`carried_by` `nobody` or `run`) never read Interrupted.

- **Started:** an attempt was marked running and has no recorded answer. Vigil
  cannot tell whether it took effect, and running it again may repeat it.
- **Never started:** the act was approved or released and no call was marked.
  Only the missing call is certain.

### Reading an act with no answer (#7355)

The hourly check of confirmed containments (`check_confirmed`) and the 5-minute
read when someone opens the case also read an approved, unheld act whose start has
no recorded answer and that timed out (`timed_out`) or is Interrupted. A fresh
running mark with no reason is never read: that call may still be out. The read is
a lookup of the target through the carrier's own binding, matched **only by the
vendor ID the act was sent with** (`parameters.containment.candidates`, stored
before the call). It never matches by host name, never contains anything, and never
reads an act as released.

- **Shown in place:** the act becomes executed in its done state, with
  `execution_result.found_in_place` (`at`) and a timeline entry
  (`containment_found_in_place`). It reads In force with words saying a reading
  found it and **Vigil can't tell whose call did it**. So Vigil never ends it: it is
  not released at its end time, and it does not hold a close or count as carried
  out by Vigil. The unanswered start is cleared, so it leaves Needs you. It then
  follows the usual hourly check, and is found released outside if it later goes.
- **Not in place, an unclear answer, or another record:** nothing changes. It stays
  Interrupted with Run again.
- **The tool can't be reached:** nothing changes, and the case says it couldn't be
  checked since then, and why (`unreachable_since`, `unreachable_why`).
- A Run again or a late answer that lands first wins: the reading is dropped.

Which can be read this way (`attempt.read_back`): Microsoft Defender `mde_isolate`
(`mde_find_machine`, `machine_id`), Carbon Black `cb_quarantine`
(`cb_search_device`, `device_id`) and Entra `aad_disable_user` (`aad_get_account`,
`id`). Not: agentgateway (its `hold` key arrives only in the answer), Cloudflare,
Palo Alto and Entra `aad_revoke_grant` (keyless, no read). Those read can't tell.

**Run again** is offered to whoever may decide the act. It goes through the
approval route, so four-eyes, a stop's hold and the end-time check apply as for a
failed act, and it sends the call to the target already approved. Two people
pressing it together send one call. If the new attempt fails, the act reads
Failed, and the page still says the earlier attempt has no recorded answer. That
statement is cleared only when the tool confirms a later attempt done;
`requested` does not clear it.

**Releasing a stop** sends an act that was never started, as before. It never
sends an act with an unanswered start: the act is un-held and goes back to
Interrupted (or Running, within its 15 minutes), and the release answer lists each
act as sent or not sent with the reason. Settings and the case page say so before
the release. Rejecting such an act is still possible; the host or account note
says an earlier attempt, set going at a time, may have reached the tool.

The case's history keeps every attempt: when each was set going and by whom, that
no answer was recorded, who ran it again and when, and the outcome.

## When an act is done

A carrier's `act_state` reads the act's answer. Only an answer of `requested`
is read again: once just after the act, then whenever the row is read, at most
every ten seconds, until it reads something else. How it is read again depends
on the carrier:

- **With `state_read`**, that tool is called with its `arg` set to the act
  answer's field of the same name, and `read_state` reads its answer. Defender
  ships one: it reads the machine action's status again with
  `mde_get_machine_action` on the act's `action_id`. agentgateway ships one
  too: its block always answers `requested` with a `hold`, and
  `agw_read_block` on that hold reads `blocked` once the controller has
  accepted and attached the policy at the current generation, or `failed`
  when it rejected it.
- **With no `state_read` but a `lookup`**, the lookup is called for the target
  and the record with the act's vendor ID is read with `state` until it reads
  the act's done word (for an undo, the lookup's word once undone). Carbon
  Black and Entra ID ship this way; both acts always answer `requested`, so
  the lookup alone says when they hold.
- **With neither**, the act's own answer is final and nothing reads it again.
  Cloudflare WAF, Gateway and Access, and Palo Alto ship this way: their
  readings answer only done or `failed`.

The API also re-reads every `requested` row whose carrier has a `state_read` or
a `lookup` every thirty seconds on its own (`services/api/requested_reread.py`),
so a row reaches its done state with nobody viewing the queue. A confirmed
receipt can let a held blocked attempt close: a `blocked_attempt` run that
proposed only `revoke_session` or `disable_user` is left open while its asks
are pending, and once every ask it filed, joined or matched reads done (and not
undone), no other response work is left on the case, no newer run has completed
on it and the workflow's ceiling still allows the close, the case closes as
`resolved` on the run's behalf.

### Read again once confirmed (#7014)

A confirmed act (executed, in its done state) with a `lookup` and `state`, or a
`state_read`, is also read from its tool, with no setting: by the daemon about
once an hour, and when someone opens its case if the last check is over five
minutes old. Reads only: nothing is contained again, and a stop does not stop it.
Only an answer that states the target's state now counts, matched by the vendor's
own ID. A lookup is read before a `state_read`, because Defender's action status
stays `Succeeded` after a release. A record whose state is not the done word is
**released** (a `requested` word, no record, or a record that states nothing is
can't tell, never released). A `state_read` that reads `gone` (agentgateway says so
for a hold its policy no longer has) is the tool no longer having it, by its ID.

When a release is not Vigil's own, the act reads no longer in force, "released
outside Vigil", and stays so whatever a later check finds. It is never released at
its end time or its case's close. Needs you lists one "Released outside Vigil"
item, with Leave it released (a reason is required) and Contain it again (a
proposal, through every gate a proposal meets). The item ends when the target is
contained again by any action, or a person leaves it released. An unreachable tool
leaves the last answer standing and the case says it couldn't be checked since, and
why; it is not an item. The case's Record gets one entry per change: no longer in
force, in force again, checks failing, checks working again.

## Already in force

Before a run's proposal is filed, each connected lookup that reads the act's
state is asked whether the target is already in it: a carrier's lookup, and a
read-only state lookup in `core/integrations/state_reads.yaml` on a server
that carries none of the act (Falcon's host search, for `isolate_host`). When
every record found reads as done, nothing is filed and the case notes what the
vendor reported; when any record is not done, or a lookup can't tell, the
proposal is filed for a person.

A state lookup takes the same reading as a carrier. Its `template` fills the
lookup argument with the target quoted, as in
`hostname:'{target}'`. Falcon matches the name exactly: a short name against
a host Falcon knows by its full name finds nothing, and the proposal is filed.
A state lookup is never called to act.

## A drafted fix

`open_fix` (#6587) proposes the fix for a cloud misconfiguration on the
resource's `arn:` Entity Key. It has no carrier and no done state: Vigil opens
a pull request or a ticket, and merging stays with the customer's change
process. It is filed only through `create_approval_action`, with `fix`:
`{control_id, resource_type, files: [{path, contents}], text, depends_on,
not_read}`. Before the row is filed, every file's contents, the text and each
line that reaches the PR or ticket are checked against the credential shapes
in `core/telemetry_sanitizer.py` (`SECRET_SHAPES`); a match refuses the draft
and asks for the secret store's path instead. A file under `.github/` is
refused: a workflow would run on the branch before anyone merges.

The repository comes from the site, never the agent: a `repositories` entry
(`name`, `git_url`, `selectors`, optional `subdirectory` and
`github_enterprise`) whose selectors match the key. Two matching refuse the
draft and name both. Once approved, the fix opens on branch
`vigil/fix-<action id>`, one commit per file, with a body that lists what
depends on the resource and what was not read. With no repository, only a text
step, or a host that is neither github.com nor marked Enterprise, it opens a
Jira issue in the project of the case's `jira` link instead; it never becomes
the case's own link. With no link, the text stays on the row and the case says
so. The PR URL or issue key is in `execution_result`. A repository the site no
longer declares as drafted fails the fix, and a draft already on the default
branch opens no PR.

The act is reversible. A run no person started has it released only when the
ceiling lets it take a reversible act, four-eyes is off, the ARN names no
crown jewel, no person rejected a fix on that key in the last seven days, and
the workflow's cap, its bar and the hourly cap allow it. A failed fix may be
approved again.

### Confirming a fix

The daemon's `fix_confirm` task (#6589) reads each delivered fix hourly until
it has a final outcome. A PR is read on the repository the site declares now;
a repository it no longer declares is not asked, and the row says why. A PR
closed unmerged is **rejected**, with its last comment as the reason. A ticket
resolved Fixed or Done counts as merged; any other resolution is **rejected**
with that name. After the merge (or at once for a fix already on the default
branch) the one control is read on the resource in Security Hub, filtered to
that control so it is never lost past the top ten, suppressed findings
included: no failing finding is **cleared**;
failing again on a later read is **reopened**. Reading stops 14 days after the
merge; a control still failing then is left as `last_read: failing`, with no
outcome. A Security Hub read that fails is no outcome: the row keeps the
reason and the next tick reads it again, as does a PR or ticket read that
fails. Each outcome is in
`parameters.fix_outcome` (`outcome, reason, at, merged_at, last_read, final`)
and on the case as `fix_cleared`, `fix_reopened` or `fix_rejected`.
`list_approval_actions(control_id=...)` returns past fixes for a control with
their outcomes.

### A weakness's fix

An `open_fix` that names a stored weakness (`weakness`, #7383) is the fix for
it: its target is the weakness's target, a host or an `agent:` key, matched to
one declared repository through `core.site.repositories_for` (a host as its
`host:` key). Its `fix` has files or text, `depends_on` and `not_read`, and no
control, tool or resource type, so no posture tool is asked; the secret check
and the one-repository rule hold as for a cloud fix. The row's top-level
`parameters.weakness` names the weakness; the idempotency key is one per
weakness. `fix_confirm` reads its PR or ticket as above, and a merged PR (or a
ticket resolved Fixed or Done) is **fixed**, final, with no control read; the
case shows `fix_fixed`. The weakness then reads `fixed`, with the act as its
source, and is tested again ([Weakness tests](emulators.md#testing-a-weakness-again)).
`list_approval_actions(weakness=...)` returns the blocks and fixes proposed for
a weakness, each with its `outcome` once tested again.

## Changes

This form changes only by addition: a field is never removed or given a new
meaning, so a carrier declared today keeps working.
