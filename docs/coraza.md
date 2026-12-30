# Coraza: blocking one request rule on one host

Vigil can switch **one** SecLang rule from observe to block for **one** host
on a [Caddy](https://caddyserver.com) edge that runs the
[coraza-caddy](https://github.com/corazawaf/coraza-caddy) module, and switch
it back. It does it by appending one marked directive to that host's own
`waf` handler through Caddy's admin API:

```
# vigil:block-request host=shop.test rule=90001 at=2026-12-30T03:10:00Z note=Vigil <action id>: Block request
SecRuleUpdateActionById 90001 "deny,status:403"
```

Unblock removes those two lines and nothing else, so the rule observes again.
Vigil ships no WAF and no rule set, writes no file on the edge host, and never
edits, copies or removes a directive or a rule it did not mark. No connection
leaves the site: Vigil talks only to the edge's admin API, and the edge posts
its matches only to Vigil.

The server is in-repo (`core/integrations/coraza/`), started by Vigil's MCP
runner over stdio, with its connection entered in Settings → Integrations →
**Coraza**. It carries the rule shape of the `block_request` act
([acts.md](acts.md#carrying-block_request-on-a-rule)): a run or a person
proposes it on `<host>@<rule id>`, and once approved, or released by the
ceiling once the rule has earned block, Vigil writes the directive; the case
reads *blocked*, and Unblock removes it. Its tools are also callable from
chat like any other MCP tool, gated by their classes.

**Pinned versions: Caddy v2.11.9, coraza-caddy v2.7.1, Coraza v3.9.0.** The
facts below were measured on that build:

```dockerfile
FROM caddy:2.11.9-builder AS build
RUN xcaddy build v2.11.9 \
    --with github.com/corazawaf/coraza-caddy/v2@v2.7.1 \
    --with github.com/corazawaf/coraza/v3@v3.9.0
FROM caddy:2.11.9
COPY --from=build /usr/bin/caddy /usr/bin/caddy
```

## What it writes, and when it refuses

`coraza_block_request(host, rule_id, note)`:

1. reads the running config (`GET /config/`) and its `Etag`;
2. finds the top-level route whose host matcher names the host, and the
   `waf` handlers under it;
3. finds the one handler whose `directives` define the rule, in `pass`;
4. appends the mark and the directive to the end of that handler's
   `directives` (`PATCH` on that path, `If-Match` the `Etag` it read);
5. reads the config again and answers **blocked** only when the running
   config holds the pair.

The directive goes last, after the rule it updates, as SecLang needs. Asked
again while the pair is in place, it writes nothing and answers blocked. A
write reloads Caddy's whole config before it answers, so it is given 15 s.
When Caddy took the write but did not answer it, or the read after it, in
time, the answer is **requested**, and Vigil's state read decides it: the
case reads *blocked* once the read finds the pair.

It is refused, and nothing written, when:

- no route names the host, or more than one does;
- the route's matchers name other hosts too (`a.test, b.test { ... }`): the
  directive would block on both;
- no `waf` handler on that route defines the rule in its `directives`. A rule
  from an `include` file, or from `load_owasp_crs`, is not readable through
  the admin API, so it cannot be checked and is refused. Coraza only warns on
  an id `SecRuleUpdateActionById` does not know, so the carrier checks for
  itself;
- the rule is defined twice, or acts with anything but `pass`;
- a deny there might block nothing: the handler's last `SecRuleEngine` is not
  `On` (`DetectionOnly` only logs), or it has an `Include` and no
  `SecRuleEngine On` after the last one (Coraza's recommended file sets
  `DetectionOnly`), or it uses coraza-caddy's deprecated `include` list, whose
  files load after the directives. With no setting and no include, Coraza is
  On;
- the handler's directives already change or may remove the rule:
  `SecRuleUpdateActionById`, `SecRuleUpdateTargetById` or `SecRuleRemoveById`
  naming its id (or a range holding it), or any `SecRuleRemoveByTag` or
  `SecRuleRemoveByMsg`;
- the directives end in a `\` line continuation, which would join Vigil's
  line to that directive;
- Caddy's config changed since it was read: Caddy answers 412, which is the
  answer. It is never retried.

`coraza_unblock_request(host, rule_id, note)` reads the config, finds Vigil's
mark for that host and rule (the comment line, then exactly that directive)
in a `waf` handler of a route naming the host, and removes only those two
lines, on the `Etag` it read. It answers **unblocked**, with
`directive_present: false` when the pair was already gone. It needs nothing
from the block's answer, so the binding has no `undo_from`.

`coraza_read_block(directive)` takes `<host>@<rule id>` as the block answered
it, and reads **blocked** while the pair is in the running config and
**gone** once it is not.

**A reload drops the directive.** The admin API changes the running config
only: `caddy reload` from the Caddyfile, or a restart without `--resume`,
loads the Caddyfile again, without the pair. The rule observes again, and the
next read answers *gone*; Vigil's record then says it can't tell whether the
act is in force, rather than *blocked*, and the rule's record on Detections →
Rules ends that enforcement at the read (*gone since*, with how long it was in
force) until a later read finds it blocked again. Vigil never writes it back. Propose
the act again if it is still needed, or add the directive to the Caddyfile
yourself to keep it.

## Tools

| Tool | Class | Answers |
|---|---|---|
| `coraza_block_request` (`host`, `rule_id`, `note`) | irreversible | `blocked`, with `directive` (`<host>@<rule id>`) and `handler` (its config path); `requested` when the write was not answered in time; or `failed` with the refusal |
| `coraza_unblock_request` (`host`, `rule_id`, `note`) | irreversible | `unblocked`, with `directive_present`, or `failed` |
| `coraza_read_block` (`directive`) | read_unverified | `blocked` or `gone`, or `failed` when Caddy cannot be read |

The classes are seeded by schema revision `0232_coraza_classes`.

## Setup on the edge

### Observe: the rule on the host's own site block

Each host Vigil may block on gets a site block of its own, and the rules
Vigil observes go in a `coraza_waf` of their own, first in the site block,
inline in `directives`, each with `pass,log,auditlog`. Your own rules and the
Core Rule Set stay in a second `coraza_waf` with your own audit settings:

```caddyfile
{
	admin 10.0.5.10:2019        # a network only Vigil reaches
	order coraza_waf first
}

shop.test {
	route {
		# The rules Vigil observes, and their audit posts to Vigil.
		coraza_waf {
			directives `
				SecRuleEngine On
				SecAuditEngine RelevantOnly
				SecAuditLogFormat JSON
				SecAuditLogType HTTPS
				SecAuditLogParts ABKZ
				SecAuditLog http://vigil-daemon:8081/ingest/http-push-coraza/<secret>
				SecRule ARGS:q "@contains attack" "id:90001,phase:1,pass,log,auditlog,msg:'probe q=attack'"
			`
		}
		# Your own rules.
		coraza_waf {
			load_owasp_crs
			directives `
				Include @coraza.conf-recommended
				Include @crs-setup.conf.example
				Include @owasp_crs/*.conf
				SecRuleEngine On
			`
		}
		reverse_proxy app:8080
	}
}
```

- **Why a handler of its own.** Coraza lists every matched rule that logs in
  a transaction's audit record, `noauditlog` ones included (measured). In one
  handler with the Core Rule Set, a request your rules also matched would post
  their ids beside the observed one, and `messages.0` might name theirs. In
  its own handler, a post names only the observed rules.
- **One observed rule per host, where you can.** Two observed rules in the
  same handler that match the same request post one record listing both, and
  the finding names the first in rule order.
- A Vigil copy is deployed by your own pipeline from the SecLang rule repo
  ([runtime-sensors.md](runtime-sensors.md#request-rules-seclang)); paste it
  into the observed handler's `directives`.

### Matches to Vigil: an `http-push-coraza` source

Declare the push source from
[`examples/http-push/http-push-coraza.md`](examples/http-push/http-push-coraza.md),
set its secret in Settings → Integrations → HTTP Push → Configure, and point
`SecAuditLog` at it as above (the secret in the URL: Coraza's HTTPS writer
sends no header). Each post is one JSON object:

```json
{"transaction": {"id": "evMcopRSgwwNaXFE", "client_ip": "172.18.0.4",
  "server_id": "shop.test", "request": {"uri": "/?q=attack", ...}, ...},
 "messages": [{"message": "probe q=attack",
   "data": {"id": 90001, "msg": "probe q=attack", "raw": "SecRule ARGS:q ...", ...}}]}
```

- `SecAuditLogParts` must hold **K**: without it `messages[].data` is `null`
  and the rule id is only inside the free text of `error_message`.
- `SecAuditEngine RelevantOnly` posts only a transaction an `auditlog` rule
  matched (or one whose status `SecAuditLogRelevantStatus` names). `log`
  alone also audits: Vigil's copy 90001, `pass,log` as the lint asks, posted
  each match. A blocked request posts too, still naming the rule.
- The HTTPS writer posts this JSON whatever `SecAuditLogFormat` says
  (measured with `OCSF`, `JSONLegacy` and `Native`).
- `transaction.server_id` is the host the request named, without a port.

The map takes `messages.0.data.id` as `rule_path`, so a finding resolves to
the rule ([runtime-sensors.md](runtime-sensors.md#request-rules-seclang)):
in shadow it is stored and counted, live it is triaged, and a step of a bound
test tool or emulator on a listed target that the rule matched proves it.

### Settings

| Field | |
|---|---|
| Caddy Admin URL | The admin endpoint, e.g. `http://10.0.5.10:2019` |
| Verify SSL, CA Certificate Path | For an `https://` admin endpoint: its CA PEM, mounted into the backend and runner containers |
| Client Certificate Path, Client Key Path | The certificate Vigil presents to Caddy's remote admin |

There is no token: **Caddy's admin endpoint has no authentication of its
own.** Whoever reaches it can replace the whole config. Put it on a network
only Vigil reaches, or use Caddy's remote admin
(`admin { remote { listen :2021; access_control { public_keys <vigil cert> } } }`),
which accepts only the client certificates it lists, and give Vigil that
certificate.

**Test** reads the running config and names the hosts Vigil can block on:
each route serving one host alone that holds a `waf` handler. It fails when
the admin API cannot be reached or sends no `Etag`.

### Reaching the admin API

The tools run in the MCP runner; **Test** runs in the backend, so both need a
route to the admin endpoint. The runner refuses private addresses by default:

- **Compose**, with the egress filter on (`MCP_RUNNER_EGRESS_FILTER=1`, the
  shipped default): add the edge's host or address to
  `MCP_RUNNER_EGRESS_ALLOW`.
- **Helm**: admit it in `mcpRunner.networkPolicy.extraEgress`.

## Measured on the pinned build

On a container network with no outbound route, the Caddyfile above (with a
stand-in `respond` upstream) for `shop.test`, the same observed rule on a
second site block `shop2.test`, and one site block serving `a.test, b.test`:

- **The Caddyfile adapts** each site block to one top-level route with a
  `host` matcher, and each `coraza_waf` to a `waf` handler holding
  `directives`, `include`, `load_owasp_crs` and `tx_id_req_header`.
- **`GET /config/` sends an `Etag`**, `"/config/ <hash>"`. A `PATCH` on a
  handler's `directives` with that `Etag` as `If-Match` loads; the same
  `PATCH` again answers `412 Precondition Failed`.
- **`SecRuleUpdateActionById 90001 "deny,status:403"` switches the `pass`
  rule to deny.** A matching request to `shop.test` gets 403, and Caddy logs
  `rule_id 90001, action deny`. A request that does not match passes, and the
  same match on `shop2.test` still passes and posts, observed only.
- **An unknown id is only a warning.** A `SecRuleUpdateActionById 99999`
  for no loaded rule loads (200) and logs `SecRuleUpdateActionById: rule not
  found, skipping`; hence the carrier's own check.
- **`Include @coraza.conf-recommended` leaves a deny inert.** With that
  include and no `SecRuleEngine On` after it, the same directive loads and the
  matching request still gets 200: the file sets `DetectionOnly`.
- **Removing the pair** returns the rule to observe: the matching request
  gets 200 and posts again, and the handler's directives are byte-identical
  to what the Caddyfile adapts to.
- **`caddy reload` from the Caddyfile** drops the pair from the running
  config.
- **The audit record** is as above: with part K, `messages[].data.id` is the
  rule id as a number; without it, `data` is `null`. A second rule in the same
  handler with `log,noauditlog` was listed beside the observed one; a rule in
  the site's own second handler was not.
