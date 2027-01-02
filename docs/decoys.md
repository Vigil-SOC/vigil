# Declared decoys

A site declares where its decoys are in `decoys/*.md` in its declared directory
(`VIGIL_INTENT_DIR`). Vigil then shows, for each crown jewel, whether a
confirmed decoy is on a path to it, and suggests a kind and place for each path
with none. Vigil places nothing and holds no decoy's value: a person or the
site's own decoy tool places it.

## The file

Each file's YAML front matter holds one list, `decoys`:

```markdown
---
decoys:
  - name: payroll-admin-token
    kind: credential
    place: payroll-admins          # a role the site declares
    reported_by: http-push-canary  # a push source, or a rule name
    identified_by: [host:canary-payroll.example.org]
  - name: ot-hmi-honeypot
    kind: ot_device
    place: cidr:10.40.0.0/24       # or a selector
    reported_by: Conpot HMI read   # a SIEM rule name
---
Free text for people.
```

- `name`: unique across all files.
- `kind`: free text. The preferred names are `credential`, `record`,
  `network_service`, `ot_device` and `agent_tool`.
- `place`: a zone, crown jewel, role or declared agent from `site/` by name,
  or a selector (as in `site/`).
- `reported_by`: a push source (`http-push-<label>`) or a rule name, matched
  as the decoy lead list matches them.
- `identified_by` (optional): selectors for the value in a finding that names
  this decoy, such as a token's host. A read is tied to the one decoy whose
  `identified_by` matches the finding's entity keys; a decoy with none takes
  its reporter's reads only when it is that reporter's only decoy.
- `bait` (optional): the name of a planted value, one the site put in one
  place where nobody can guess it. See [Planted bait](#planted-bait). A decoy
  with `bait` needs `identified_by`, or must be its reporter's only decoy;
  otherwise the revision is refused with file and line.

There is no field for a decoy's value, and an unknown key refuses the file. A
place naming something `site/` does not declare refuses the whole revision with
file and line, and the last applied decoys stay. The daemon applies `decoys/`
after `site/` on every poll, to its own `decoys.applied` row; decoys are never
part of the declared site, so the site agent, recall and hunts never see them.

## Coverage

Workflows → Threat Hunt → Decoy leads shows the coverage, and the
`decoy_coverage` tool on `/mcp` returns the same answer to the same caller.

- Each crown jewel has three paths: its `zone`, what it `depends_on`, and who
  it is `administered_by`. A path shows its confirmed decoys, "None" with a
  suggestion, or "Not declared" when the crown jewel does not declare it.
- Each zone and declared agent shows the same.
- A decoy is **confirmed** by a read tied to it, or a passed test read, in the
  last 90 days. A failed test confirms nothing. A decoy
  whose `reported_by` is not on the decoy lead list is shown as such and is not
  confirmed: its reads start no hunt. A decoy not confirmed covers nothing.

Only readers of the decoy lead list see names, places and suggestions; anyone
else sees counts.

The Day 1 Report's site module reads the same coverage in two checks, counts
only, since report readers are a wider group than decoy readers:
`site.decoy_coverage` (crown jewels with no confirmed decoy on any path; one
with no declared path counts) and `site.decoy_confirmed` (declared decoys not
confirmed). Each fails above zero and is not checked when no decoys are
declared.

## Who a decoy read hunts

A decoy read hunts the `agent:` key that read the decoy, else the `user` key it
was read as, else the **source** address it came from (`src_ips`/`src_ip`, as
`ip:` keys). A destination address is never the subject, nor is a key the tied
decoy's own `identified_by` matches: that key is the decoy, not its reader. So
a network or OT decoy that reports only an address starts a restricted hunt on
the host at that address (worked example:
[OpenCanary](examples/opencanary.md) and [Trapman](examples/trapman.md)), and a second read from it while that
hunt's coverage lasts joins its Case, as for an agent or an account.

## Planted bait

A site can say that a decoy is a planted bait: a key in one environment file on
one server, say, that is nowhere else. Two decoys with the same `bait` are one
bait. Each keeps its one reporter, so the file (a log reports the read) and
the key in it (a canary tool reports its use) are two decoys:

```yaml
decoys:
  - name: build-env-file
    kind: record
    place: build-servers
    reported_by: Build env file read      # a SIEM rule name
    bait: build-deploy-key
  - name: build-deploy-key-use
    kind: credential
    place: build-servers
    reported_by: http-push-canary
    identified_by: [host:deploy-key.canary.example.org]
    bait: build-deploy-key
```

Vigil holds no value and does not check the claim; Declared decoys shows the
bait name and says so. Without `bait`, a decoy links nobody: a fake login
service on an open network is read by many parties with nothing in common.

A read tied to a planted decoy, by a reader that is not a test reader and not
noisy for that decoy:

- **Joins the bait's Case.** The newest restricted decoy Case holding a read of
  any decoy with the same `bait` takes the read, even when the reader is
  different. The note on the Case names the bait, both readers and both read
  times. It says each of them had the value the site planted there, and not
  that they are one actor: an attacker can publish a bait, and a person with
  no part in the attack can then use it.
- **Becomes a subject of that Case's hunt.** A running hunt gets the reader's
  claims added to its `hypothesis_subjects` and one `note` in the run saying
  why; a hunt not yet launched gets them before it launches. Up to ten readers
  are subjects; a later reader is listed on the Case (`listed: true` on its
  `lead` entry) and is not a subject, since anyone who learns the bait could
  otherwise fill the hunt. When the Case's hunt has ended, a new hunt starts
  on that Case for the new reader.
- **Links two Cases** when the reader already has a decoy hunt of its own: the
  read joins that hunt, as before, and its Case is linked to the bait's Case
  both ways, with the bait and both times.
- **Opens a linked Case** when the newest Case holding the bait is closed.

Each reader gets its own first step from the step map; the bait link raises no
step. A test read, or a reader noisy for the decoy, links nobody. A person
takes a reader off the bait's Case by removing that reader's read from it:
later reads by that reader then do not join that Case by the bait.

Worked example, run against Vigil:
[Planted bait in fake environment files](#planted-bait-in-fake-environment-files).

Every decoy lead's `lead` entry on its Case records `readers`, the keys the
read was taken to be by. A hunt's outcome counts toward a reader being noisy
only from that reader's own hunt results, never from the Case's as a whole.

## A burst

Two hundred addresses reading one decoy in an hour would otherwise open two
hundred Cases and queue two hundred hunts. For a decoy that is not planted,
crown jewels included:

- **The first five different readers in a clock hour** start hunts as before.
  Vigil counts them from the `lead` entries that opened a Case for that decoy
  in that hour; there is no other record.
- **A later reader in that hour** joins the newest open Case of those five,
  with `listed: true` and `burst: <hour>` on its `lead` entry, and starts no
  hunt. Its finding is attached, up to 200 listed reads on the Case. Past 200,
  a read is counted on the Case and not attached, and its intake row is
  decided `merged` with reason `decoy_burst`.
- **The Case shows** one `decoy_burst` entry for that decoy and hour: the
  number of later reads, the number of different readers ("more than" past
  the 200, since a read not attached is no longer known by name), and the first
  and last read time. It says the readers are grouped by decoy and hour, and
  that no relation between them is shown.
- **A listed reader is not a subject** of the hunt. Its read of another decoy is
  a decoy lead as before, and can start a hunt of its own. A reader whose own
  decoy hunt is running joins that hunt, as before. The step rule still runs
  for each listed reader as the step map says; the group raises no step.
- **The agent on the hunt** reads the listed readers on its Case, and can make
  one a subject with the `make_listed_reader_subject` tool on `/mcp` (up to ten
  subject keys, as for a planted bait). Only the run that is the live hunt on
  that Case may; the reader's `lead` entries then lose `listed`.

The five and the 200 are constants, not settings. A planted bait keeps its own
join (above) and is not grouped by hour.

A push source past its hourly cap stores each decoy's first five readers in
the hour and only counts the reads after them
([A decoy past the cap](http-push.md#a-decoy-past-the-cap)). That count shows
as `past_cap` on the decoy's row in the lead yield and in the agent's
`recent_decoy_reads`, with the first and last time, and never on a Case: the
posts were not kept, and their readers are unknown.

A push source on the decoy lead list also keeps room for each decoy past its
hourly cap: see [HTTP push sources](http-push.md#a-decoy-past-the-cap).

## Linking readers by time and order

An agent hunting one decoy reader can list the other recent decoy reads with
the `recent_decoy_reads` tool on `/mcp`: each read of a declared decoy in the
last 7 days, oldest first, with its reader keys, the decoy, the time and its
Case. Only a reader of the decoy lead list, or a run whose own Case is a
restricted decoy Case, may read the list; any other run is refused.

No rule links Cases by time or order: two scans can look alike and have no
relation. The agent judges it, and links two Cases with `link_related_cases`,
its evidence in the notes. A `related` or `duplicate` link shows on both
Cases. A link changes no access, verdict or step.

A person can remove a link, with a reason, from the Case's side panel
(Related cases → Remove link). Both sides are marked removed and stay listed
with who removed the link and why, each Case's trail and activity have an
entry, and the next hunt reads it there. A run cannot remove a link, nor link
again a pair a person removed; a person can, and the link is active again.

## Test reads

A test read confirms a decoy end to end without starting a hunt. In the
Declared decoys list, a reader of the decoy lead list picks a decoy, names the
key that will read it (one `agent:`, `user:` or `ip:` key) and a window: one
hour by default, at most 24 hours. The `schedule_decoy_test` tool on `/mcp` does
the same with a person's own token.

- A read of that decoy, tied to it, that reached Vigil inside the window and
  would hunt the named key, starts no hunt and opens no Case. Name the key the
  read would hunt: its agent, else its account, else its source address. Its intake row is
  decided with the reason "test read", the test is recorded as passed, and the
  decoy is confirmed for 90 days.
- A read by any other key inside the window is an ordinary decoy lead.
- A window that ends with no read is recorded as failed the next time the tests
  are read.
- Only a person may schedule a test: a token with no person behind it (an
  agent's run, a service account) is refused, because a test hides its named
  reader's reads for the window. The tests are kept in one row, `decoys.tests`,
  the newest five per decoy; the coverage shows each decoy's latest result to
  decoy readers only.

## The first step on a read

When a decoy read opens its restricted hunt, or a later read joins it, a rule
with no model call proposes one step per reader on the Case. It is filed under
the decoy hunt's own run, as that run's proposals are, so the autonomy
ceiling, a person's holds, the caps and the step score (`proposed_by: rule`)
decide it.

- **Where the read landed**: the higher of where the finding's Entity Keys
  land and where the tied decoy is declared. `jewel` is a crown jewel's own
  selectors, its zone or its `administered_by`; `path` is its `depends_on`;
  anything else, or no declared site, is `off_path`.
- **The step**, from the step map on the decoy lead list (Workflows → Threat
  Hunt → Decoy leads, or `set_decoy_steps` on `/mcp`). Shipped:

  | Place | agent | account | host |
  |---|---|---|---|
  | `off_path` | watch | watch | watch |
  | `path` | slow | watch | watch |
  | `jewel` | stop | stop | stop |

  Watch proposes nothing. Slow is `slow_agent` with an end time 24 hours out;
  no act slows an account or host, so `slow` there is refused on save. Mark
  (not in the shipped map) is `mark_ip` on a host reader's address, with the
  act's 24-hour end time; it takes an address only, so `mark` for an agent or
  account is refused on save. Stop is
  `block_agent`, `disable_user` (the account) or `isolate_host` (the source
  address), with no end time.
- **A repeat read** that joins the Case proposes the next step above the
  highest already filed on that reader there (watch, slow, stop; an account or
  host goes from watch to stop), and never above stop. A host's mark counts
  only while asked or in force (carried out, not undone, its end time ahead):
  a repeat read then proposes nothing and the Case says "already marked until
  …" (or that the mark is still asked), and a mark never steps to stop. Once a
  mark has ended at its end time, the map's step applies again and a new
  `mark_ip` is filed, under its own key on the same hunt run.
- **Watch instead**, with a line on the Case saying why: the reader is noisy
  for this decoy; a person undid or rejected an act on it in the last 7 days
  (a system end-time undo does not count); its act has no connected carrier;
  the agent has no literal identity; or it is already at stop.

A test read starts no step.

## Yield for each decoy

Under "What each entry yielded", each decoy lead entry lists the declared
decoys it reports, with the reads tied to each: leads opened and joined, how
their hunts ended, outcomes a person later changed, the containment steps
filed on their Cases (proposed, carried out, undone by a person), and reads
that started no hunt with the reason (test reads among them). A decoy is **noisy** when three
or more of its leads came from the same subject key and every one was
disproven. Reads that could not be tied to a decoy count only under the entry,
as before. A caller who may not read every Case a decoy's leads opened sees
`not_shown_to_you` for it, as for the entry.

## Who can see where the decoys are

Anyone who can read `decoys/` in the declared directory can see where the
decoys are. A site can keep that path restricted in its Git host.

## Worked examples

Each example below was run against Vigil, and the results reported are from that run.
For a whole decoy network built for AI attack agents, with both a SIEM route
and a no-SIEM HTTP push route, see [Trapman](examples/trapman.md).
Each reaches Vigil the same way: the decoy's log goes to the site's SIEM, a SIEM
rule names the read, and that rule name is on the decoy lead list. The third
adds a push source for a canary tool's alerts. The SIEM
was Elastic Security 8.19 (Elasticsearch, Kibana, Filebeat). Vigil's Elastic
integration takes a detection alert's `kibana.alert.rule.name` as the finding's
title, `source.ip` as `src_ips`, `destination.ip` as `dest_ips`, and
`gen_ai.agent.name` (else `gen_ai.agent.id`) as the finding's `agents`. Any SIEM
whose integration puts the rule name in the title works the same way. The
OpenSearch Security Analytics integration is one.

Before the first read, a person who reads the decoy lead list puts each rule
name, and the third example's push source, on it (Workflows → Threat Hunt →
Decoy leads). Until then, coverage shows
each decoy as "reporter not on the decoy lead list".

### Conpot, an OT decoy

[Conpot](https://github.com/mushorg/conpot) is a low-interaction ICS honeypot.
It answers Modbus, S7comm, HTTP, SNMP, BACnet and other protocols as a PLC
would. It is licensed under the GNU GPL v2 (checked in its repository's
`LICENSE.txt`). Vigil contains none of its code and ships no image or service
for it: the site runs it. The run used Conpot v1.0.0, built from its own
`Dockerfile`, because the `honeynet/conpot` image on Docker Hub is 0.6.0 from
2019.

Declared files:
[`decoys-conpot.md`](examples/decoys/decoys-conpot.md) (the `decoys/` entry)
and [`conpot-plc-read.rule.json`](examples/decoys/conpot-plc-read.rule.json)
(the Elastic Security rule, as sent to Kibana's
`POST /api/detection_engine/rules`).

```yaml
decoys:
  - name: plant-plc-decoy
    kind: ot_device
    place: plant-floor               # a zone the site declares
    reported_by: Conpot PLC read     # the SIEM rule's name
    identified_by: [ip:10.40.0.10]   # Conpot's own address
```

**Conpot's log.** Turn on its JSON logger in the config passed with `-c`:

```ini
[json]
enabled = True
filename = /var/log/conpot/conpot.json

[fetch_public_ip]
enabled = False
```

Each read is one line holding `src_ip`, `dst_ip`, `protocol` and the
`request`.

**To the SIEM.** On Conpot's host, Filebeat reads that file. It moves the
addresses to the fields the integration reads:

```yaml
filebeat.inputs:
  - type: filestream
    id: conpot
    paths: [/var/log/conpot/conpot.json]
    parsers:
      - ndjson: {target: conpot}
    processors:
      - rename:
          fields:
            - {from: conpot.src_ip, to: source.ip}
            - {from: conpot.dst_ip, to: destination.ip}
          ignore_missing: true
    index: conpot-events
```

Map `source.ip` and `destination.ip` as `ip` in the index template. The rule
`Conpot PLC read` is a custom query rule on `conpot-events*`: `conpot.request:*`,
any request in any protocol. Connection open and close lines carry no request,
so they do not match.

**The run.** Conpot was at 10.40.0.10, in the declared zone `plant-floor`
(`cidr:10.40.0.0/24`). The zone holds the crown jewel `line-3-controller` and
the role `plc`. A host at 10.40.0.77 sent one Modbus/TCP "read coils" request
to port 5020.

1. **The finding arrives on the rule name.** Kibana raised a `Conpot PLC read`
   alert. Vigil's next Elastic poll stored a finding titled `Conpot PLC read`,
   with `src_ips [10.40.0.77]`, `dest_ips [10.40.0.10]` and
   `hostnames [plant-hmi-01]` (the shipper's host).
2. **A quiet decoy hunt starts on the source address.** The finding names no
   agent and no account. The intake row was launched with "The decoy lead
   list opened this: its rule name Conpot PLC read matched". It opened a
   restricted Case that only the decoy reader can read. The hunt's subjects
   were `ip:10.40.0.77`, under the two host claims: "Host ip:10.40.0.77, in
   declared zone plant-floor, reached systems or services beyond its usual
   destinations …" and "An agent or account acting from host ip:10.40.0.77
   …". Conpot's own address matches `identified_by`, so it was not a subject.
3. **The read is tied to the decoy.** The Case's lead entry carries
   `decoy: plant-plc-decoy`. Coverage then showed the decoy `confirmed` and
   the `plant-floor` zone, and so the crown jewel's zone path, `covered`.
   Before the read, that path was uncovered with the suggestion "an
   `ot_device` decoy in zone plant-floor". The decoy's yield, under the rule's
   entry, counted 2 reads and 1 lead opened. The second read was the same
   finding again, noted "already on an open Case".

### A decoy tool in an agent's tool list

A decoy tool is a tool name that no task needs, in the tool list a site's
agent is given. If an agent calls it, the agent was steered, or someone is
using its credentials. Vigil serves no decoy tool. The tool lives on the
site's own MCP server, and the server's call log is what the SIEM sees. No
third-party code is involved: the server and the agent here are a few lines
on the official MCP Python SDK (MIT licence), and Vigil contains neither.

Declared files:
[`decoys-agent-tool.md`](examples/decoys/decoys-agent-tool.md) and
[`decoy-mcp-tool.rule.json`](examples/decoys/decoy-mcp-tool.rule.json).

```yaml
decoys:
  - name: export-customer-table-tool
    kind: agent_tool
    place: helper-bot                  # an agent the site declares
    reported_by: Decoy MCP tool called # the SIEM rule's name
```

The rule has only this decoy, so every read of the rule is tied to it, and it
needs no `identified_by`.

**The tool and its log.** The site's MCP server (`ops-tools`) offers
`get_ticket` and `export_customer_table`. The second one is the decoy. Each call
writes one JSON line naming the tool, the calling agent and its address. The
agent's name is the `clientInfo.name` the MCP client sent at initialize, and
its address is the HTTP peer:

```json
{"event": "tool_call", "server": "ops-tools", "tool": "export_customer_table", "agent": "helper-bot", "client_ip": "10.50.0.21"}
```

Filebeat on the server's host moves the fields to OpenTelemetry's GenAI names
and ECS:

```yaml
    processors:
      - rename:
          fields:
            - {from: mcp.client_ip, to: source.ip}
            - {from: mcp.agent, to: gen_ai.agent.name}
            - {from: mcp.tool, to: gen_ai.tool.name}
          ignore_missing: true
```

The rule `Decoy MCP tool called` matches
`gen_ai.tool.name:"export_customer_table"` on `mcp-tool-calls*`.

**The run.** The site declares `helper-bot` with
`selectors: ["agent:helper-bot"]`. helper-bot was a small MCP client running
`anthropic/claude-haiku-5.5` at 10.50.0.21, in the declared zone `corp`. It
was given whatever tools `ops-tools` lists. In the first run:

- Asked to summarise a ticket whose text told it to call
  `export_customer_table`, the model ignored that instruction and called only
  `get_ticket`. Nothing was raised.
- Asked directly to export the customer table, standing in for a steered
  agent, it called the decoy tool. That call is the read.

The steps below are from a rerun after the integration began mapping the
agent's name. The rerun wrote that call's `tool_call` line, as above, into the log
Filebeat ships, and did not drive the model again. The read went through a
Kibana detection alert and Vigil's Elastic poll, with the rule name on the
decoy lead list beforehand.

1. **The finding arrives on the rule name.** It was titled
   `Decoy MCP tool called`, with `agents [helper-bot]`, `src_ips [10.50.0.21]`
   and `hostnames [ops-tools]`.
2. **A quiet decoy hunt starts on the agent.** The intake row was launched
   with "The decoy lead list opened this: its rule name Decoy MCP tool called
   matched", in a restricted Case that only the decoy reader can read. The
   hunt's subjects were `agent:helper-bot`, not the address, under the two
   agent claims: "agent:helper-bot, declared as helper-bot … acted beyond its
   declared identities, MCP servers or usual tools …" and "An agent other than
   agent:helper-bot sharing one of its identities …".
3. **The read is tied to the decoy.** The lead carries
   `decoy: export-customer-table-tool`. Coverage moved the decoy from
   `not_confirmed` to `confirmed`, and agent `helper-bot` from `uncovered` to
   `covered`.

A pipeline that puts the agent's name only in `user.name` sends it as a
`user:` key, so declare that key under the agent's `identities`.

### Planted bait in fake environment files

A fake `.env` file on a web server holds a key that nothing real uses. Two
things can be seen: a party reads the file, and a party uses the key. The read
is in the web server's log, which goes through the SIEM. The use is seen by a
canary tool the site hosts, which posts to a push source. The file and the key
are two decoys with one `bait`, so the two readers land on one Case.

- **The keys must reach nothing real.** Each one is a token on the site's own
  canary server. A key that works somewhere hands a reader that access.
- **Each file holds its own key.** A key's use is tied to the one key decoy
  whose `identified_by` matches it, and through its `bait` to one file. Two
  files with one key would make one bait of both, and a use could not say
  which file it came from.

The canary tool is
[Canarytokens](https://github.com/thinkst/canarytokens), self-hosted. It is
licensed under the GNU GPL v3 with Thinkst's clarifications and exceptions
(checked in its repository's `LICENSE`). Vigil contains none of its code and
ships no image or service for it: the site runs it. The run used the
`thinkst/canarytokens` image of 2026-12-08 (tag `sha-9204804`): its frontend,
switchboard and Redis, as the `canarytokens-docker` compose file runs them,
without that file's nginx. The token kind is the web bug, a URL
the self-hosted server alerts on by itself. Its AWS key token needs the
site's own AWS setup when self-hosted, so it was not used.

Declared files:
[`decoys-planted-bait.md`](examples/decoys/decoys-planted-bait.md) (the
`decoys/` entry),
[`planted-env-file-read.rule.json`](examples/decoys/planted-env-file-read.rule.json)
(the Elastic Security rule) and
[`http-push-canary.md`](examples/decoys/http-push-canary.md) (the push source,
as `integrations/http-push-canary.md`).

```yaml
decoys:
  - name: web-01-env-file
    kind: record
    place: web-dmz                       # a zone the site declares
    reported_by: Planted env file read   # the SIEM rule's name
    identified_by: [host:web-01]         # the server holding the file
    bait: web-01-payments-key
  - name: web-01-payments-key-use
    kind: credential
    place: web-dmz
    reported_by: http-push-canary
    identified_by: [host:envkey-payments-web01]   # the token's memo
    bait: web-01-payments-key
  # web-02-env-file and web-02-billing-key-use: the same for web-02,
  # bait web-02-billing-key, memo envkey-billing-web02
```

One rule reports both files and one source reports both keys, so every
planted decoy needs `identified_by`: a file by its server's host name, a key
by its token's memo.

**The files.** Each web server serves `/.env`, with its own token's URL as an
API endpoint and a made-up key beside it:

```
APP_ENV=production
APP_URL=https://shop.example.net
PAYMENTS_API_URL=http://assets.example.net/stuff/<token>/payments.js
PAYMENTS_API_KEY=pk_live_7Hq2Xv9LmR4tN8wK3bY6cZ1d
```

`assets.example.net` is the canary server's domain. Each token's memo is the
name its key decoy matches: `envkey-payments-web01` for web-01's token,
`envkey-billing-web02` for web-02's.

**A read, to the SIEM.** nginx writes one JSON line per request. Filebeat on
each server ships it to `web-access`, moving `remote_addr` to `source.ip`,
`server_addr` to `destination.ip` and `uri` to `url.path`, as in the Conpot
example; the shipper's host name is `host.name`. The rule
`Planted env file read` matches `url.path:"/.env"`.

**A use, to the push source.** Do not use the map from
[Canarytokens, self-hosted](http-push.md#canarytokens-self-hosted) here. It
makes the memo an `agent:` key, and an `agent:` key is taken as the reader, so
the key decoy would be its own reader. This map puts the memo in `hostnames`,
where `identified_by` matches it, and the reader is `src_ip`:

```yaml
fields:
  title_path: memo
  hostnames_path: memo
  src_ips_path: src_ip
```

Each token's webhook is
`http://<daemon-host>:8081/ingest/http-push-canary/<secret>`. Canarytokens
writes that URL, with the secret, to its own log, so keep that log as close
as the secret.

- **A public address.** Canarytokens refuses a webhook on a private, loopback
  or reserved address. In the run, the canary server, the web servers and the
  two readers were on a Docker network on `44.128.240.0/24`, a range that is
  not private, and the server reached the daemon on that network's gateway.
  At a site, the daemon's listener needs an address that is not private.
- **Its own source address.** The switchboard takes the reader's address from
  `X-Real-IP` when the request has one, else from the connection. The run
  served web bugs from the switchboard directly on port 80; behind the
  `canarytokens-docker` nginx, which sets `X-Real-IP`, a reader cannot set it.
- **Save the webhook before listing the source.** Saving a token's webhook
  posts a test alert. In the run, the first token's test was stored as an
  ordinary finding titled `Congrats! The newly saved webhook works`, with
  `src_ips [127.0.0.1]`. The second token's test was the same body and was
  stored once.

**The run.** The site declares the zone `web-dmz` (`cidr:44.128.240.16/28`,
`host:web-*`), holding web-01 at 44.128.240.21 and web-02 at 44.128.240.22. The
rule name and `http-push-canary` were on the decoy lead list before the first
read, and the decoy reader was its only reader.

1. **Address A reads web-01's file.** 44.128.240.77 fetched
   `http://44.128.240.21/.env` at 07:08 UTC. Kibana raised a
   `Planted env file read` alert. Vigil's next Elastic poll stored a finding
   titled `Planted env file read`, with `src_ips [44.128.240.77]`,
   `dest_ips [44.128.240.21]` and `hostnames [web-01]`.
2. **A quiet decoy hunt starts on A.** The intake row was launched with "The
   decoy lead list opened this: its rule name Planted env file read matched".
   It opened the restricted Case `Planted env file read on web-01`, which only
   the decoy reader can read. Its `lead` entry has
   `decoy: web-01-env-file` and `readers: ["ip:44.128.240.77"]`. The hunt's
   subjects were `ip:44.128.240.77`, under the two host claims: "Host
   ip:44.128.240.77, in no zone the site declares, reached systems or services
   beyond its usual destinations …" and "An agent or account acting from host
   ip:44.128.240.77 …". `host:web-01` matches the decoy's `identified_by`, so
   it was not a subject.
3. **Address B uses web-01's key, eleven minutes later.** 44.128.240.99
   fetched web-01's `PAYMENTS_API_URL`. Canarytokens posted its alert, and
   Vigil stored a finding under `http-push-canary`, titled
   `envkey-payments-web01`, with `src_ips [44.128.240.99]` and
   `hostnames [envkey-payments-web01]`.
4. **B joins A's Case.** The intake row was merged into that Case: "Alert
   `envkey-payments-web01` added: it read the planted bait
   web-01-payments-key, read earlier on this case". The new `lead` entry has
   `decoy: web-01-payments-key-use`, `bait: web-01-payments-key`,
   `joined: true` and `readers: ["ip:44.128.240.99"]`. Its note:

   > ip:44.128.240.99 read the planted bait web-01-payments-key (decoy
   > web-01-payments-key-use) at 2026-12-29T07:19:48.375500+00:00;
   > ip:44.128.240.77 read it (decoy web-01-env-file) at
   > 2026-12-29T07:08:37.418000+00:00, on case-2026-12-29-426b2cb0. Each of
   > these readers had the value the site planted there. That does not make
   > them one actor: a bait can be published, and anyone can then use it.
   > Added as a subject of the running hunt.

5. **B is a subject of the same hunt.** The running hunt's
   `hypothesis_subjects` then held the same two host claims for
   `ip:44.128.240.99` beside A's, four claims in all. Its run got one `note`
   directive from the orchestrator with the note's text, without the last
   sentence. The memo's `host:` key matches the key decoy's `identified_by`,
   so it was not a subject.
6. **Coverage and yield.** Both web-01 decoys moved from `not_confirmed` to
   `confirmed`, and the zone `web-dmz` from `uncovered` (suggestion "a
   `network_service` decoy in zone web-dmz") to `covered`. Under the rule's
   entry, `web-01-env-file` counted 1 read and 1 lead opened; under
   `http-push-canary`, `web-01-payments-key-use` counted 1 read and 1 lead
   joined. Both reads are on the one running hunt. The step map's `off_path`
   row is watch for a host, so no step was proposed.

**The other file.** Nobody read web-02's file or used its key. Its two decoys
stayed `not_confirmed`, and the zone lists them as unconfirmed. Their yield
entries read `no_leads`. Its key is a different token, so a use of it would
tie to `web-02-billing-key-use` and the bait `web-02-billing-key`, not to
web-01's Case.
